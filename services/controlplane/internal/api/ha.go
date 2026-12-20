// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/ha"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// High availability: the hosts of the installation and joining a new one
// (ADR-0144). The Community build holds no implementation (s.HA nil): the
// page shows one host and the changes answer EDITION_REQUIRED (the edition
// gate, from x-bastionos-edition-feature) or 404.

// haProblem answers any high-availability operation with a problem.
type haProblem apigen.Problem

func (p haProblem) write(w http.ResponseWriter) error {
	WriteProblem(w, apigen.Problem(p))
	return nil
}

func (p haProblem) VisitGetHighAvailabilityResponse(w http.ResponseWriter) error { return p.write(w) }
func (p haProblem) VisitCreateHAJoinTokenResponse(w http.ResponseWriter) error   { return p.write(w) }
func (p haProblem) VisitAcceptHAJoinResponse(w http.ResponseWriter) error        { return p.write(w) }
func (p haProblem) VisitRefuseHAJoinResponse(w http.ResponseWriter) error        { return p.write(w) }
func (p haProblem) VisitRemoveHANodeResponse(w http.ResponseWriter) error        { return p.write(w) }
func (p haProblem) VisitRequestHAJoinResponse(w http.ResponseWriter) error       { return p.write(w) }
func (p haProblem) VisitFetchHABundleResponse(w http.ResponseWriter) error       { return p.write(w) }
func (p haProblem) VisitSetHAVipResponse(w http.ResponseWriter) error            { return p.write(w) }
func (p haProblem) VisitClearHAVipResponse(w http.ResponseWriter) error          { return p.write(w) }
func (p haProblem) VisitTestHAFailoverResponse(w http.ResponseWriter) error      { return p.write(w) }

var (
	haForbidden = haProblem(errForbidden)
	haNotFound  = haProblem(errNotFound)
	haToken     = haProblem(newProblem(http.StatusUnauthorized, "UNAUTHENTICATED", "Invalid join token",
		"The token is unknown, used or expired: make a new one in the console."))
	haAttempts  = haProblem(newProblem(http.StatusTooManyRequests, "RATE_LIMITED", "Too many attempts", "Retry in a minute."))
	haNodeTaken = haProblem(newProblem(http.StatusConflict, "NODE_TAKEN", "Host name taken",
		"A host or a join already has this name: forget the host or refuse the join first."))
	haNotPending = haProblem(newProblem(http.StatusConflict, "JOIN_NOT_PENDING", "Join not waiting",
		"The host has not asked yet, or the join was accepted or ended."))
	haNoBundle = haProblem(newProblem(http.StatusConflict, "HA_NOT_PUBLISHED", "Shared files not published",
		"Run `sudo BASTION_HA_HOSTS=yes bastionos apply` on the first host: it stores the shared files the new host needs."))
	haRefused = haProblem(newProblem(http.StatusForbidden, "JOIN_REFUSED", "Join refused",
		"An administrator refused this host."))
	haGone = haProblem(newProblem(http.StatusGone, "GONE", "Join ended",
		"The shared files were delivered already, or the join expired: make a new token in the console."))
	haPublicKey = haProblem(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request",
		"public_key must be an X25519 public key: 32 bytes, base64url."))
	haWitness = haProblem(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request",
		"A witness host joins an installation that replicates its own services (everything included). Join a full host, or run bastionos ha init first."))
	haNoStandby = haProblem(newProblem(http.StatusConflict, "NO_STANDBY", "No standby host",
		"No other full host was heard in the last minute: handing over would leave the installation without a control plane."))
	haNodeName = haProblem(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request",
		"The host name holds 1 to 63 lower-case letters, digits, dots and dashes, starting with a letter or digit."))
)

// haCaller is the caller of a console operation of the page, if they hold
// installation:ha:manage.
func (s *Server) haCaller(ctx context.Context) (auth.Principal, *haProblem, error) {
	p, ok := PrincipalFrom(ctx)
	if !ok || s.Authz == nil {
		return auth.Principal{}, &haForbidden, nil
	}
	install, err := s.Authz.Permissions(ctx, store.SystemOrgID, p.User)
	if err != nil {
		return auth.Principal{}, nil, err
	}
	if !install.Has(authz.InstallHAManage) {
		return auth.Principal{}, &haForbidden, nil
	}
	return p, nil, nil
}

// haMode is how many instances of each service serve (ADR-0143).
func (s *Server) haMode(ctx context.Context) (apigen.HAStateMode, error) {
	for _, m := range []struct {
		f    license.Feature
		mode apigen.HAStateMode
	}{{license.FeatureActiveActive, "active-active"}, {license.FeatureActivePassive, "active-passive"}} {
		closed, err := s.featureClosed(ctx, m.f)
		if err != nil {
			return "", err
		}
		if closed == nil {
			return m.mode, nil
		}
	}
	return "single", nil
}

func (s *Server) haActor(ctx context.Context, p auth.Principal, method string, proof ha.Actor) ha.Actor {
	proof.User, proof.Session, proof.Method, proof.Client = p.User, p.Session.ID, method, clientFrom(ctx).Address
	return proof
}

// GetHighAvailability implements GET /installation/ha.
func (s *Server) GetHighAvailability(ctx context.Context, _ apigen.GetHighAvailabilityRequestObject) (apigen.GetHighAvailabilityResponseObject, error) {
	if _, prob, err := s.haCaller(ctx); prob != nil || err != nil {
		return haOrErr[apigen.GetHighAvailabilityResponseObject](prob, err)
	}
	mode, err := s.haMode(ctx)
	if err != nil {
		return nil, err
	}
	out := apigen.HAState{Available: s.HA != nil, Bundled: &s.HABundled, Mode: mode, Nodes: []apigen.HANode{}, Joins: []apigen.HAJoin{}}
	if s.HA == nil {
		return apigen.GetHighAvailability200JSONResponse(out), nil
	}
	nodes, err := s.HA.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	every := mode == "active-active"
	for _, n := range nodes {
		// In active/active no host holds the lease: every one heard serves.
		if every && n.State == ha.StateStandby {
			n.State = ha.StateActive
		}
		out.Nodes = append(out.Nodes, apigen.HANode{Name: n.Name, Role: apigen.HANodeRole(n.Role), State: apigen.HANodeState(n.State),
			Version: n.Version, JoinedAt: n.JoinedAt, LastSeenAt: n.LastSeen})
	}
	joins, err := s.HA.Joins(ctx)
	if err != nil {
		return nil, err
	}
	for _, j := range joins {
		out.Joins = append(out.Joins, toAPIHAJoin(j))
	}
	vip, err := s.HA.VIP(ctx)
	if err != nil {
		return nil, err
	}
	if vip != nil {
		v := toAPIHAVip(*vip)
		out.Vip = &v
	}
	checks, err := s.HA.Checks(ctx, every)
	if err != nil {
		return nil, err
	}
	list := make([]apigen.HACheck, 0, len(checks))
	for _, c := range checks {
		ac := apigen.HACheck{Name: apigen.HACheckName(c.Name), Ok: c.OK}
		if c.Detail != "" {
			d := c.Detail
			ac.Detail = &d
		}
		list = append(list, ac)
	}
	out.Checks = &list
	return apigen.GetHighAvailability200JSONResponse(out), nil
}

func toAPIHAVip(v ha.VIP) apigen.HAVip {
	out := apigen.HAVip{Address: v.Address, RouterId: v.RouterID, Hosts: make([]apigen.HAVipHost, 0, len(v.Hosts))}
	for _, h := range v.Hosts {
		out.Hosts = append(out.Hosts, apigen.HAVipHost{Node: h.Node, Interface: h.Interface, Address: h.Address})
	}
	return out
}

// SetHAVip implements PUT /installation/ha/vip (ADR-0145). The address
// is announced on the network by the hosts: a second factor confirms it,
// as joining a host does.
func (s *Server) SetHAVip(ctx context.Context, req apigen.SetHAVipRequestObject) (apigen.SetHAVipResponseObject, error) {
	if s.HA == nil {
		if _, prob, err := s.haCaller(ctx); prob != nil || err != nil {
			return haOrErr[apigen.SetHAVipResponseObject](prob, err)
		}
		return haNotFound, nil
	}
	v := ha.VIP{Address: req.Body.Address, RouterID: req.Body.RouterId}
	for _, h := range req.Body.Hosts {
		v.Hosts = append(v.Hosts, ha.VIPHost{Node: h.Node, Interface: h.Interface, Address: h.Address})
	}
	if err := v.Validate(); err != nil {
		if _, prob, err := s.haCaller(ctx); prob != nil || err != nil {
			return haOrErr[apigen.SetHAVipResponseObject](prob, err)
		}
		return haProblem(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", err.Error())), nil
	}
	by, prob, err := s.haConfirm(ctx, req.Body.Code)
	if prob != nil || err != nil {
		return haOrErr[apigen.SetHAVipResponseObject](prob, err)
	}
	switch err := s.HA.SetVIP(ctx, by, v); {
	case errors.Is(err, ha.ErrUnknownNode):
		return haProblem(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request",
			"Every host listed must be a full host of the installation.")), nil
	case err != nil:
		return nil, err
	}
	s.Log.InfoContext(ctx, "high-availability virtual IP set", "address", v.Address, "by", by.User.ID)
	return apigen.SetHAVip200JSONResponse(toAPIHAVip(v)), nil
}

// ClearHAVip implements DELETE /installation/ha/vip, with a second
// factor. It stays open when the license closes, so that the address can
// always be let go.
func (s *Server) ClearHAVip(ctx context.Context, req apigen.ClearHAVipRequestObject) (apigen.ClearHAVipResponseObject, error) {
	by, prob, err := s.haConfirm(ctx, req.Body.Code)
	if prob != nil || err != nil {
		return haOrErr[apigen.ClearHAVipResponseObject](prob, err)
	}
	switch err := s.HA.ClearVIP(ctx, by); {
	case errors.Is(err, ha.ErrNotFound):
		return haNotFound, nil
	case err != nil:
		return nil, err
	}
	return apigen.ClearHAVip204Response{}, nil
}

// handoverDelay lets the 202 reach the browser before stepping down.
const handoverDelay = 500 * time.Millisecond

// TestHAFailover implements POST /installation/ha/failover: this control
// plane gives its lease up and steps down (ADR-0145).
func (s *Server) TestHAFailover(ctx context.Context, req apigen.TestHAFailoverRequestObject) (apigen.TestHAFailoverResponseObject, error) {
	by, prob, err := s.haConfirm(ctx, req.Body.Code)
	if prob != nil || err != nil {
		return haOrErr[apigen.TestHAFailoverResponseObject](prob, err)
	}
	if s.Handover == nil {
		return haNotFound, nil
	}
	switch err := s.HA.Failover(ctx, by); {
	case errors.Is(err, ha.ErrNoStandby):
		return haNoStandby, nil
	case err != nil:
		return nil, err
	}
	s.Log.WarnContext(ctx, "high-availability failover asked: stepping down", "by", by.User.ID)
	time.AfterFunc(handoverDelay, s.Handover)
	return apigen.TestHAFailover202Response{}, nil
}

func toAPIHAJoin(j ha.Join) apigen.HAJoin {
	out := apigen.HAJoin{Id: j.ID, Node: j.Node, Role: apigen.HAJoinRole(j.Role), Status: apigen.HAJoinStatus(j.Status),
		CreatedAt: j.CreatedAt, ExpiresAt: j.ExpiresAt}
	if j.PairingCode != "" {
		code := j.PairingCode
		out.PairingCode = &code
	}
	return out
}

func haOrErr[T any](prob *haProblem, err error) (T, error) {
	var zero T
	if err != nil {
		return zero, err
	}
	v, _ := any(*prob).(T)
	return v, nil
}

// haConfirm checks the caller and their second factor for a change.
func (s *Server) haConfirm(ctx context.Context, code string) (ha.Actor, *haProblem, error) {
	p, prob, err := s.haCaller(ctx)
	if prob != nil || err != nil {
		return ha.Actor{}, prob, err
	}
	if s.HA == nil {
		return ha.Actor{}, &haNotFound, nil
	}
	proof, method, pprob, err := s.secondFactor(ctx, p, &code, true)
	if err != nil {
		return ha.Actor{}, nil, err
	}
	if pprob != nil {
		hp := haProblem(*pprob)
		return ha.Actor{}, &hp, nil
	}
	return s.haActor(ctx, p, method, ha.Actor{Proof: proof}), nil, nil
}

// CreateHAJoinToken implements POST /installation/ha/join-tokens.
func (s *Server) CreateHAJoinToken(ctx context.Context, req apigen.CreateHAJoinTokenRequestObject) (apigen.CreateHAJoinTokenResponseObject, error) {
	if !ha.ValidNode(req.Body.Node) {
		return haNodeName, nil
	}
	// A witness holds the third vote of the replicated services
	// (ADR-0146): with services of the customer's own, it has nothing to
	// run.
	if ha.Role(req.Body.Role) == ha.RoleWitness && !s.HABundled {
		return haWitness, nil
	}
	by, prob, err := s.haConfirm(ctx, req.Body.Code)
	if prob != nil || err != nil {
		return haOrErr[apigen.CreateHAJoinTokenResponseObject](prob, err)
	}
	issued, err := s.HA.CreateToken(ctx, by, req.Body.Node, ha.Role(req.Body.Role))
	switch {
	case errors.Is(err, ha.ErrNodeTaken):
		return haNodeTaken, nil
	case err != nil:
		return nil, err
	}
	s.Log.InfoContext(ctx, "high-availability join token created", "node", req.Body.Node, "by", by.User.ID)
	return apigen.CreateHAJoinToken201JSONResponse{Join: toAPIHAJoin(issued.Join), Token: issued.Token, Command: issued.Command}, nil
}

// AcceptHAJoin implements POST /installation/ha/joins/{joinId}/accept.
func (s *Server) AcceptHAJoin(ctx context.Context, req apigen.AcceptHAJoinRequestObject) (apigen.AcceptHAJoinResponseObject, error) {
	by, prob, err := s.haConfirm(ctx, req.Body.Code)
	if prob != nil || err != nil {
		return haOrErr[apigen.AcceptHAJoinResponseObject](prob, err)
	}
	switch err := s.HA.Accept(ctx, by, req.JoinId); {
	case errors.Is(err, ha.ErrNotFound):
		return haNotFound, nil
	case errors.Is(err, ha.ErrNotPending):
		return haNotPending, nil
	case errors.Is(err, ha.ErrNoBundle):
		return haNoBundle, nil
	case err != nil:
		return nil, err
	}
	s.Log.InfoContext(ctx, "high-availability join accepted", "join", req.JoinId, "by", by.User.ID)
	return apigen.AcceptHAJoin204Response{}, nil
}

// RefuseHAJoin implements DELETE /installation/ha/joins/{joinId}.
func (s *Server) RefuseHAJoin(ctx context.Context, req apigen.RefuseHAJoinRequestObject) (apigen.RefuseHAJoinResponseObject, error) {
	p, prob, err := s.haCaller(ctx)
	if prob != nil || err != nil {
		return haOrErr[apigen.RefuseHAJoinResponseObject](prob, err)
	}
	if s.HA == nil {
		return haNotFound, nil
	}
	switch err := s.HA.Refuse(ctx, s.haActor(ctx, p, "", ha.Actor{}), req.JoinId); {
	case errors.Is(err, ha.ErrNotFound):
		return haNotFound, nil
	case err != nil:
		return nil, err
	}
	return apigen.RefuseHAJoin204Response{}, nil
}

// RemoveHANode implements DELETE /installation/ha/nodes/{node}, with a
// second factor.
func (s *Server) RemoveHANode(ctx context.Context, req apigen.RemoveHANodeRequestObject) (apigen.RemoveHANodeResponseObject, error) {
	if !ha.ValidNode(req.Node) {
		if _, prob, err := s.haCaller(ctx); prob != nil || err != nil {
			return haOrErr[apigen.RemoveHANodeResponseObject](prob, err)
		}
		return haNotFound, nil
	}
	by, prob, err := s.haConfirm(ctx, req.Body.Code)
	if prob != nil || err != nil {
		return haOrErr[apigen.RemoveHANodeResponseObject](prob, err)
	}
	switch err := s.HA.RemoveNode(ctx, by, req.Node); {
	case errors.Is(err, ha.ErrNotFound):
		return haNotFound, nil
	case err != nil:
		return nil, err
	}
	return apigen.RemoveHANode204Response{}, nil
}

// RequestHAJoin implements POST /ha/join: a new host spends its token.
func (s *Server) RequestHAJoin(ctx context.Context, req apigen.RequestHAJoinRequestObject) (apigen.RequestHAJoinResponseObject, error) {
	if s.HA == nil || s.Auth == nil {
		return haToken, nil
	}
	c := clientFrom(ctx)
	attempt, ok := s.Auth.Attempt(c)
	if !ok {
		return haAttempts, nil
	}
	key, err := base64.RawURLEncoding.DecodeString(trimPad(req.Body.PublicKey))
	if err != nil || len(key) != 32 {
		return haPublicKey, nil
	}
	j, err := s.HA.Request(ctx, req.Body.Token, key, c.Address)
	switch {
	case errors.Is(err, ha.ErrToken):
		return haToken, nil
	case err != nil:
		return nil, err
	}
	s.Auth.Succeeded(attempt, 0)
	return apigen.RequestHAJoin202JSONResponse{Id: j.ID, Node: j.Node, PairingCode: j.PairingCode, Version: s.Version}, nil
}

// FetchHABundle implements POST /ha/join/{joinId}/bundle: the joining host
// polls until an administrator accepts it.
func (s *Server) FetchHABundle(ctx context.Context, req apigen.FetchHABundleRequestObject) (apigen.FetchHABundleResponseObject, error) {
	if s.HA == nil || s.Auth == nil {
		return haToken, nil
	}
	c := clientFrom(ctx)
	attempt, ok := s.Auth.Attempt(c)
	if !ok {
		return haAttempts, nil
	}
	sealed, err := s.HA.Bundle(ctx, req.JoinId, req.Body.Token, c.Address)
	switch {
	case errors.Is(err, ha.ErrToken):
		return haToken, nil
	case errors.Is(err, ha.ErrWaiting):
		// Waiting is no failure: the host polls until accepted.
		s.Auth.Succeeded(attempt, 0)
		return apigen.FetchHABundle202Response{}, nil
	case errors.Is(err, ha.ErrRefused):
		return haRefused, nil
	case errors.Is(err, ha.ErrGone):
		return haGone, nil
	case err != nil:
		return nil, err
	}
	s.Auth.Succeeded(attempt, 0)
	return apigen.FetchHABundle200JSONResponse{EphemeralKey: sealed.EphemeralKey, Iv: sealed.IV, Ciphertext: sealed.Ciphertext, Mac: sealed.MAC}, nil
}

// trimPad drops base64 padding, accepted but not required.
func trimPad(s string) string {
	for len(s) > 0 && s[len(s)-1] == '=' {
		s = s[:len(s)-1]
	}
	return s
}
