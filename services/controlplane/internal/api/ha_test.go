// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/ha"
)

// TestHACommunity: the Community build joins no host (ADR-0144). Its
// edition gate closes the changes, it runs one instance of each service,
// and the public join endpoints answer as for an unknown token.
func TestHACommunity(t *testing.T) {
	s := &Server{}
	ctx := context.Background()
	if s.built(license.FeatureActivePassive) {
		t.Fatal("Community build holds high availability")
	}
	if mode, err := s.haMode(ctx); err != nil || mode != "single" {
		t.Fatalf("mode %q, %v", mode, err)
	}
	status := func(name string, resp interface {
		VisitRequestHAJoinResponse(http.ResponseWriter) error
	}) int {
		w := httptest.NewRecorder()
		if err := resp.VisitRequestHAJoinResponse(w); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return w.Code
	}
	r, err := s.RequestHAJoin(ctx, apigen.RequestHAJoinRequestObject{Body: &apigen.HAJoinRequest{Token: "bosj_x", PublicKey: "x"}})
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := r.(haProblem); !ok || status("join", p) != http.StatusUnauthorized {
		t.Fatalf("join: %#v", r)
	}
	b, err := s.FetchHABundle(ctx, apigen.FetchHABundleRequestObject{JoinId: uuid.New(), Body: &apigen.HABundleRequest{Token: "bosj_x"}})
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := b.(haProblem); !ok || p.Status != http.StatusUnauthorized {
		t.Fatalf("bundle: %#v", b)
	}
	// Without a caller holding installation:ha:manage, nothing is shown.
	g, err := s.GetHighAvailability(ctx, apigen.GetHighAvailabilityRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := g.(haProblem); !ok || p.Status != http.StatusForbidden {
		t.Fatalf("get: %#v", g)
	}
	c, err := s.CreateHAJoinToken(ctx, apigen.CreateHAJoinTokenRequestObject{Body: &apigen.HAJoinTokenRequest{Node: "Bad Name", Role: "full", Code: "123456"}})
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := c.(haProblem); !ok || p.Status != http.StatusBadRequest {
		t.Fatalf("token: %#v", c)
	}
	w, err := s.CreateHAJoinToken(ctx, apigen.CreateHAJoinTokenRequestObject{Body: &apigen.HAJoinTokenRequest{Node: "w", Role: "witness", Code: "123456"}})
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := w.(haProblem); !ok || p.Status != http.StatusBadRequest || p.Detail == nil || !strings.Contains(*p.Detail, "witness") {
		t.Fatalf("witness: %#v", w)
	}
	// Everything included (ADR-0146): a witness may join; this caller is
	// still refused, for want of the right.
	s.HABundled = true
	w, err = s.CreateHAJoinToken(ctx, apigen.CreateHAJoinTokenRequestObject{Body: &apigen.HAJoinTokenRequest{Node: "w", Role: "witness", Code: "123456"}})
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := w.(haProblem); !ok || p.Status != http.StatusForbidden {
		t.Fatalf("bundled witness: %#v", w)
	}
	// The changes that a second factor confirms (audit of 19/12, G2)
	// refuse a caller without the right, before any code is read.
	vip := &apigen.HAVipChange{Address: "192.0.2.10/24", RouterId: 51, Hosts: []apigen.HAVipHost{{Node: "a", Interface: "eth0", Address: "192.0.2.11"}}, Code: "123456"}
	if v, err := s.SetHAVip(ctx, apigen.SetHAVipRequestObject{Body: vip}); err != nil {
		t.Fatal(err)
	} else if p, ok := v.(haProblem); !ok || p.Status != http.StatusForbidden {
		t.Fatalf("set vip: %#v", v)
	}
	if v, err := s.ClearHAVip(ctx, apigen.ClearHAVipRequestObject{Body: &apigen.MFACode{Code: "123456"}}); err != nil {
		t.Fatal(err)
	} else if p, ok := v.(haProblem); !ok || p.Status != http.StatusForbidden {
		t.Fatalf("clear vip: %#v", v)
	}
	if v, err := s.RemoveHANode(ctx, apigen.RemoveHANodeRequestObject{Node: "a", Body: &apigen.MFACode{Code: "123456"}}); err != nil {
		t.Fatal(err)
	} else if p, ok := v.(haProblem); !ok || p.Status != http.StatusForbidden {
		t.Fatalf("remove node: %#v", v)
	}
}

func TestTrimPad(t *testing.T) {
	if trimPad("ab==") != "ab" || trimPad("ab") != "ab" || trimPad("") != "" {
		t.Fatal("trimPad")
	}
}

func TestHAVipValidate(t *testing.T) {
	hosts := []ha.VIPHost{{Node: "a", Interface: "eth0", Address: "192.0.2.11"}, {Node: "b", Interface: "ens18", Address: "192.0.2.12"}}
	ok := ha.VIP{Address: "192.0.2.10/24", RouterID: 51, Hosts: hosts}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	// The first host alone: the console answers on the virtual IP before
	// the others join (ADR-0146).
	if err := (ha.VIP{Address: "192.0.2.10/24", RouterID: 51, Hosts: hosts[:1]}).Validate(); err != nil {
		t.Fatalf("one host: %v", err)
	}
	for name, v := range map[string]ha.VIP{
		"no host":     {Address: "192.0.2.10/24", RouterID: 51},
		"no prefix":   {Address: "192.0.2.10", RouterID: 51, Hosts: hosts},
		"ipv6":        {Address: "2001:db8::1/64", RouterID: 51, Hosts: hosts},
		"router 0":    {Address: "192.0.2.10/24", RouterID: 0, Hosts: hosts},
		"same node":   {Address: "192.0.2.10/24", RouterID: 51, Hosts: []ha.VIPHost{hosts[0], {Node: "a", Interface: "eth0", Address: "192.0.2.13"}}},
		"same addr":   {Address: "192.0.2.10/24", RouterID: 51, Hosts: []ha.VIPHost{hosts[0], {Node: "b", Interface: "eth0", Address: "192.0.2.11"}}},
		"vip as host": {Address: "192.0.2.11/24", RouterID: 51, Hosts: hosts},
		"bad iface":   {Address: "192.0.2.10/24", RouterID: 51, Hosts: []ha.VIPHost{hosts[0], {Node: "b", Interface: "eth0;reboot", Address: "192.0.2.12"}}},
	} {
		if v.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
