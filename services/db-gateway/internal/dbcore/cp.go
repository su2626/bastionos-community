// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package dbcore holds what the database gateway's protocols share
// (ADR-0032, ADR-0033): the control plane's gateway API, the life of a
// connection, the link to servers and the redaction of statements.
package dbcore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/datamask"
	"github.com/su2626/bastionos/libs/go/platform/lease"
	"github.com/su2626/bastionos/libs/go/platform/losslimit"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/recstorage"
	"github.com/su2626/bastionos/libs/go/platform/sessionrec"
)

// ControlPlane is the part of the gateway API the database gateway uses.
type ControlPlane interface {
	// Database redeems a connection token for a connection of the client
	// at client, which gave user as its user name.
	Database(ctx context.Context, token, user, client string) (Grant, error)
	Start(ctx context.Context, g Grant) error
	End(ctx context.Context, g Grant, failed bool, reason string) error
	// Heartbeat reports that the gateway still holds the connection and
	// answers whether an administrator asked for it to end.
	Heartbeat(ctx context.Context, g Grant) (terminate bool, err error)
	// Commands reports statements of the connection.
	Commands(ctx context.Context, g Grant, items []CommandItem) error
}

// Grant is an allowed connection.
type Grant struct {
	ID             string                `json:"id"`
	OrgID          string                `json:"org_id"`
	AssetID        string                `json:"asset_id"`
	AssetName      string                `json:"asset_name"`
	Address        string                `json:"address"`
	Port           int                   `json:"port"`
	Username       string                `json:"username"`
	CredentialType string                `json:"credential_type"`
	Credential     openbao.WrappedSecret `json:"credential"`
	// ClientCertificate is the wrapped client certificate of a
	// certificate account (ADR-0090); Credential is then empty without a
	// password.
	ClientCertificate *openbao.WrappedCertificate `json:"client_certificate,omitempty"`
	Actions           []string                    `json:"actions"`
	ExpiresAt         time.Time                   `json:"expires_at"`
	// CommandPolicies apply to the connection's statements, in the order
	// they are tried (ADR-0034).
	CommandPolicies []cmdpolicy.Rule `json:"command_policies"`
	// MaskingPolicies apply to a connection of the SQL workbench
	// (ADR-0108): the workbench masks its results with them. A database
	// client's connection never has any; one that does is refused.
	MaskingPolicies []datamask.Rule `json:"masking_policies,omitempty"`
	// Mode is "rotate" for a rotation a module asked for (ADR-0139), with
	// Rotation; "" for a session.
	Mode     string         `json:"mode,omitempty"`
	Rotation *RotationGrant `json:"rotation,omitempty"`
}

// CommandItem is one statement of a connection.
type CommandItem struct {
	ID        string    `json:"id"`
	Channel   int       `json:"channel"`
	Source    string    `json:"source"`
	Command   string    `json:"command"`
	Redacted  bool      `json:"redacted,omitempty"`
	Truncated bool      `json:"truncated,omitempty"`
	StartedAt time.Time `json:"started_at"`
	// Policy is the command policy that matched (ADR-0034).
	Policy *PolicyRef `json:"policy,omitempty"`
}

// PolicyRef names the command policy that decided a statement.
type PolicyRef struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version int    `json:"version"`
	Action  string `json:"action"`
}

// APIError is a refusal of the control plane.
type APIError struct {
	Status int
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

func (e *APIError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("control plane: %d %s (%s)", e.Status, e.Code, e.Reason)
	}
	return fmt.Sprintf("control plane: %d %s", e.Status, e.Code)
}

// Code returns the API error code of err, or "".
func Code(err error) string {
	var e *APIError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// ReasonAssetFrozen is the reason of a refusal because panic mode froze
// the asset (ADR-0046). It is the only refusal that says why: the asset is
// suspect, not the user.
const ReasonAssetFrozen = "asset_frozen"

// MsgAssetFrozen tells the user that the asset is frozen.
const MsgAssetFrozen = "This asset is frozen by BastionOS panic mode: no new connection until an administrator lifts the freeze."

// AssetFrozen reports whether err refuses a connection because panic mode
// froze the asset.
func AssetFrozen(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Code == "ACCESS_DENIED" && e.Reason == ReasonAssetFrozen
}

// Denied is msg, or MsgAssetFrozen when err refuses a frozen asset.
func Denied(err error, msg string) string {
	if AssetFrozen(err) {
		return MsgAssetFrozen
	}
	return msg
}

// HTTPControlPlane calls the gateway API over the internal mTLS client.
type HTTPControlPlane struct {
	Base   string // https://controlplane:8443
	Client *http.Client
	// Protocol is the database protocol of the listener's clients:
	// "postgresql" (the default), "mysql", "redis", "mongodb", "sqlserver"
	// or "kubernetes".
	Protocol string
	// LossLimits keeps the loss limit last heard in a heartbeat answer
	// (ADR-0047), shared by the listeners of the gateway; nil keeps none.
	LossLimits *losslimit.Heard
}

const prefix = "/internal/v1/gateway"

func (c *HTTPControlPlane) call(ctx context.Context, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.Base, "/")+prefix+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Client.Do(req)
	if err != nil {
		return fmt.Errorf("control plane unreachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		e := &APIError{Status: resp.StatusCode}
		_ = json.Unmarshal(body, e)
		return e
	}
	if out == nil {
		return nil
	}
	if resp.StatusCode == http.StatusNoContent {
		return errNoContent
	}
	return json.Unmarshal(body, out)
}

// Database redeems a connection token.
func (c *HTTPControlPlane) Database(ctx context.Context, token, user, client string) (Grant, error) {
	var g Grant
	protocol := c.Protocol
	if protocol == "" {
		protocol = "postgresql"
	}
	// client_certificates: this gateway presents the client certificate of
	// a certificate account (ADR-0090); masks: its SQL workbench masks
	// results with the grant's masking policies (ADR-0108).
	err := c.call(ctx, "/database", map[string]any{"token": token, "user": user, "protocol": protocol, "client_address": client,
		"client_certificates": true, "masks": true}, &g)
	return g, err
}

// OracleRoute finds what a connection token's service name stands for
// (ADR-0110): the server, the account and the token's verifier.
func (c *HTTPControlPlane) OracleRoute(ctx context.Context, service string) (OracleRoute, error) {
	var rt OracleRoute
	err := c.call(ctx, "/database/oracle-route", map[string]string{"service": service}, &rt)
	return rt, err
}

// OracleDatabase redeems an Oracle token, given with the route the client
// connected to; user is the route's (ADR-0110).
func (c *HTTPControlPlane) OracleDatabase(ctx context.Context, route, token, user, client string) (Grant, error) {
	var g Grant
	err := c.call(ctx, "/database", map[string]any{"token": token, "user": user, "protocol": "oracle", "client_address": client,
		"oracle_route": route}, &g)
	return g, err
}

// OracleRoute is the control plane's answer to OracleRoute.
type OracleRoute struct {
	// User is the user name the token was issued for, user#account@asset.
	User     string `json:"user"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Service  string `json:"service"`
	Username string `json:"username"`
	Salt     string `json:"verifier_salt"` // hex
	Key      string `json:"verifier_key"`  // hex
}

// SQLServerCertificate reports the certificate a SQL Server presented
// (ADR-0105): the control plane trusts the first one for the asset and
// answers 409 CERTIFICATE_MISMATCH for another.
func (c *HTTPControlPlane) SQLServerCertificate(ctx context.Context, g Grant, fingerprint string) error {
	return c.call(ctx, "/connections/"+g.ID+"/sqlserver-certificate", map[string]string{"org_id": g.OrgID, "fingerprint": fingerprint}, nil)
}

// Fingerprint is the SHA-256 of a DER certificate as the control plane
// keeps it: lowercase hex pairs separated by colons.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	var b strings.Builder
	for i, x := range sum {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hex.EncodeToString([]byte{x}))
	}
	return b.String()
}

// Start records that the session to the server is open.
func (c *HTTPControlPlane) Start(ctx context.Context, g Grant) error {
	return c.call(ctx, "/connections/"+g.ID+"/start", map[string]string{"org_id": g.OrgID}, nil)
}

// End records the end of the connection.
func (c *HTTPControlPlane) End(ctx context.Context, g Grant, failed bool, reason string) error {
	return c.call(ctx, "/connections/"+g.ID+"/end", map[string]any{"org_id": g.OrgID, "failed": failed, "reason": reason}, nil)
}

// Heartbeat reports that the connection is still held.
// The answer also carries the installation's loss limit (ADR-0047): the
// last one heard is kept for LossLimit.
func (c *HTTPControlPlane) Heartbeat(ctx context.Context, g Grant) (bool, error) {
	var out struct {
		Terminate        bool `json:"terminate"`
		LossLimitSeconds *int `json:"loss_limit_seconds"`
	}
	err := c.call(ctx, "/connections/"+g.ID+"/heartbeat", map[string]string{"org_id": g.OrgID}, &out)
	if err == nil {
		c.LossLimits.Set(out.LossLimitSeconds)
	}
	return out.Terminate, err
}

// LossLimit returns the loss limit last heard from the control plane, or
// fallback (the gateway's own setting) when none was.
func (c *HTTPControlPlane) LossLimit(fallback time.Duration) time.Duration {
	return c.LossLimits.Or(fallback)
}

// Report reports a recording of the connection (sessionrec.Reporter):
// the stream of a Kubernetes exec or attach (ADR-0084).
func (c *HTTPControlPlane) Report(ctx context.Context, org, connection string, r sessionrec.Report) error {
	body := struct {
		OrgID string `json:"org_id"`
		sessionrec.Report
	}{org, r}
	return c.call(ctx, "/connections/"+connection+"/recordings", body, nil)
}

// RecordingStorage asks where recordings are to be stored (ADR-0166).
func (c *HTTPControlPlane) RecordingStorage(ctx context.Context) (recstorage.Location, error) {
	var out recstorage.Location
	err := c.call(ctx, recstorage.Path, struct{}{}, &out)
	var e *APIError
	if errors.As(err, &e) && e.Status == http.StatusNotFound {
		return out, recstorage.ErrUnknownRoute
	}
	return out, err
}

// Commands reports statements of the connection.
func (c *HTTPControlPlane) Commands(ctx context.Context, g Grant, items []CommandItem) error {
	body := struct {
		OrgID string        `json:"org_id"`
		Items []CommandItem `json:"items"`
	}{g.OrgID, items}
	return c.call(ctx, "/connections/"+g.ID+"/commands", body, nil)
}

// TransferItem is an export of the SQL workbench (ADR-0093), reported
// as a file operation of the connection.
type TransferItem struct {
	ID        string    `json:"id"`
	Channel   int       `json:"channel"`
	Operation string    `json:"operation"`
	Path      string    `json:"path"`
	Bytes     int64     `json:"bytes,omitempty"`
	SHA256    string    `json:"sha256,omitempty"`
	Outcome   string    `json:"outcome"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
}

// Transfers reports exports of the connection.
func (c *HTTPControlPlane) Transfers(ctx context.Context, g Grant, items []TransferItem) error {
	body := struct {
		OrgID string         `json:"org_id"`
		Items []TransferItem `json:"items"`
	}{g.OrgID, items}
	return c.call(ctx, "/connections/"+g.ID+"/transfers", body, nil)
}

// GrantNoter is a client connection told of the grant it was given: the
// SQL workbench's in-memory connections, so that the workbench knows the
// connection's actions and ID (ADR-0093). TCP connections are not.
type GrantNoter interface {
	NoteGrant(g Grant)
}

// NoteGrant tells conn of g when conn takes it, and reports whether it
// did: whether conn is one of the workbench's.
func NoteGrant(conn any, g Grant) bool {
	n, ok := conn.(GrantNoter)
	if ok {
		n.NoteGrant(g)
	}
	return ok
}

// ReasonMaskedWorkbenchOnly ends a database client's connection whose
// grant has masking policies (ADR-0108): only the workbench masks.
const ReasonMaskedWorkbenchOnly = "masking_workbench_only"

// Unmasked reports whether a connection must be refused: its grant has
// masking policies and conn is not the workbench's (NoteGrant false).
func Unmasked(workbench bool, g Grant) bool { return !workbench && len(g.MaskingPolicies) > 0 }

// Lease takes or renews this instance's lease, or releases it, in a
// Community installation (ADR-0114). It returns lease.ErrHeld while
// another instance of the gateway holds it.
func (c *HTTPControlPlane) Lease(ctx context.Context, holder string, release bool) error {
	err := c.call(ctx, "/lease", map[string]any{"holder": holder, "release": release}, nil)
	var e *APIError
	if errors.As(err, &e) {
		switch e.Code {
		case "SINGLE_INSTANCE":
			return lease.ErrHeld
		case "STANDBY":
			return lease.ErrStandby
		}
	}
	return err
}
