// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/lease"
	"github.com/su2626/bastionos/libs/go/platform/losslimit"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/recstorage"
)

// ControlPlane is the gateway API of the control plane (docs/features/
// SSH-GATEWAY.md §2).
type ControlPlane interface {
	// relay is the access relay the user came through (ADR-0043), or "".
	Login(ctx context.Context, username, password, client, relay string) (Session, error)
	SecondFactor(ctx context.Context, session, code, client string) (Session, error)
	Logout(ctx context.Context, session string) error
	Authorize(ctx context.Context, session string, t Target, client string) (Grant, error)
	// HostKey reports the host key the target presented, or with jump
	// the one of its zone's jump host (ADR-0040).
	HostKey(ctx context.Context, g Grant, key string, jump bool) error
	// RDPCertificate reports the SHA-256 fingerprint of the certificate an
	// RDP target presented (ADR-0083): trusted on first use, required
	// afterwards (409 CERTIFICATE_MISMATCH).
	RDPCertificate(ctx context.Context, g Grant, fingerprint string, chain [][]byte) error
	// WebCertificate reports the SHA-256 of the public key of a web
	// asset's certificate that no system authority vouches for (ADR-0125):
	// trusted on first use, required afterwards (409
	// CERTIFICATE_MISMATCH).
	WebCertificate(ctx context.Context, g Grant, fingerprint string) error
	Start(ctx context.Context, g Grant) error
	End(ctx context.Context, g Grant, failed bool, reason string) error
	// Heartbeat reports that the gateway still holds the connection and
	// answers whether an administrator asked for it to end (EP-SSH-05).
	Heartbeat(ctx context.Context, g Grant) (terminate bool, err error)
	// Recording reports the recording of a session channel (EP-SSH-04).
	Recording(ctx context.Context, g Grant, r RecordingReport) error
	// Transfers reports file operations of an SFTP channel (EP-SSH-03).
	Transfers(ctx context.Context, g Grant, items []TransferItem) error
	// Commands reports commands of a session channel, and later their
	// exit status (EP-SSH-06).
	Commands(ctx context.Context, g Grant, items []CommandItem) error
	// Terminal redeems a ticket of the web console for a connection
	// (EP-SSH-02): the control plane decides it for the session that asked
	// for the ticket. relay is the access relay the browser came through
	// (ADR-0043), "" from inside: it must be the relay of that session.
	Terminal(ctx context.Context, ticket, relay string) (Grant, error)
}

// Session is a control plane session opened for a user.
type Session struct {
	Token    string `json:"session"`
	MFAState string `json:"mfa_state"`
	Username string `json:"username"`
}

// Target is what the user asked to connect to.
type Target struct {
	Account string
	Asset   string
	Org     string
	// Relay is the access relay the connection came through (ADR-0043),
	// empty for a connection from inside: the control plane checks that it
	// is the one the session was opened through.
	Relay string
}

// Grant is an allowed connection.
type Grant struct {
	ID             string                `json:"id"`
	OrgID          string                `json:"org_id"`
	AssetID        string                `json:"asset_id"`
	AccountID      string                `json:"account_id"`
	AssetName      string                `json:"asset_name"`
	Address        string                `json:"address"`
	Port           int                   `json:"port"`
	Username       string                `json:"username"`
	CredentialType string                `json:"credential_type"`
	Credential     openbao.WrappedSecret `json:"credential"`
	// CredentialTemplate names the reusable account whose shared secret
	// the credential is (ADR-0028); "" when it is the account's own.
	CredentialTemplate string `json:"credential_template_id,omitempty"`
	// SSHCertificate is the key and SSH certificate issued for this
	// connection to an account of credential type certificate (ADR-0120);
	// nil otherwise.
	SSHCertificate *openbao.WrappedSSHCertificate `json:"ssh_certificate,omitempty"`
	HostKey        string                         `json:"host_key,omitempty"`
	// Actions granted (ADR-0024): "connect" for shells and commands,
	// "download" and "upload" for SFTP. None means nothing is relayed.
	Actions []string `json:"actions"`
	// Protocol is how the gateway reaches the target: "telnet" (ADR-0074),
	// or "" and "ssh" for SSH.
	Protocol string `json:"protocol,omitempty"`
	// Mode is what a web terminal ticket opens: "ssh" (a shell), "sftp"
	// (files, webfiles.go) or "exec" (the command of an ad hoc run,
	// ADR-0035); "" for an SSH client and older control planes.
	Mode string `json:"mode,omitempty"`
	// Command is what a grant of mode exec runs: the run's, never one the
	// browser sent.
	Command string `json:"command,omitempty"`
	// CommandPolicies apply to the connection, in the order they are
	// tried (ADR-0034). A connection whose policies cannot be compiled is
	// refused.
	CommandPolicies []cmdpolicy.Rule `json:"command_policies,omitempty"`
	// Clipboard is what the clipboard policies decide for a remote
	// desktop (ADR-0160); nil: the clipboard follows the actions.
	Clipboard *Clipboard `json:"clipboard,omitempty"`
	// Jump is the zone's jump host the target is reached through
	// (ADR-0040); nil when the gateway reaches it directly.
	Jump *Jump `json:"jump,omitempty"`
	// Connector is the site connector the target is reached through
	// (ADR-0042); nil otherwise.
	Connector *ConnectorRef `json:"connector,omitempty"`
	// Rotation is the password rotation of a grant of mode rotate
	// (ADR-0070): the new password, at the account's own secret path.
	Rotation *RotationGrant `json:"rotation,omitempty"`
	// AccountScan is the scan of a grant of mode scan (ADR-0140).
	AccountScan *ScanGrant `json:"account_scan,omitempty"`
	// Web is what a grant of mode web opens (ADR-0125).
	Web       *WebTarget `json:"web,omitempty"`
	ExpiresAt time.Time  `json:"expires_at"`
}

// RotationGrant is the rotation a grant of mode rotate makes.
type RotationGrant struct {
	ID          string                `json:"id"`
	NewPassword openbao.WrappedSecret `json:"new_password"`
	// Push is set when the secret is pushed through the grant's account,
	// a privileged one (ADR-0086): the account whose secret is set.
	Push *PushAccount `json:"push,omitempty"`
	// Method is how the rotation is made (ADR-0139): "windows", or ""
	// and "passwd" for passwd and authorized_keys.
	Method string `json:"method,omitempty"`
}

// PushAccount is the account a pushed secret is set for.
type PushAccount struct {
	AccountID      string `json:"account_id"`
	Username       string `json:"username"`
	CredentialType string `json:"credential_type"`
	// Create: create the account on the target when it does not exist.
	Create bool `json:"create,omitempty"`
	// ServiceAccount: the account is a service account (ADR-0153): it is
	// granted sudo on the target, by a file in /etc/sudoers.d.
	ServiceAccount bool `json:"service_account,omitempty"`
}

// Jump is a zone's jump host: the gateway signs in on it as the jump
// account, then opens the connection to the target through it.
type Jump struct {
	AssetID            string                `json:"asset_id"`
	AccountID          string                `json:"account_id"`
	AssetName          string                `json:"asset_name"`
	Address            string                `json:"address"`
	Port               int                   `json:"port"`
	Username           string                `json:"username"`
	CredentialType     string                `json:"credential_type"`
	Credential         openbao.WrappedSecret `json:"credential"`
	CredentialTemplate string                `json:"credential_template_id,omitempty"`
	// SSHCertificate is the jump account's SSH certificate for this
	// connection when its credential type is certificate (ADR-0120).
	SSHCertificate *openbao.WrappedSSHCertificate `json:"ssh_certificate,omitempty"`
	HostKey        string                         `json:"host_key,omitempty"`
}

// May reports whether the grant allows action.
func (g Grant) May(action string) bool { return slices.Contains(g.Actions, action) }

// ClipboardOp is what the clipboard policies decide for one operation
// (ADR-0160).
type ClipboardOp struct {
	Decided  bool  `json:"decided"`
	Allowed  bool  `json:"allowed"`
	MaxChars int   `json:"max_chars,omitempty"`
	MaxBytes int64 `json:"max_bytes,omitempty"`
}

// Clipboard is what the clipboard policies decide for a remote desktop:
// copy is from the desktop to the user, paste from the user to it.
type Clipboard struct {
	Copy  ClipboardOp `json:"copy"`
	Paste ClipboardOp `json:"paste"`
}

// MayCopy reports whether text copied on the desktop may reach the user:
// as a clipboard policy decides, else with the download action.
func (g Grant) MayCopy() bool {
	if g.Clipboard != nil && g.Clipboard.Copy.Decided {
		return g.Clipboard.Copy.Allowed
	}
	return g.May("download")
}

// MayPaste reports whether the user's text may be pasted on the desktop:
// as a clipboard policy decides, else with the upload action.
func (g Grant) MayPaste() bool {
	if g.Clipboard != nil && g.Clipboard.Paste.Decided {
		return g.Clipboard.Paste.Allowed
	}
	return g.May("upload")
}

// desktopActions are the actions the browser is told a desktop has. It
// uses upload and download only for the clipboard, so they say what a
// clipboard policy decided.
func (g Grant) desktopActions() []string {
	out := []string{}
	for _, a := range g.Actions {
		if a != "upload" && a != "download" {
			out = append(out, a)
		}
	}
	if g.MayCopy() {
		out = append(out, "download")
	}
	if g.MayPaste() {
		out = append(out, "upload")
	}
	return out
}

// MayDownload reports whether files of the exchange drive may reach the
// user: with the download action, unless a clipboard policy refuses the
// copy. A policy never gives files the access does not.
func (g Grant) MayDownload() bool { return g.May("download") && g.MayCopy() }

// MayUpload reports the same of the user's files: with the upload action,
// unless a clipboard policy refuses the paste.
func (g Grant) MayUpload() bool { return g.May("upload") && g.MayPaste() }

// ClipLimits are the most characters of a copy and of a paste, and the
// largest file downloaded and uploaded through the exchange drive, that
// the clipboard policies set; 0 for the gateway's own limits.
func (g Grant) ClipLimits() (copyChars, pasteChars int, downBytes, upBytes int64) {
	if g.Clipboard == nil {
		return 0, 0, 0, 0
	}
	c, p := g.Clipboard.Copy, g.Clipboard.Paste
	if c.Decided && c.Allowed {
		copyChars, downBytes = c.MaxChars, c.MaxBytes
	}
	if p.Decided && p.Allowed {
		pasteChars, upBytes = p.MaxChars, p.MaxBytes
	}
	return copyChars, pasteChars, downBytes, upBytes
}

// APIError is a refusal of the control plane.
type APIError struct {
	Status int
	Code   string `json:"code"`
	Reason string `json:"reason"`
	// The confirmation a connection waits for (CONFIRMATION_REQUIRED,
	// ADR-0138).
	ReviewID string `json:"review_id,omitempty"`
	OrgID    string `json:"org_id,omitempty"`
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

// reasonAssetFrozen is the reason of a refusal because panic mode froze
// the asset (ADR-0046): the only refusal the user is told the cause of.
const reasonAssetFrozen = "asset_frozen"

// AssetFrozen reports whether err refuses a connection because panic mode
// froze the asset.
func AssetFrozen(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Code == "ACCESS_DENIED" && e.Reason == reasonAssetFrozen
}

// HTTPControlPlane calls the gateway API over the internal mTLS client.
type HTTPControlPlane struct {
	Base   string // https://controlplane:8443
	Client *http.Client
	// Instance names this replica and PeerURL is where the other replicas
	// reach it (ADR-0038); sent with every call when set.
	Instance, PeerURL string
	// Connectors is true when this gateway holds links of site connectors
	// (ADR-0042): the control plane refuses the others the connections
	// that need one.
	Connectors bool
	// Desktops is true when this gateway has a guacd (ADR-0067): the
	// control plane refuses the others desktop tickets.
	Desktops bool
	// WebSessions is true when this gateway reaches a browser service
	// (ADR-0125): the control plane refuses the others web tickets.
	WebSessions bool
	// heard is the loss limit last heard in a heartbeat answer (ADR-0047).
	heard losslimit.Heard
}

const prefix = "/internal/v1/gateway"

func (c *HTTPControlPlane) call(ctx context.Context, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	// The address is the configured control plane's and a fixed path;
	// what a user sent travels only in the JSON body.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.Base, "/")+prefix+path, bytes.NewReader(b)) //nolint:gosec // G704: fixed destination
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Instance != "" {
		req.Header.Set(headerInstance, c.Instance)
	}
	if c.PeerURL != "" {
		req.Header.Set(headerPeer, c.PeerURL)
	}
	resp, err := c.Client.Do(req) //nolint:gosec // G704: fixed destination, see above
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
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.Unmarshal(body, out)
}

// Login opens a session with a password.
func (c *HTTPControlPlane) Login(ctx context.Context, username, password, client, relay string) (Session, error) {
	var s Session
	body := map[string]string{"username": username, "password": password, "client_address": client}
	if relay != "" {
		body["relay_id"] = relay
	}
	err := c.call(ctx, "/login", body, &s)
	return s, err
}

// SecondFactor completes a session with a code; the session is replaced.
func (c *HTTPControlPlane) SecondFactor(ctx context.Context, session, code, client string) (Session, error) {
	var s Session
	err := c.call(ctx, "/mfa", map[string]string{"session": session, "code": code, "client_address": client}, &s)
	return s, err
}

// Logout revokes a session.
func (c *HTTPControlPlane) Logout(ctx context.Context, session string) error {
	return c.call(ctx, "/logout", map[string]string{"session": session}, nil)
}

// Authorize asks for a connection.
func (c *HTTPControlPlane) Authorize(ctx context.Context, session string, t Target, client string) (Grant, error) {
	var g Grant
	// enforces_actions: this gateway enforces the actions of the grant
	// (ADR-0024); the control plane issues grants without connect only to
	// gateways that say so.
	body := map[string]any{"session": session, "account": t.Account, "asset": t.Asset,
		"org": t.Org, "protocol": "ssh", "client_address": client, "enforces_actions": true, "jumps": true, "connectors": c.Connectors,
		// An asset that offers Telnet and not SSH is reached by Telnet
		// (ADR-0074).
		"telnet": true,
		// Certificate accounts sign in with the SSH certificate issued
		// for the connection (ADR-0120).
		"ssh_certificates": true,
		// The gateway holds the user while a reviewer confirms the
		// connection (ADR-0138).
		"can_confirm": true}
	if t.Relay != "" {
		body["relay_id"] = t.Relay
	}
	err := c.call(ctx, "/connections", body, &g)
	return g, err
}

// HostKey reports the host key the target presented; nil when trusted.
func (c *HTTPControlPlane) HostKey(ctx context.Context, g Grant, key string, jump bool) error {
	return c.call(ctx, "/connections/"+g.ID+"/host-key", map[string]any{"org_id": g.OrgID, "key": key, "jump": jump}, nil)
}

// RDPCertificate reports the certificate an RDP target presented, with
// the chain it sent (ADR-0135); nil when trusted.
func (c *HTTPControlPlane) RDPCertificate(ctx context.Context, g Grant, fingerprint string, chain [][]byte) error {
	return c.call(ctx, "/connections/"+g.ID+"/rdp-certificate", map[string]any{"org_id": g.OrgID, "fingerprint": fingerprint, "chain": chain}, nil)
}

// WebCertificate reports the public key of a web asset's certificate;
// nil when trusted.
func (c *HTTPControlPlane) WebCertificate(ctx context.Context, g Grant, fingerprint string) error {
	return c.call(ctx, "/connections/"+g.ID+"/web-certificate", map[string]any{"org_id": g.OrgID, "fingerprint": fingerprint}, nil)
}

// Start records that the session to the target is open.
func (c *HTTPControlPlane) Start(ctx context.Context, g Grant) error {
	return c.call(ctx, "/connections/"+g.ID+"/start", map[string]string{"org_id": g.OrgID}, nil)
}

// End records the end of the connection.
func (c *HTTPControlPlane) End(ctx context.Context, g Grant, failed bool, reason string) error {
	return c.call(ctx, "/connections/"+g.ID+"/end", map[string]any{"org_id": g.OrgID, "failed": failed, "reason": reason}, nil)
}

// Heartbeat reports that the connection is still held; terminate is true
// when an administrator asked for it to end.
//
// The answer also carries the installation's loss limit (ADR-0047): the
// last one heard is kept for LossLimit.
func (c *HTTPControlPlane) Heartbeat(ctx context.Context, g Grant) (bool, error) {
	var out struct {
		Terminate        bool `json:"terminate"`
		LossLimitSeconds *int `json:"loss_limit_seconds"`
	}
	err := c.call(ctx, "/connections/"+g.ID+"/heartbeat", map[string]string{"org_id": g.OrgID}, &out)
	if err == nil {
		c.heard.Set(out.LossLimitSeconds)
	}
	return out.Terminate, err
}

// LossLimit returns the loss limit last heard from the control plane, or
// fallback (the gateway's own setting) when none was.
func (c *HTTPControlPlane) LossLimit(fallback time.Duration) time.Duration {
	return c.heard.Or(fallback)
}

// Recording reports the recording of a session channel.
func (c *HTTPControlPlane) Recording(ctx context.Context, g Grant, r RecordingReport) error {
	body := struct {
		OrgID string `json:"org_id"`
		RecordingReport
	}{g.OrgID, r}
	return c.call(ctx, "/connections/"+g.ID+"/recordings", body, nil)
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

// Transfers reports file operations of the connection.
func (c *HTTPControlPlane) Transfers(ctx context.Context, g Grant, items []TransferItem) error {
	body := struct {
		OrgID string         `json:"org_id"`
		Items []TransferItem `json:"items"`
	}{g.OrgID, items}
	return c.call(ctx, "/connections/"+g.ID+"/transfers", body, nil)
}

// Commands reports commands of the connection.
func (c *HTTPControlPlane) Commands(ctx context.Context, g Grant, items []CommandItem) error {
	body := struct {
		OrgID string        `json:"org_id"`
		Items []CommandItem `json:"items"`
	}{g.OrgID, items}
	return c.call(ctx, "/connections/"+g.ID+"/commands", body, nil)
}

// Rotation reports what became of the password rotation of a connection
// of mode rotate (ADR-0070).
func (c *HTTPControlPlane) Rotation(ctx context.Context, g Grant, outcome, reason string) error {
	return c.call(ctx, "/connections/"+g.ID+"/rotation", map[string]string{"org_id": g.OrgID, "outcome": outcome, "reason": reason}, nil)
}

// Terminal redeems a web terminal ticket.
func (c *HTTPControlPlane) Terminal(ctx context.Context, ticket, relay string) (Grant, error) {
	var g Grant
	req := map[string]any{"ticket": ticket, "enforces_actions": true, "modes": true, "exec": true, "jumps": true,
		"connectors": c.Connectors, "desktops": c.Desktops, "web_sessions": c.WebSessions, "rotations": true, "key_rotations": true, "account_push": true, "windows_rotations": true, "telnet": true, "ssh_certificates": true}
	if relay != "" {
		req["relay_id"] = relay
	}
	err := c.call(ctx, "/terminal", req, &g)
	return g, err
}

// ClaimRotation asks for a rotation a module asked for (ADR-0077),
// waiting at most wait; found is false when none came.
func (c *HTTPControlPlane) ClaimRotation(ctx context.Context, wait time.Duration) (g Grant, found bool, err error) {
	req := map[string]any{"wait_seconds": int(wait / time.Second), "enforces_actions": true, "jumps": true, "connectors": c.Connectors,
		"key_rotations": true, "account_push": true, "windows_rotations": true, "ssh_certificates": true}
	if err := c.call(ctx, "/rotations/claim", req, &g); err != nil {
		return Grant{}, false, err
	}
	return g, g.ID != "", nil
}

// ClaimAccountScan asks for an account scan a module asked for
// (ADR-0140), waiting at most wait; found is false when none came.
func (c *HTTPControlPlane) ClaimAccountScan(ctx context.Context, wait time.Duration) (g Grant, found bool, err error) {
	req := map[string]any{"wait_seconds": int(wait / time.Second), "enforces_actions": true, "jumps": true, "connectors": c.Connectors,
		"ssh_certificates": true}
	if err := c.call(ctx, "/account-scans/claim", req, &g); err != nil {
		return Grant{}, false, err
	}
	return g, g.ID != "", nil
}

// AccountScan reports what the scan of g found.
func (c *HTTPControlPlane) AccountScan(ctx context.Context, g Grant, outcome, reason string, accounts []FoundAccount) error {
	return c.call(ctx, "/connections/"+g.ID+"/account-scan", map[string]any{"org_id": g.OrgID, "outcome": outcome, "reason": reason,
		"accounts": accounts}, nil)
}

// AttachConnector names the connector a token belongs to.
func (c *HTTPControlPlane) AttachConnector(ctx context.Context, token string) (ConnectorLink, error) {
	var l ConnectorLink
	err := c.call(ctx, "/connectors/attach", map[string]string{"token": token}, &l)
	return l, err
}

// ConnectorHostKey reports the host key a connector presented.
func (c *HTTPControlPlane) ConnectorHostKey(ctx context.Context, l ConnectorLink, key, address string) error {
	return c.call(ctx, "/connectors/host-key", map[string]string{"org_id": l.OrgID, "id": l.ID, "key": key, "address": address}, nil)
}

// ConnectorsSeen reports the links held and returns those to drop.
func (c *HTTPControlPlane) ConnectorsSeen(ctx context.Context, links []ConnectorSeen) ([]ConnectorSeen, error) {
	var out struct {
		Drop []ConnectorSeen `json:"drop"`
	}
	err := c.call(ctx, "/connectors/seen", map[string]any{"links": links}, &out)
	return out.Drop, err
}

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
