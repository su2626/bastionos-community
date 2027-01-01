// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package gatewayapi is the control plane's internal API for gateways
// (EP-SSH-01, ADR-0005 as amended): JSON over the internal mTLS listener.
// The caller is identified by its certificate; a user is identified by a
// control plane session opened for them through this API (password, then
// second factor), whose token the gateway holds for the life of the SSH
// connection and revokes at its end. Users and their failures go through
// the same slowdown, rate limits and audit trail as the web console.
package gatewayapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/datamask"
	"github.com/su2626/bastionos/libs/go/platform/losslimit"
	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/recstorage"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/clippolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/signin"
	"github.com/su2626/bastionos/services/controlplane/internal/sshkey"
)

// Prefix of every route.
const Prefix = "/internal/v1/gateway"

// Handler serves the gateway API.
type Handler struct {
	Auth    *auth.Service
	MFA     *mfa.Store // nil without a second factor service
	Connect *connect.Service
	// Authz checks that a watcher may still watch (ADR-0036); nil: no
	// live view is allowed.
	Authz *authz.Service
	// Connectors identifies site connectors (ADR-0042); nil: none can
	// attach.
	Connectors Connectors
	// Relays tells the relay entry which relays to dial (ADR-0043); nil:
	// none.
	Relays Relays
	// LossLimit returns the installation's gateway loss limit, sent with
	// every heartbeat answer (ADR-0047); nil sends none.
	LossLimit func(ctx context.Context) (*int, error)
	Log       *slog.Logger
	// Leases keeps one instance of each gateway in Community (ADR-0114);
	// nil (the Enterprise build) gives every instance its lease.
	Leases Leases
	// Peer returns the caller's verified SPIFFE ID (mtls.PeerID by default).
	Peer func(*http.Request) string
	// SignIn holds the reviews of the sign-in rules (ADR-0137); nil: a
	// sign-in held for a review cannot be waited for, and ends.
	SignIn *signin.Store
	// SSHKeys, Users and Access serve sign-ins with a user's SSH key and
	// the terminal menu (ADR-0161); nil: neither is open.
	SSHKeys *sshkey.Service
	Users   *iam.Store
	Access  *access.Store
	// RecordingStorage tells where recordings are to be stored (ADR-0166);
	// nil: in the installation's own storage.
	RecordingStorage func(ctx context.Context) (recstorage.Location, error)
}

// Register adds the routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+Prefix+"/login", h.login)
	mux.HandleFunc("POST "+Prefix+"/mfa", h.secondFactor)
	mux.HandleFunc("POST "+Prefix+"/logout", h.logout)
	mux.HandleFunc("POST "+Prefix+"/ssh-key/check", h.sshKeyCheck)
	mux.HandleFunc("POST "+Prefix+"/ssh-key/login", h.sshKeyLogin)
	mux.HandleFunc("POST "+Prefix+"/targets", h.targets)
	mux.HandleFunc("POST "+Prefix+"/session", h.sessionInUse)
	mux.HandleFunc("POST "+Prefix+"/sign-in/wait", h.signInWait)
	mux.HandleFunc("POST "+Prefix+"/connection-confirmation/wait", h.confirmationWait)
	mux.HandleFunc("POST "+Prefix+"/connections", h.authorize)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/host-key", h.hostKey)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/rdp-certificate", h.rdpCertificate)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/web-certificate", h.webCertificate)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/sqlserver-certificate", h.sqlserverCertificate)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/start", h.start)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/end", h.end)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/heartbeat", h.heartbeat)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/recordings", h.recording)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/transfers", h.transfers)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/commands", h.commands)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/command-reviews", h.requestReview)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/command-reviews/{rid}/wait", h.waitReview)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/rotation", h.rotation)
	mux.HandleFunc("POST "+Prefix+"/rotations/claim", h.claimRotation)
	mux.HandleFunc("POST "+Prefix+"/account-scans/claim", h.claimAccountScan)
	mux.HandleFunc("POST "+Prefix+"/connections/{id}/account-scan", h.accountScanResult)
	mux.HandleFunc("POST "+Prefix+"/terminal", h.terminal)
	mux.HandleFunc("POST "+Prefix+"/database", h.database)
	mux.HandleFunc("POST "+Prefix+"/database/oracle-route", h.oracleRoute)
	mux.HandleFunc("POST "+Prefix+"/connectors/attach", h.connectorAttach)
	mux.HandleFunc("POST "+Prefix+"/connectors/host-key", h.connectorHostKey)
	mux.HandleFunc("POST "+Prefix+"/connectors/seen", h.connectorsSeen)
	mux.HandleFunc("POST "+Prefix+"/relays/sync", h.relaysSync)
	mux.HandleFunc("POST "+LeasePath, h.lease)
	mux.HandleFunc("POST "+Prefix+recstorage.Path, h.recordingStorage)
	h.registerMonitors(mux)
	h.registerShares(mux)
}

// Error codes of the API (the "code" of an error body).
const (
	CodeBadRequest         = "BAD_REQUEST"
	CodeForbidden          = "FORBIDDEN"
	CodeInvalidCredentials = "INVALID_CREDENTIALS" // #nosec G101 -- an error code, not a credential
	CodeRateLimited        = "RATE_LIMITED"
	CodeSSORequired        = "SSO_REQUIRED" // sign in to the console first (ADR-0161)
	// CodePasswordExpired: to change in the directory first.
	CodePasswordExpired = "PASSWORD_EXPIRED"
	CodeInvalidCode     = "INVALID_CODE"
	CodeUnauthenticated = "UNAUTHENTICATED"
	CodeEnrollRequired  = "MFA_ENROLL_REQUIRED"
	// CodeRelayRefused: the access relay is not active, or the user may
	// no longer work through it (ADR-0043).
	CodeRelayRefused    = "RELAY_REFUSED"
	CodeUnavailable     = "UNAVAILABLE"
	CodeTargetNotFound  = "TARGET_NOT_FOUND"
	CodeAmbiguousTarget = "AMBIGUOUS_TARGET"
	CodeAccessDenied    = "ACCESS_DENIED"
	CodeNoSecret        = "NO_SECRET"
	CodeGatewayOutdated = "GATEWAY_OUTDATED"
	CodeHostKeyMismatch = "HOST_KEY_MISMATCH"
	// CodeCertificateMismatch: an RDP server presented another
	// certificate than the one trusted (ADR-0083).
	CodeCertificateMismatch = "CERTIFICATE_MISMATCH"
	CodeState               = "CONNECTION_STATE"
	// CodeConfirmationRequired: the connection waits for a reviewer's
	// confirmation (ADR-0138).
	CodeConfirmationRequired = "CONFIRMATION_REQUIRED"
	CodeConnectorToken       = "CONNECTOR_TOKEN" // #nosec G101 -- an error code, not a credential
)

// Error is an error body.
type Error struct {
	Code   string `json:"code"`
	Reason string `json:"reason,omitempty"`
	// The confirmation a connection waits for (CodeConfirmationRequired,
	// ADR-0138).
	ReviewID  *uuid.UUID `json:"review_id,omitempty"`
	OrgID     *uuid.UUID `json:"org_id,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// LoginRequest opens a session for a user with a password.
type LoginRequest struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	ClientAddress string `json:"client_address"`
	// RelayID is the access relay the user came through (ADR-0043).
	RelayID string `json:"relay_id,omitempty"`
}

// SessionResponse is a session opened for a user. MFAState is "complete"
// or "verify" (a code is needed next).
type SessionResponse struct {
	Session  string    `json:"session"`
	MFAState string    `json:"mfa_state"`
	UserID   uuid.UUID `json:"user_id"`
	Username string    `json:"username"`
}

// CodeRequest completes a session's second factor.
type CodeRequest struct {
	Session       string `json:"session"`
	Code          string `json:"code"`
	ClientAddress string `json:"client_address"`
}

// LogoutRequest revokes a session.
type LogoutRequest struct {
	Session string `json:"session"`
}

// ConnectionRequest asks for a connection on behalf of a session's user.
type ConnectionRequest struct {
	Session       string `json:"session"`
	Account       string `json:"account"`
	Asset         string `json:"asset"`
	Org           string `json:"org,omitempty"`
	Protocol      string `json:"protocol"`
	ClientAddress string `json:"client_address"`
	// EnforcesActions: the gateway enforces the actions of the grant
	// (ADR-0024). Gateways of a previous version do not send it.
	EnforcesActions bool `json:"enforces_actions,omitempty"`
	// Jumps: the gateway goes through a zone's jump host (ADR-0040).
	Jumps bool `json:"jumps,omitempty"`
	// Connectors: the gateway reaches assets through site connectors
	// (ADR-0042).
	Connectors bool `json:"connectors,omitempty"`
	// RelayID is the access relay the connection came through (ADR-0043),
	// empty from inside; it must be the one of the session.
	RelayID string `json:"relay_id,omitempty"`
	// Telnet: the gateway reaches Telnet targets (ADR-0074). An asset
	// that offers Telnet and not SSH is then reached by Telnet.
	Telnet bool `json:"telnet,omitempty"`
	// SSHCertificates: the gateway signs in certificate accounts with the
	// SSH certificate issued for the connection (ADR-0120).
	SSHCertificates bool `json:"ssh_certificates,omitempty"`
	// CanConfirm: the gateway holds the user while a reviewer confirms
	// the connection (ADR-0138), following the review it is answered
	// with; without it such a connection is refused.
	CanConfirm bool `json:"can_confirm,omitempty"`
}

// Jump is the jump host a grant goes through (ADR-0040).
type Jump struct {
	AssetID            uuid.UUID             `json:"asset_id"`
	AccountID          uuid.UUID             `json:"account_id"`
	AssetName          string                `json:"asset_name"`
	Address            string                `json:"address"`
	Port               int                   `json:"port"`
	Username           string                `json:"username"`
	CredentialType     string                `json:"credential_type"`
	Credential         openbao.WrappedSecret `json:"credential"`
	CredentialTemplate *uuid.UUID            `json:"credential_template_id,omitempty"`
	// SSHCertificate is the jump account's SSH certificate for this
	// connection when its credential type is certificate (ADR-0120).
	SSHCertificate *openbao.WrappedSSHCertificate `json:"ssh_certificate,omitempty"`
	HostKey        string                         `json:"host_key,omitempty"`
}

// Grant is an allowed connection.
type Grant struct {
	ID             uuid.UUID             `json:"id"`
	OrgID          uuid.UUID             `json:"org_id"`
	AssetID        uuid.UUID             `json:"asset_id"`
	AccountID      uuid.UUID             `json:"account_id"`
	AssetName      string                `json:"asset_name"`
	Address        string                `json:"address"`
	Port           int                   `json:"port"`
	Username       string                `json:"username"`
	CredentialType string                `json:"credential_type"`
	Credential     openbao.WrappedSecret `json:"credential"`
	// ClientCertificate is the wrapped client certificate of a database
	// connection on a certificate account (ADR-0090); Credential is then
	// empty without a password.
	ClientCertificate *openbao.WrappedCertificate `json:"client_certificate,omitempty"`
	// SSHCertificate is the key and SSH certificate issued for an SSH
	// connection on a certificate account (ADR-0120), wrapped; Credential
	// is then empty without a password.
	SSHCertificate *openbao.WrappedSSHCertificate `json:"ssh_certificate,omitempty"`
	// CredentialTemplate names the reusable account whose shared secret
	// the credential is; absent when it is the account's own (ADR-0028).
	CredentialTemplate *uuid.UUID `json:"credential_template_id,omitempty"`
	HostKey            string     `json:"host_key,omitempty"`
	Actions            []string   `json:"actions"`
	// Protocol is how the gateway reaches the target: "telnet" for a
	// Telnet target (ADR-0074); absent for SSH.
	Protocol string `json:"protocol,omitempty"`
	// Mode is what a web terminal opens: "ssh" (a shell), "sftp" (files),
	// "exec" (an ad hoc command), "rdp" or "vnc" (a remote desktop,
	// ADR-0067); absent for an SSH client.
	Mode string `json:"mode,omitempty"`
	// Command is what a grant of mode exec runs: the command of the ad hoc
	// run, never one the browser sends (ADR-0035).
	Command string `json:"command,omitempty"`
	// CommandPolicies apply to the connection, in the order they are
	// tried (ADR-0034); a gateway refuses a connection whose policies it
	// cannot read.
	CommandPolicies []cmdpolicy.Rule `json:"command_policies"`
	// MaskingPolicies apply to a connection of the SQL workbench, in the
	// order they are tried (ADR-0108); absent when none does.
	MaskingPolicies []datamask.Rule `json:"masking_policies,omitempty"`
	// Clipboard is what the clipboard policies decide for a remote
	// desktop (ADR-0160); absent for other protocols, and an operation
	// not decided follows the actions.
	Clipboard *Clipboard `json:"clipboard,omitempty"`
	// Jump is set when the asset is reached through a zone's jump host.
	Jump *Jump `json:"jump,omitempty"`
	// Connector is set when the asset is reached through a site connector
	// (ADR-0042): the gateway dials Address through a link it holds.
	Connector *ConnectorRef `json:"connector,omitempty"`
	// Rotation is set for a grant of mode rotate (ADR-0070): the password
	// to set on the target, at the account's own secret path.
	Rotation *RotationGrant `json:"rotation,omitempty"`
	// AccountScan is set for a grant of mode scan (ADR-0140): the scan
	// the gateway reports on.
	AccountScan *ScanGrant `json:"account_scan,omitempty"`
	// Web is set for a grant of mode web (ADR-0125): how the browser opens
	// the asset.
	Web       *WebTarget `json:"web,omitempty"`
	ExpiresAt time.Time  `json:"expires_at"`
}

// WebTarget is what a grant of mode web opens (ADR-0125).
type WebTarget struct {
	Scheme string `json:"scheme"`
	Path   string `json:"path"`
	// Certificate is the public key of the asset's certificate trusted on
	// first use, absent before.
	Certificate string   `json:"certificate,omitempty"`
	Login       WebLogin `json:"login"`
}

// WebLogin is how the browser signs in: form, basic or none, with the
// form's selectors.
type WebLogin struct {
	Mode             string `json:"mode"`
	UsernameSelector string `json:"username_selector,omitempty"`
	PasswordSelector string `json:"password_selector,omitempty"`
	SubmitSelector   string `json:"submit_selector,omitempty"`
}

// RotationGrant is the rotation a grant of mode rotate makes.
type RotationGrant struct {
	ID          uuid.UUID             `json:"id"`
	NewPassword openbao.WrappedSecret `json:"new_password"`
	// Push is set when the secret is pushed (ADR-0086): the grant's
	// account is the privileged one the gateway signs in as, and Push the
	// account whose secret it sets. Only a gateway that declared
	// account_push gets one.
	Push *PushAccount `json:"push,omitempty"`
	// Method is how the gateway makes it (ADR-0139): passwd, windows or
	// database; Protocol, what it signs in with (a database's protocol).
	Method   string `json:"method,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

// PushAccount is the account a pushed secret is set for.
type PushAccount struct {
	// AccountID is the account whose secret is set: the new secret is at
	// its own secret path.
	AccountID      uuid.UUID `json:"account_id"`
	Username       string    `json:"username"`
	CredentialType string    `json:"credential_type"`
	// Create: the gateway creates the account on the target when it does
	// not exist.
	Create bool `json:"create,omitempty"`
	// ServiceAccount: the account is a service account (ADR-0153); the
	// gateway grants it sudo on the target (a file in /etc/sudoers.d).
	ServiceAccount bool `json:"service_account,omitempty"`
}

func pushAccount(p *connect.Push) *PushAccount {
	if p == nil {
		return nil
	}
	return &PushAccount{AccountID: p.Account, Username: p.Username, CredentialType: p.CredentialType, Create: p.Create,
		ServiceAccount: p.ServiceAccount}
}

// RotationClaimRequest asks for a rotation a module asked for (ADR-0077),
// waiting at most WaitSeconds (0 to MaxRotationWait) for one. Only a
// gateway that changes passwords asks; Jumps and Connectors are as for
// ConnectionRequest.
type RotationClaimRequest struct {
	WaitSeconds     int  `json:"wait_seconds"`
	EnforcesActions bool `json:"enforces_actions"`
	Jumps           bool `json:"jumps,omitempty"`
	Connectors      bool `json:"connectors,omitempty"`
	// KeyRotations: the gateway rotates SSH keys too (ADR-0085); without
	// it, key rotations are left for another gateway.
	KeyRotations bool `json:"key_rotations,omitempty"`
	// AccountPush: the gateway pushes secrets through a privileged
	// account (ADR-0086); without it, pushes are left for another gateway.
	AccountPush bool `json:"account_push,omitempty"`
	// SSHCertificates: as for ConnectionRequest (ADR-0120).
	SSHCertificates bool `json:"ssh_certificates,omitempty"`
	// WindowsRotations: the SSH gateway rotates Windows passwords
	// (ADR-0139); without it, Windows rotations are left for another.
	WindowsRotations bool `json:"windows_rotations,omitempty"`
	// DatabaseProtocols: the protocols a database gateway rotates
	// (ADR-0139). A database gateway is handed database rotations only,
	// and an SSH gateway none, whatever this says.
	DatabaseProtocols []string `json:"database_protocols,omitempty"`
}

// MaxRotationWait is the longest one claim waits; the gateway asks again.
const MaxRotationWait = 20

// RotationRequest reports what became of the rotation of a connection of
// mode rotate: succeeded (the target took the new password and it signs
// in), failed (the target kept the old one) or uncertain.
type RotationRequest struct {
	OrgID   uuid.UUID `json:"org_id"`
	Outcome string    `json:"outcome"`
	Reason  string    `json:"reason,omitempty"`
}

// ConnectorRef names the site connector a grant goes through.
type ConnectorRef struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// HostKeyRequest reports the host key a target presented.
type HostKeyRequest struct {
	OrgID uuid.UUID `json:"org_id"`
	Key   string    `json:"key"`
	// Jump: the key is the jump host's (ADR-0040), not the asset's.
	Jump bool `json:"jump,omitempty"`
}

// RDPCertificateRequest reports the certificate an RDP server presented
// (ADR-0083): the SHA-256 fingerprint of its DER, lowercase hex pairs
// separated by colons.
type RDPCertificateRequest struct {
	OrgID       uuid.UUID `json:"org_id"`
	Fingerprint string    `json:"fingerprint"`
	// Chain is what an RDP server sent, its own certificate first (DER,
	// base64 in JSON), for an asset checked against authorities
	// (ADR-0135).
	Chain [][]byte `json:"chain,omitempty"`
}

// HeartbeatResponse tells the gateway whether an administrator asked for
// the connection to end (EP-SSH-05).
type HeartbeatResponse struct {
	Terminate bool `json:"terminate"`
	// LossLimitSeconds is the installation's loss limit (ADR-0047): how
	// long the gateway keeps open connections while its heartbeats go
	// unanswered, 0 for ever, -1 (losslimit.Own) for the gateway's own
	// setting. Absent when the control plane cannot tell: the gateway
	// keeps the last value it heard.
	LossLimitSeconds *int `json:"loss_limit_seconds,omitempty"`
}

// RecordingRequest reports the recording of one session channel, once its
// object is uploaded (or its upload failed) (EP-SSH-04).
type RecordingRequest struct {
	OrgID         uuid.UUID `json:"org_id"`
	Channel       int       `json:"channel"`
	Failed        bool      `json:"failed,omitempty"`
	KeyCiphertext string    `json:"key_ciphertext"`
	Size          int64     `json:"size"`
	SHA256        string    `json:"sha256,omitempty"`
	StartedAt     time.Time `json:"started_at"`
	EndedAt       time.Time `json:"ended_at"`
	// StorageID is the storage chosen in the console it was sent to
	// (ADR-0166).
	StorageID uuid.UUID `json:"storage_id,omitzero"`
}

// TransferItem is one file operation of an SFTP channel (EP-SSH-03).
type TransferItem struct {
	ID         uuid.UUID `json:"id"`
	Channel    int       `json:"channel"`
	Operation  string    `json:"operation"`
	Path       string    `json:"path"`
	TargetPath string    `json:"target_path,omitempty"`
	Bytes      int64     `json:"bytes,omitempty"`
	SHA256     string    `json:"sha256,omitempty"`
	Outcome    string    `json:"outcome"`
	StartedAt  time.Time `json:"started_at"`
	EndedAt    time.Time `json:"ended_at"`
	// Copy is set on both sides of a copy between two assets.
	Copy *TransferCopy `json:"copy,omitempty"`
}

// TransferCopy ties one side of a copy to the other: an ID both report,
// and the other side's connection and file.
type TransferCopy struct {
	ID         uuid.UUID `json:"id"`
	Connection uuid.UUID `json:"connection_id"`
	Path       string    `json:"path"`
}

// TransfersRequest reports file operations once they end.
type TransfersRequest struct {
	OrgID uuid.UUID      `json:"org_id"`
	Items []TransferItem `json:"items"`
}

// DatabaseRequest asks for a connection of a database client, which gave
// a connection token as its password (ADR-0032).
type DatabaseRequest struct {
	Token         string `json:"token"`
	User          string `json:"user"`
	Protocol      string `json:"protocol"`
	ClientAddress string `json:"client_address"`
	// ClientCertificates: the gateway presents client certificates to
	// servers (ADR-0090). Gateways of a previous version do not send it,
	// and a certificate account is refused to them.
	ClientCertificates bool `json:"client_certificates,omitempty"`
	// OracleRoute is the service name an Oracle client connected to: its
	// token is redeemed with it (ADR-0110).
	OracleRoute string `json:"oracle_route,omitempty"`
	// Masks: the gateway masks the SQL workbench's results with the
	// grant's masking policies (ADR-0108). A connection masking policies
	// apply to is refused to a gateway that does not.
	Masks bool `json:"masks,omitempty"`
}

// TerminalRequest redeems a terminal ticket handed to the browser.
type TerminalRequest struct {
	Ticket          string `json:"ticket"`
	EnforcesActions bool   `json:"enforces_actions"`
	// Modes: the gateway opens what the grant's mode says. A ticket for
	// files is refused to a gateway that does not, which would open a
	// shell.
	Modes bool `json:"modes"`
	// Exec: the gateway runs the command of a grant of mode exec. An ad
	// hoc ticket is refused to a gateway that does not.
	Exec bool `json:"exec"`
	// Desktops: the gateway opens remote desktops (modes rdp and vnc,
	// ADR-0067). A desktop ticket is refused to a gateway that does not.
	Desktops bool `json:"desktops,omitempty"`
	// WebSessions: the gateway opens web assets in isolated browsers (mode
	// web, ADR-0125). A web ticket is refused to a gateway that does not.
	WebSessions bool `json:"web_sessions,omitempty"`
	// Rotations: the gateway changes passwords (mode rotate, ADR-0070). A
	// rotation ticket is refused to a gateway that does not.
	Rotations bool `json:"rotations,omitempty"`
	// KeyRotations: the gateway rotates SSH keys too (ADR-0085). The
	// rotation of a key account is refused to a gateway that does not.
	KeyRotations bool `json:"key_rotations,omitempty"`
	// AccountPush: the gateway pushes secrets through a privileged
	// account (ADR-0086). A pushed rotation is refused to a gateway that
	// does not: it would change the privileged account's own secret.
	AccountPush bool `json:"account_push,omitempty"`
	// WindowsRotations: the gateway rotates Windows passwords (ADR-0139).
	// The rotation of a Windows account is refused to a gateway that does
	// not: it would run passwd.
	WindowsRotations bool `json:"windows_rotations,omitempty"`
	// Telnet: the gateway opens shells on Telnet targets (mode telnet,
	// ADR-0074). A Telnet ticket is refused to a gateway that does not.
	Telnet bool `json:"telnet,omitempty"`
	// SSHCertificates: as for ConnectionRequest (ADR-0120).
	SSHCertificates bool `json:"ssh_certificates,omitempty"`
	// Jumps and Connectors: as for ConnectionRequest.
	Jumps      bool `json:"jumps,omitempty"`
	Connectors bool `json:"connectors,omitempty"`
	// RelayID is the access relay the browser came through (ADR-0043),
	// empty from inside: it must be the relay of the ticket's session.
	RelayID string `json:"relay_id,omitempty"`
}

// CommandItem is one command of a session channel (EP-SSH-06), or the
// exit status of one already reported.
type CommandItem struct {
	ID         uuid.UUID  `json:"id"`
	Channel    int        `json:"channel"`
	Source     string     `json:"source"`
	Command    string     `json:"command"`
	Redacted   bool       `json:"redacted,omitempty"`
	Truncated  bool       `json:"truncated,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	ExitStatus *int       `json:"exit_status,omitempty"`
	EndedAt    *time.Time `json:"ended_at,omitempty"`
	// Policy is the command policy that matched (ADR-0034).
	Policy *CommandPolicyRef `json:"policy,omitempty"`
	// TypedBy are the invitees who typed in the line (ADR-0037).
	TypedBy []uuid.UUID `json:"typed_by,omitempty"`
	// ReviewID is the review a review policy held the command for
	// (ADR-0076); the control plane reads what it decided.
	ReviewID *uuid.UUID `json:"review_id,omitempty"`
	// Broadcast is the broadcast of the web terminal the line was entered
	// in (ADR-0148).
	Broadcast *uuid.UUID `json:"broadcast,omitempty"`
}

// ReviewRequest asks for a command a review policy matched to be held
// for one of the policy's reviewers (ADR-0076).
type ReviewRequest struct {
	OrgID    uuid.UUID        `json:"org_id"`
	Channel  int              `json:"channel"`
	Source   string           `json:"source"`
	Command  string           `json:"command"`
	Redacted bool             `json:"redacted,omitempty"`
	Policy   CommandPolicyRef `json:"policy"`
	// TypedBy are the invitees who typed in the line so far; none of
	// them may approve it.
	TypedBy []uuid.UUID `json:"typed_by,omitempty"`
}

// ReviewWaitRequest waits for a review to be decided, at most
// WaitSeconds (1 to MaxReviewWait).
type ReviewWaitRequest struct {
	OrgID       uuid.UUID `json:"org_id"`
	WaitSeconds int       `json:"wait_seconds"`
}

// MaxReviewWait is the longest one wait for a review lasts; the gateway
// asks again until the review ends.
const MaxReviewWait = 20

// ReviewResponse is a review's status: pending, approved, denied or
// expired. Only approved lets the command run.
type ReviewResponse struct {
	ID        uuid.UUID `json:"id"`
	Status    string    `json:"status"`
	ExpiresAt time.Time `json:"expires_at"`
	// Reviewer and Comment: who decided, and why, for the user.
	Reviewer string `json:"reviewer,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

// CommandPolicyRef names the command policy that decided a command, as
// the gateway applied it.
type CommandPolicyRef struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	Version int       `json:"version"`
	Action  string    `json:"action"`
}

// CommandsRequest reports commands before their result reaches the user.
type CommandsRequest struct {
	OrgID uuid.UUID     `json:"org_id"`
	Items []CommandItem `json:"items"`
}

// StateRequest moves a connection on.
type StateRequest struct {
	OrgID  uuid.UUID `json:"org_id"`
	Failed bool      `json:"failed,omitempty"`
	Reason string    `json:"reason,omitempty"`
}

const maxBody = 64 << 10

func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	if v == nil {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, reason string) {
	write(w, status, Error{Code: code, Reason: reason})
}

// gateway returns the caller's identity when it is the SSH gateway.
func (h *Handler) gateway(w http.ResponseWriter, r *http.Request) (string, bool) {
	return h.gatewayOf(w, r, mtls.SSHGateway)
}

// gatewayOf identifies the calling gateway, which must be of one of kinds
// (mtls.SSHGateway, mtls.DBGateway).
func (h *Handler) gatewayOf(w http.ResponseWriter, r *http.Request, kinds ...string) (string, bool) {
	peer := h.Peer
	if peer == nil {
		peer = func(r *http.Request) string { return mtls.PeerID(r.TLS) }
	}
	id := peer(r)
	u, err := url.Parse(id)
	if err == nil && u.Scheme == "spiffe" {
		for _, k := range kinds {
			if u.Path == "/"+k || strings.HasPrefix(u.Path, "/"+k+"/") {
				return id, true
			}
		}
	}
	fail(w, http.StatusForbidden, CodeForbidden, "")
	return "", false
}

// isKind reports whether the workload ID id, which gatewayOf accepted, is
// of kind.
func isKind(id, kind string) bool {
	u, err := url.Parse(id)
	return err == nil && (u.Path == "/"+kind || strings.HasPrefix(u.Path, "/"+kind+"/"))
}

// Headers by which a gateway replica names itself and says where the other
// replicas reach it (ADR-0038).
const (
	HeaderInstance = "X-Bastion-Gateway-Instance"
	HeaderPeer     = "X-Bastion-Gateway-Peer"
)

// replica returns the instance name and peer URL a gateway sent, or ""
// for what is missing or malformed: routing data, never authorization.
func replica(r *http.Request) (instance, peer string) {
	instance = r.Header.Get(HeaderInstance)
	if len(instance) > 255 || strings.ContainsFunc(instance, unicode.IsControl) {
		instance = ""
	}
	peer = r.Header.Get(HeaderPeer)
	if u, err := url.Parse(peer); err != nil || u.Scheme != "https" || u.Host == "" || len(peer) > 2048 ||
		strings.ContainsFunc(peer, func(c rune) bool { return unicode.IsControl(c) || unicode.IsSpace(c) }) {
		peer = ""
	}
	return instance, peer
}

// decode reads a JSON body into v; unknown fields are refused.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return false
	}
	return true
}

func clientOf(addr string) (auth.Client, netip.Addr, bool) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return auth.Client{}, netip.Addr{}, false
	}
	a = a.Unmap()
	return auth.Client{Address: a.String(), UserAgent: "BastionOS ssh-gateway", SSH: true}, a, true
}

func (h *Handler) internal(w http.ResponseWriter, err error) {
	h.Log.Error("gateway API", "error", err.Error())
	fail(w, http.StatusInternalServerError, "INTERNAL", "")
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.gateway(w, r); !ok {
		return
	}
	var req LoginRequest
	if !decode(w, r, &req) {
		return
	}
	c, _, ok := clientOf(req.ClientAddress)
	if !ok || req.Username == "" || req.Password == "" || len(req.RelayID) > 64 {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	if !h.throughRelay(w, r, req.RelayID, "local", req.Username, &c) {
		return
	}
	cookie, p, err := h.Auth.Login(r.Context(), req.Username, req.Password, c)
	h.signedIn(w, r, cookie, p, err)
}

// throughRelay sets the relay a sign-in by method came through, if any. It
// reports whether the sign-in may continue; otherwise it has answered.
func (h *Handler) throughRelay(w http.ResponseWriter, r *http.Request, relayID, method, username string, c *auth.Client) bool {
	if relayID == "" {
		return true
	}
	// From outside (ADR-0043): through an active relay of an active
	// organization only, or the password is not even checked. The rest
	// (an external member of the relay's organization, with a second
	// factor) is checked by the sign-in itself.
	// A refusal is audited like any refused sign-in, with the name typed
	// and the relay; never the password.
	if relay, err := uuid.Parse(relayID); err == nil {
		org, err := h.Auth.RelayOrg(r.Context(), relay)
		if err != nil {
			h.internal(w, err)
			return false
		}
		if org != uuid.Nil {
			c.Relay = relay
			return true
		}
	}
	if err := h.Auth.Refused(r.Context(), method, "relay refused", nil, username, map[string]any{"relay_id": relayID}, *c); err != nil &&
		!errors.Is(err, auth.ErrInvalidCredentials) {
		h.internal(w, err)
		return false
	}
	h.Log.Info("sign-in through an access relay refused", "relay_id", relayID, "client_address", c.Address)
	fail(w, http.StatusForbidden, CodeRelayRefused, "")
	return false
}

// signedIn answers a sign-in with the session it opened, or with why it
// was refused.
func (h *Handler) signedIn(w http.ResponseWriter, r *http.Request, cookie string, p auth.Principal, err error) {
	switch {
	case errors.Is(err, auth.ErrRateLimited):
		fail(w, http.StatusTooManyRequests, CodeRateLimited, "")
		return
	case errors.Is(err, auth.ErrSSOFirst):
		fail(w, http.StatusForbidden, CodeSSORequired, "")
		return
	case errors.Is(err, auth.ErrPasswordExpired):
		fail(w, http.StatusForbidden, CodePasswordExpired, "")
		return
	case errors.Is(err, auth.ErrInvalidCredentials):
		fail(w, http.StatusUnauthorized, CodeInvalidCredentials, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	}
	if p.MFA == auth.MFAEnroll {
		// The authenticator app is set up in the web console only.
		if err := h.Auth.Logout(r.Context(), p.Session); err != nil {
			h.internal(w, err)
			return
		}
		fail(w, http.StatusForbidden, CodeEnrollRequired, "")
		return
	}
	write(w, http.StatusOK, SessionResponse{Session: cookie, MFAState: p.MFA, UserID: p.User.ID, Username: p.User.Username})
}

func (h *Handler) secondFactor(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.gateway(w, r); !ok {
		return
	}
	var req CodeRequest
	if !decode(w, r, &req) {
		return
	}
	c, _, ok := clientOf(req.ClientAddress)
	if !ok || req.Code == "" {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	ctx := r.Context()
	p, err := h.Auth.AuthenticateGateway(ctx, req.Session)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	case p.MFA != auth.MFAVerify || h.MFA == nil:
		fail(w, http.StatusConflict, CodeState, "")
		return
	}
	release, err := h.Auth.BeginCode(p, c)
	if err != nil { // too many wrong codes of this user
		fail(w, http.StatusTooManyRequests, CodeRateLimited, "")
		return
	}
	defer release()
	if !h.Auth.AllowAttempt(c) {
		fail(w, http.StatusTooManyRequests, CodeRateLimited, "")
		return
	}
	proof, err := h.MFA.PrepareCode(ctx, p.User, req.Code, true)
	if err == nil {
		// An SSH client cannot answer with a security key: the session is
		// marked, and is not asked for one (ADR-0062).
		c.Terminal = true
		var cookie string
		var next auth.Principal
		cookie, next, err = h.Auth.CompleteMFA(ctx, p, c, proof.Method, proof.Commit)
		if err == nil {
			write(w, http.StatusOK, SessionResponse{Session: cookie, MFAState: next.MFA, UserID: next.User.ID, Username: next.User.Username})
			return
		}
	}
	switch {
	case errors.Is(err, mfa.ErrInvalidCode):
		// Counted and slowed down, like a wrong password.
		if err := h.Auth.SecondFactorFailed(ctx, p, c); err != nil {
			h.internal(w, err)
			return
		}
		fail(w, http.StatusUnauthorized, CodeInvalidCode, "")
	case errors.Is(err, auth.ErrSessionEnded), errors.Is(err, mfa.ErrNotEnrolled):
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
	case errors.Is(err, mfa.ErrUnavailable):
		h.Log.Warn("second factor unavailable", "error", err.Error())
		fail(w, http.StatusServiceUnavailable, CodeUnavailable, "")
	default:
		h.internal(w, err)
	}
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.gateway(w, r); !ok {
		return
	}
	var req LogoutRequest
	if !decode(w, r, &req) {
		return
	}
	p, err := h.Auth.AuthenticateGateway(r.Context(), req.Session)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		write(w, http.StatusNoContent, nil) // already ended
		return
	case err != nil:
		h.internal(w, err)
		return
	}
	if err := h.Auth.Logout(r.Context(), p.Session); err != nil {
		h.internal(w, err)
		return
	}
	write(w, http.StatusNoContent, nil)
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	gw, ok := h.gateway(w, r)
	inst, peer := replica(r)
	if !ok {
		return
	}
	var req ConnectionRequest
	if !decode(w, r, &req) {
		return
	}
	_, addr, ok := clientOf(req.ClientAddress)
	if !ok || req.Protocol != "ssh" || req.Account == "" || req.Asset == "" {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	ctx := r.Context()
	p, err := h.Auth.AuthenticateGateway(ctx, req.Session)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	case p.MFA != auth.MFAComplete:
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	}
	relay, ok := h.sessionRelay(w, r, p, req.RelayID)
	if !ok {
		return
	}
	g, err := h.Connect.Authorize(ctx, connect.Request{User: p.User, Session: p.Session.ID,
		Target:   connect.Target{Account: req.Account, Asset: req.Asset, Org: req.Org},
		Protocol: req.Protocol, Gateway: gw, Client: addr, EnforcesActions: req.EnforcesActions, Jumps: req.Jumps,
		Connectors: req.Connectors, Instance: inst, Peer: peer, Relay: relay, Telnet: req.Telnet, SSHCertificates: req.SSHCertificates,
		CanConfirm: req.CanConfirm})
	h.grantResult(w, gw, p.User.ID, g, err, "")
}

// sessionRelay checks that a connection came through the relay of its
// session (ADR-0043): a session opened through a relay serves only
// connections through that relay, and a session opened inside only
// connections from inside. For a session of a relay, it checks again that
// its user may work through it (the relay may have been disabled, or the
// user marked internal or frozen, since sign-in), and returns the relay
// for the decision. It reports whether the request may continue;
// otherwise it has answered.
func (h *Handler) sessionRelay(w http.ResponseWriter, r *http.Request, p auth.Principal, through string) (*connect.Relay, bool) {
	sessionRelay := ""
	if p.Session.RelayID != nil {
		sessionRelay = p.Session.RelayID.String()
	}
	if through != sessionRelay {
		h.Log.Warn("connection refused: not through the relay of its session", "user_id", p.User.ID,
			"relay_id", through, "session_relay_id", sessionRelay)
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return nil, false
	}
	if p.Session.RelayID == nil {
		return nil, true
	}
	org, reason, err := h.Auth.RelayCheck(r.Context(), p.User.ID, *p.Session.RelayID)
	if err != nil {
		h.internal(w, err)
		return nil, false
	}
	if reason != "" {
		h.Log.Info("connection through an access relay refused", "user_id", p.User.ID, "relay_id", sessionRelay, "reason", reason)
		fail(w, http.StatusForbidden, CodeRelayRefused, "")
		return nil, false
	}
	return &connect.Relay{ID: *p.Session.RelayID, Org: org}, true
}

// claimRotation hands the gateway the oldest rotation a module asked for
// (ADR-0077), as a grant of mode rotate decided for the user it runs as,
// or 204 when none came within the wait.
func (h *Handler) claimRotation(w http.ResponseWriter, r *http.Request) {
	gw, ok := h.gatewayOf(w, r, mtls.SSHGateway, mtls.DBGateway)
	inst, peer := replica(r)
	if !ok {
		return
	}
	var req RotationClaimRequest
	if !decode(w, r, &req) {
		return
	}
	database := isKind(gw, mtls.DBGateway)
	if req.WaitSeconds < 0 || req.WaitSeconds > MaxRotationWait || len(req.DatabaseProtocols) > 16 || (!database && len(req.DatabaseProtocols) > 0) {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	ctx := r.Context()
	deadline := time.Now().Add(time.Duration(req.WaitSeconds) * time.Second)
	for {
		c, found, err := h.Connect.ClaimRotation(ctx, connect.Request{Gateway: gw, Instance: inst, Peer: peer,
			EnforcesActions: req.EnforcesActions, Jumps: req.Jumps, Connectors: req.Connectors, KeyRotations: req.KeyRotations,
			AccountPush: req.AccountPush, SSHCertificates: req.SSHCertificates, WindowsRotations: req.WindowsRotations && !database,
			DatabaseRotations: database, DatabaseProtocols: req.DatabaseProtocols})
		if err != nil {
			h.internal(w, err)
			return
		}
		if found {
			h.Log.Info("rotation claimed", "rotation_id", c.Rotation.ID, "org_id", c.Rotation.Org, "module", c.Rotation.Module,
				"gateway", gw)
			h.grantResultWith(w, gw, c.Rotation.RequestedBy, c.Grant, nil, connect.ModeRotate,
				&RotationGrant{ID: c.Rotation.ID, NewPassword: c.NewPassword, Push: pushAccount(c.Push), Method: c.Method,
					Protocol: c.Protocol})
			return
		}
		left := time.Until(deadline)
		if left <= 0 {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(time.Second, left)):
		}
	}
}

// terminal redeems a terminal ticket (EP-SSH-02): the connection is
// decided for the session that asked for the ticket, from the address it
// asked from.
func (h *Handler) terminal(w http.ResponseWriter, r *http.Request) {
	gw, ok := h.gateway(w, r)
	inst, peer := replica(r)
	if !ok {
		return
	}
	var req TerminalRequest
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	c, err := h.Connect.RedeemTicket(ctx, req.Ticket)
	switch {
	case errors.Is(err, connect.ErrTicketInvalid):
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	}
	p, err := h.Auth.AuthenticateTicketSession(ctx, c.Session)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	case p.MFA != auth.MFAComplete || p.User.ID != c.User:
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	}
	// The browser came through the relay of the session that asked for the
	// ticket, or both are inside (ADR-0043). Through a relay, a terminal
	// or a file browser only: ad hoc runs are not open from outside.
	relay, ok := h.sessionRelay(w, r, p, req.RelayID)
	if !ok {
		return
	}
	if c.Mode == connect.ModeSQL {
		// The SQL workbench's ticket is the database gateway's (ADR-0073).
		h.Log.Warn("terminal refused: a ticket of the SQL workbench", "gateway", gw)
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	}
	rotate := c.Mode == connect.ModeRotate
	method := ""
	// A rotation that will not run fails at once: nothing ran.
	failRotation := func(reason string) {
		if !rotate {
			return
		}
		if _, err := h.Connect.RotationOpened(context.WithoutCancel(ctx), c.Org, c.Rotation, uuid.Nil, reason); err != nil {
			h.Log.Warn("rotation not recorded as failed", "rotation_id", c.Rotation, "error", err.Error())
		}
	}
	if relay != nil && (c.Mode == connect.ModeExec || rotate) {
		failRotation("relay_refused")
		fail(w, http.StatusForbidden, CodeRelayRefused, "")
		return
	}
	if (!req.Modes && c.Mode != connect.ModeSSH) || (!req.Exec && c.Mode == connect.ModeExec) || (!req.Desktops && connect.IsDesktop(c.Mode)) ||
		(!req.WebSessions && c.Mode == connect.ModeWeb) ||
		(!req.Rotations && rotate) || (!req.Telnet && c.Mode == connect.ModeTelnet) {
		// A gateway that does not know the mode would open a shell.
		h.Log.Warn("terminal refused: the gateway does not know the terminal mode", "gateway", gw, "mode", c.Mode)
		failRotation("gateway_outdated")
		fail(w, http.StatusConflict, CodeGatewayOutdated, "")
		return
	}
	if rotate {
		// A gateway that rotates passwords only would refuse the key; one
		// that does not push would change the privileged account's own
		// secret.
		kind, kerr := h.Connect.RotationKind(ctx, c.Org, c.Rotation)
		makes, _ := h.Connect.GatewayMakes(ctx, connect.Request{KeyRotations: req.KeyRotations, AccountPush: req.AccountPush,
			WindowsRotations: req.WindowsRotations}, c.Org, c.Rotation)
		method = kind.Method
		if kerr != nil && !errors.Is(kerr, iam.ErrNotFound) {
			h.internal(w, kerr)
			return
		}
		if !makes && kerr == nil {
			h.Log.Warn("terminal refused: the gateway does not make this rotation", "gateway", gw)
			failRotation("gateway_outdated")
			fail(w, http.StatusConflict, CodeGatewayOutdated, "")
			return
		}
	}
	g, err := h.Connect.Authorize(ctx, connect.Request{User: p.User, Session: p.Session.ID, Org: c.Org, Account: c.Account, Confirmed: c.Confirmed,
		Internal: rotate && c.Internal, DecideFor: c.DecideFor,
		Protocol: connect.TicketProtocol(c.Mode), Gateway: gw, Client: c.Client, EnforcesActions: req.EnforcesActions,
		Jumps: req.Jumps, Connectors: req.Connectors, Instance: inst, Peer: peer, Relay: relay,
		NeedsConnect:    c.Mode == connect.ModeExec || connect.IsDesktop(c.Mode) || rotate || c.Mode == connect.ModeTelnet || c.Mode == connect.ModeWeb,
		SSHCertificates: req.SSHCertificates})
	var rotation *RotationGrant
	if rotate {
		if err != nil {
			reason := "connection_refused"
			var denied *connect.DeniedError
			if errors.As(err, &denied) {
				reason = "access_denied"
			}
			failRotation(reason)
		} else {
			np, rerr := h.Connect.RotationOpened(ctx, c.Org, c.Rotation, g.ID, "")
			if rerr != nil {
				// The connection is not used: ended, and the rotation failed.
				h.Log.Warn("rotation could not be handed out", "rotation_id", c.Rotation, "error", rerr.Error())
				reason := "credential_unavailable"
				if errors.Is(rerr, inventory.ErrPushVia) {
					reason = connect.RotationPushInvalid
				}
				failRotation(reason)
				if eerr := h.Connect.End(context.WithoutCancel(ctx), c.Org, g.ID, gw, true, "credential_unavailable"); eerr != nil {
					h.Log.Warn("connection not ended", "connection_id", g.ID, "error", eerr.Error())
				}
				err = fmt.Errorf("%w: %w", connect.ErrUnavailable, rerr)
			} else {
				rotation = &RotationGrant{ID: c.Rotation, NewPassword: np.NewSecret, Push: pushAccount(np.Push), Method: method}
			}
		}
	}
	if c.Mode == connect.ModeExec {
		// The run shows what became of each target.
		refused := ""
		var denied *connect.DeniedError
		if errors.As(err, &denied) {
			refused = connect.AdhocAccessDenied
			if denied.Reason == connect.AdhocActionNotAllowed {
				refused = connect.AdhocActionNotAllowed
			}
		}
		if err == nil || refused != "" {
			if lerr := h.Connect.AdhocOpened(ctx, c.Org, c.Run, c.Account, g.ID, refused); lerr != nil {
				h.Log.Warn("ad hoc target not updated", "adhoc_run_id", c.Run, "error", lerr.Error())
			}
		}
		g.Command = c.Command
	}
	h.grantResultWith(w, gw, p.User.ID, g, err, c.Mode, rotation)
}

// database decides a connection for a database client (ADR-0032). The
// token stands for the user, who must still be active and a member; the
// connection is decided from the client's own address, and audited.
func (h *Handler) database(w http.ResponseWriter, r *http.Request) {
	gw, ok := h.gatewayOf(w, r, mtls.DBGateway)
	inst, peer := replica(r)
	if !ok {
		return
	}
	var req DatabaseRequest
	if !decode(w, r, &req) {
		return
	}
	_, addr, ok := clientOf(req.ClientAddress)
	if !ok || (!connect.IsDatabaseProtocol(req.Protocol) && !connect.IsSQLProtocol(req.Protocol)) || req.Token == "" || req.User == "" {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	ctx := r.Context()
	if !strings.HasPrefix(req.Token, connect.DatabaseTokenPrefix) {
		h.workbench(w, r, gw, req)
		return
	}
	if !connect.IsDatabaseProtocol(req.Protocol) || (req.Protocol == connect.ProtocolOracle) != (req.OracleRoute != "") {
		// An Oracle token is redeemed with its route only (ADR-0110).
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	}
	var c connect.DatabaseClaim
	var err error
	if req.OracleRoute != "" {
		c, err = h.Connect.RedeemOracleToken(ctx, req.OracleRoute, req.Token)
	} else {
		c, err = h.Connect.RedeemDatabaseToken(ctx, req.Token, req.User)
	}
	switch {
	case errors.Is(err, connect.ErrDatabaseTokenInvalid):
		h.Log.Info("database token refused", "gateway", gw, "client_address", addr.String())
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	}
	g, err := h.Connect.Authorize(ctx, connect.Request{User: c.User, Session: c.Token, Org: c.Org, Account: c.Account, Confirmed: c.Confirmed,
		Protocol: req.Protocol, Gateway: gw, Client: addr, EnforcesActions: true, NeedsConnect: true, Instance: inst, Peer: peer,
		ClientCertificates: req.ClientCertificates})
	h.grantResult(w, gw, c.User.ID, g, err, "")
}

// OracleRouteRequest asks what the service name an Oracle client
// connects to stands for (ADR-0110).
type OracleRouteRequest struct {
	Service string `json:"service"`
}

// OracleRouteAnswer is the route of a token: the server, the account and
// the token's 12C verifier, with which the gateway checks the client's
// sign-in before the token is redeemed.
type OracleRouteAnswer struct {
	User     string `json:"user"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Service  string `json:"service"`
	Username string `json:"username"`
	Salt     string `json:"verifier_salt"`
	Key      string `json:"verifier_key"`
}

// oracleRoute answers the database gateway, before an Oracle client signs
// in, what its service name routes to (ADR-0110). An unknown, expired or
// revoked route is 404: the client is told the service is unknown, as a
// listener does.
func (h *Handler) oracleRoute(w http.ResponseWriter, r *http.Request) {
	gw, ok := h.gatewayOf(w, r, mtls.DBGateway)
	if !ok {
		return
	}
	var req OracleRouteRequest
	if !decode(w, r, &req) {
		return
	}
	rt, err := h.Connect.FindOracleRoute(r.Context(), req.Service)
	switch {
	case errors.Is(err, connect.ErrOracleRouteUnknown):
		h.Log.Info("oracle route unknown", "gateway", gw)
		fail(w, http.StatusNotFound, CodeTargetNotFound, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	}
	write(w, http.StatusOK, OracleRouteAnswer{User: rt.User, Address: rt.Address, Port: rt.Port, Service: rt.Service,
		Username: rt.Username, Salt: hex.EncodeToString(rt.Salt), Key: hex.EncodeToString(rt.Key)})
}

// workbench redeems a ticket of the SQL workbench (ADR-0073): the database
// gateway's own client gives it as its password. As for a terminal, the
// connection is decided for the console session that asked for the
// ticket, from the address it asked from; the user name the client gave
// must be that of the ticket's user, account and asset.
func (h *Handler) workbench(w http.ResponseWriter, r *http.Request, gw string, req DatabaseRequest) {
	ctx := r.Context()
	inst, peer := replica(r)
	if !connect.IsSQLProtocol(req.Protocol) {
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	}
	c, err := h.Connect.RedeemTicket(ctx, req.Token)
	switch {
	case errors.Is(err, connect.ErrTicketInvalid):
		h.Log.Info("workbench ticket refused", "gateway", gw)
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	}
	if c.Mode != connect.ModeSQL {
		// A terminal's ticket opens no database session.
		h.Log.Warn("workbench refused: the ticket is not one of the workbench", "gateway", gw, "mode", c.Mode)
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	}
	p, err := h.Auth.AuthenticateTicketSession(ctx, c.Session)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	case p.MFA != auth.MFAComplete || p.User.ID != c.User:
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	}
	// The database gateway is reached from inside only: a session that came
	// through an access relay opens no workbench (ADR-0043).
	relay, ok := h.sessionRelay(w, r, p, "")
	if !ok {
		return
	}
	if ok, err := h.Connect.ClientUserOf(ctx, c.Org, c.Account, p.User, req.User); err != nil {
		h.internal(w, err)
		return
	} else if !ok {
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	}
	g, err := h.Connect.Authorize(ctx, connect.Request{User: p.User, Session: p.Session.ID, Org: c.Org, Account: c.Account, Confirmed: c.Confirmed,
		Protocol: req.Protocol, Gateway: gw, Client: c.Client, EnforcesActions: true, NeedsConnect: true, Instance: inst, Peer: peer,
		Relay: relay, ClientCertificates: req.ClientCertificates, Workbench: true, Masks: req.Masks})
	h.grantResult(w, gw, p.User.ID, g, err, "")
}

// grantResult answers a connection decision.
// mode is the terminal mode of a redeemed ticket, "" for an SSH client.
func (h *Handler) grantResult(w http.ResponseWriter, gw string, user uuid.UUID, g connect.Grant, err error, mode string) {
	h.grantResultWith(w, gw, user, g, err, mode, nil)
}

// grantResultWith is grantResult with the rotation of a grant of mode
// rotate.
func (h *Handler) grantResultWith(w http.ResponseWriter, gw string, user uuid.UUID, g connect.Grant, err error, mode string,
	rotation *RotationGrant) {
	h.grantResultScan(w, gw, user, g, err, mode, rotation, nil)
}

// grantResultScan is grantResultWith with the scan of a grant of mode
// scan.
func (h *Handler) grantResultScan(w http.ResponseWriter, gw string, user uuid.UUID, g connect.Grant, err error, mode string,
	rotation *RotationGrant, scan *ScanGrant) {
	var denied *connect.DeniedError
	var waiting *connect.ConfirmationError
	switch {
	case errors.As(err, &denied):
		fail(w, http.StatusForbidden, CodeAccessDenied, denied.Reason)
	case errors.As(err, &waiting):
		write(w, http.StatusConflict, Error{Code: CodeConfirmationRequired, ReviewID: &waiting.Review, OrgID: &waiting.Org,
			ExpiresAt: &waiting.ExpiresAt})
	case errors.Is(err, connect.ErrTargetNotFound):
		fail(w, http.StatusNotFound, CodeTargetNotFound, "")
	case errors.Is(err, connect.ErrAmbiguous):
		fail(w, http.StatusConflict, CodeAmbiguousTarget, "")
	case errors.Is(err, connect.ErrNoSecret):
		fail(w, http.StatusConflict, CodeNoSecret, "")
	case errors.Is(err, connect.ErrGatewayOutdated):
		h.Log.Warn("connection refused: the gateway does not enforce actions", "gateway", gw)
		fail(w, http.StatusConflict, CodeGatewayOutdated, "")
	case errors.Is(err, connect.ErrUnavailable):
		h.Log.Warn("credential unavailable", "error", err.Error())
		fail(w, http.StatusServiceUnavailable, CodeUnavailable, "")
	case err != nil:
		h.internal(w, err)
	default:
		h.Log.Info("connection authorized", "connection_id", g.ID, "user_id", user, "org_id", g.Org, "account_id", g.Account)
		out := Grant{ID: g.ID, OrgID: g.Org, AssetID: g.Asset, AccountID: g.Account, AssetName: g.AssetName,
			Address: g.Address, Port: g.Port, Username: g.Username, CredentialType: g.CredentialType,
			Credential: g.Credential, HostKey: g.HostKey, Actions: g.Actions, Mode: mode, Command: g.Command, ExpiresAt: g.ExpiresAt,
			CommandPolicies: g.CommandPolicies, MaskingPolicies: g.MaskingPolicies, Rotation: rotation, AccountScan: scan,
			ClientCertificate: g.ClientCertificate,
			SSHCertificate:    g.SSHCertificate}
		if out.CommandPolicies == nil {
			out.CommandPolicies = []cmdpolicy.Rule{}
		}
		out.Clipboard = clipboardOf(g.Clipboard)
		if g.Protocol == connect.ModeTelnet {
			out.Protocol = connect.ModeTelnet
		}
		if g.CredentialTemplate != uuid.Nil {
			out.CredentialTemplate = &g.CredentialTemplate
		}
		if j := g.Jump; j != nil {
			out.Jump = &Jump{AssetID: j.Asset, AccountID: j.Account, AssetName: j.AssetName, Address: j.Address, Port: j.Port,
				Username: j.Username, CredentialType: j.CredentialType, Credential: j.Credential, HostKey: j.HostKey,
				SSHCertificate: j.SSHCertificate}
			if j.CredentialTemplate != uuid.Nil {
				out.Jump.CredentialTemplate = &j.CredentialTemplate
			}
		}
		if c := g.Connector; c != nil {
			out.Connector = &ConnectorRef{ID: c.ID, Name: c.Name}
		}
		if wb := g.Web; wb != nil && mode == connect.ModeWeb {
			st := wb.Settings
			out.Web = &WebTarget{Scheme: st.Scheme, Path: st.Path, Certificate: wb.Certificate, Login: WebLogin{Mode: st.LoginMode,
				UsernameSelector: st.UsernameSelector, PasswordSelector: st.PasswordSelector, SubmitSelector: st.SubmitSelector}}
		}
		write(w, http.StatusOK, out)
	}
}

// connection reads the connection ID and the body of a state change.
// Both kinds of gateway report their connections' life and commands; the
// connection must be the caller's own (connect.Service checks it).
func (h *Handler) connection(w http.ResponseWriter, r *http.Request, v any) (string, uuid.UUID, bool) {
	return h.connectionOf(w, r, v, mtls.SSHGateway, mtls.DBGateway)
}

// connectionOf is connection for gateways of kinds only.
func (h *Handler) connectionOf(w http.ResponseWriter, r *http.Request, v any, kinds ...string) (string, uuid.UUID, bool) {
	gw, ok := h.gatewayOf(w, r, kinds...)
	if !ok {
		return "", uuid.Nil, false
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return "", uuid.Nil, false
	}
	if !decode(w, r, v) {
		return "", uuid.Nil, false
	}
	return gw, id, true
}

func (h *Handler) stateResult(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		write(w, http.StatusNoContent, nil)
	case errors.Is(err, connect.ErrHostKeyMismatch):
		fail(w, http.StatusConflict, CodeHostKeyMismatch, "")
	case errors.Is(err, connect.ErrCertificateMismatch):
		fail(w, http.StatusConflict, CodeCertificateMismatch, "")
	case errors.Is(err, connect.ErrState):
		fail(w, http.StatusConflict, CodeState, "")
	default:
		h.internal(w, err)
	}
}

func (h *Handler) hostKey(w http.ResponseWriter, r *http.Request) {
	var req HostKeyRequest
	gw, id, ok := h.connectionOf(w, r, &req, mtls.SSHGateway)
	if !ok {
		return
	}
	h.stateResult(w, h.Connect.TrustHostKey(r.Context(), req.OrgID, id, gw, req.Key, req.Jump))
}

func (h *Handler) rdpCertificate(w http.ResponseWriter, r *http.Request) {
	var req RDPCertificateRequest
	gw, id, ok := h.connectionOf(w, r, &req, mtls.SSHGateway)
	if !ok {
		return
	}
	h.stateResult(w, h.Connect.TrustRDPCertificate(r.Context(), req.OrgID, id, gw, req.Fingerprint, req.Chain))
}

// webCertificate takes the public key of a web interface's certificate
// that no system authority vouches for (ADR-0125), in the form of
// RDPCertificateRequest.
func (h *Handler) webCertificate(w http.ResponseWriter, r *http.Request) {
	var req RDPCertificateRequest
	gw, id, ok := h.connectionOf(w, r, &req, mtls.SSHGateway)
	if !ok {
		return
	}
	h.stateResult(w, h.Connect.TrustWebCertificate(r.Context(), req.OrgID, id, gw, req.Fingerprint))
}

// sqlserverCertificate takes the certificate a SQL Server presented to the
// database gateway (ADR-0105), in the form of RDPCertificateRequest.
func (h *Handler) sqlserverCertificate(w http.ResponseWriter, r *http.Request) {
	var req RDPCertificateRequest
	gw, id, ok := h.connectionOf(w, r, &req, mtls.DBGateway)
	if !ok {
		return
	}
	h.stateResult(w, h.Connect.TrustSQLServerCertificate(r.Context(), req.OrgID, id, gw, req.Fingerprint))
}

func (h *Handler) start(w http.ResponseWriter, r *http.Request) {
	var req StateRequest
	gw, id, ok := h.connection(w, r, &req)
	if !ok {
		return
	}
	h.stateResult(w, h.Connect.Start(r.Context(), req.OrgID, id, gw))
}

func (h *Handler) end(w http.ResponseWriter, r *http.Request) {
	var req StateRequest
	gw, id, ok := h.connection(w, r, &req)
	if !ok {
		return
	}
	// The end is recorded even when the gateway's request was cancelled.
	ctx := context.WithoutCancel(r.Context())
	h.stateResult(w, h.Connect.End(ctx, req.OrgID, id, gw, req.Failed, req.Reason))
}

// rotation records what became of the rotation a connection of mode
// rotate made (ADR-0070).
func (h *Handler) rotation(w http.ResponseWriter, r *http.Request) {
	var req RotationRequest
	gw, id, ok := h.connectionOf(w, r, &req, mtls.SSHGateway, mtls.DBGateway)
	if !ok {
		return
	}
	// Recorded even when the gateway's request was cancelled.
	ctx := context.WithoutCancel(r.Context())
	h.stateResult(w, h.Connect.RotationResult(ctx, req.OrgID, id, gw, req.Outcome, req.Reason))
}

// heartbeat records that the gateway still holds the connection, and
// answers whether it must close it.
func (h *Handler) heartbeat(w http.ResponseWriter, r *http.Request) {
	var req StateRequest
	gw, id, ok := h.connection(w, r, &req)
	if !ok {
		return
	}
	terminate, err := h.Connect.Heartbeat(r.Context(), req.OrgID, id, gw)
	if err != nil {
		h.stateResult(w, err)
		return
	}
	out := HeartbeatResponse{Terminate: terminate}
	if h.LossLimit != nil {
		// Without it the gateway keeps the last limit it heard.
		switch limit, err := h.LossLimit(r.Context()); {
		case err != nil:
			h.Log.Warn("gateway loss limit unavailable", "error", err.Error())
		case limit == nil:
			// Back to each gateway's own setting, said explicitly: an
			// absent field would leave the last value heard.
			own := losslimit.Own
			out.LossLimitSeconds = &own
		default:
			out.LossLimitSeconds = limit
		}
	}
	write(w, http.StatusOK, out)
}

// transfers records file operations reported by the gateway.
func (h *Handler) transfers(w http.ResponseWriter, r *http.Request) {
	var req TransfersRequest
	gw, id, ok := h.connectionOf(w, r, &req, mtls.SSHGateway, mtls.DBGateway)
	if !ok {
		return
	}
	// The SSH gateway reports SFTP's operations, the database gateway the
	// workbench's exports (ADR-0093), nothing else.
	db := isKind(gw, mtls.DBGateway)
	ts := make([]connect.Transfer, 0, len(req.Items))
	for _, it := range req.Items {
		if (it.Operation == connect.OpExport) != db {
			fail(w, http.StatusBadRequest, CodeBadRequest, "")
			return
		}
		ts = append(ts, connect.Transfer{ID: it.ID, Channel: it.Channel, Operation: it.Operation, Path: it.Path,
			TargetPath: it.TargetPath, Bytes: it.Bytes, SHA256: it.SHA256, Outcome: it.Outcome, StartedAt: it.StartedAt, EndedAt: it.EndedAt})
		if c := it.Copy; c != nil {
			ts[len(ts)-1].Copy = &connect.TransferCopy{ID: c.ID, Connection: c.Connection, Path: c.Path}
		}
	}
	// Recorded even when the gateway's request was cancelled.
	err := h.Connect.AddTransfers(context.WithoutCancel(r.Context()), req.OrgID, id, gw, ts)
	if errors.Is(err, connect.ErrTransferInvalid) {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	h.stateResult(w, err)
}

// commands records commands reported by the gateway.
func (h *Handler) commands(w http.ResponseWriter, r *http.Request) {
	var req CommandsRequest
	gw, id, ok := h.connection(w, r, &req)
	if !ok {
		return
	}
	cs := make([]connect.Command, 0, len(req.Items))
	for _, it := range req.Items {
		cs = append(cs, connect.Command{ID: it.ID, Channel: it.Channel, Source: it.Source, Command: it.Command,
			Redacted: it.Redacted, Truncated: it.Truncated, ExitStatus: it.ExitStatus, StartedAt: it.StartedAt, EndedAt: it.EndedAt,
			TypedBy: it.TypedBy})
		if p := it.Policy; p != nil {
			cs[len(cs)-1].Policy = &connect.PolicyRef{ID: p.ID, Name: p.Name, Version: p.Version, Action: p.Action}
		}
		cs[len(cs)-1].ReviewID = it.ReviewID
		cs[len(cs)-1].Broadcast = it.Broadcast
	}
	// Recorded even when the gateway's request was cancelled.
	err := h.Connect.AddCommands(context.WithoutCancel(r.Context()), req.OrgID, id, gw, cs)
	if errors.Is(err, connect.ErrCommandInvalid) {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	h.stateResult(w, err)
}

func reviewResponse(r connect.Review) ReviewResponse {
	return ReviewResponse{ID: r.ID, Status: r.Status, ExpiresAt: r.ExpiresAt, Reviewer: r.DecidedName, Comment: r.Comment}
}

// reviewResult answers a review request: a review that cannot be held
// answers 409 UNAVAILABLE, and the gateway refuses the command.
func (h *Handler) reviewResult(w http.ResponseWriter, r connect.Review, err error) {
	switch {
	case err == nil:
		write(w, http.StatusOK, reviewResponse(r))
	case errors.Is(err, connect.ErrCommandInvalid):
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
	case errors.Is(err, connect.ErrNotFound):
		fail(w, http.StatusNotFound, CodeBadRequest, "")
	case errors.Is(err, connect.ErrReviewUnavailable):
		fail(w, http.StatusConflict, CodeUnavailable, "")
	default:
		h.stateResult(w, err)
	}
}

// requestReview holds a command for a review (ADR-0076). Only the SSH
// gateway holds commands.
func (h *Handler) requestReview(w http.ResponseWriter, r *http.Request) {
	var req ReviewRequest
	gw, id, ok := h.connectionOf(w, r, &req, mtls.SSHGateway)
	if !ok {
		return
	}
	p := req.Policy
	review, err := h.Connect.RequestReview(r.Context(), req.OrgID, id, gw, connect.ReviewRequest{Channel: req.Channel,
		Source: req.Source, Command: req.Command, Redacted: req.Redacted,
		Policy: connect.PolicyRef{ID: p.ID, Name: p.Name, Version: p.Version, Action: p.Action}, TypedBy: req.TypedBy})
	h.reviewResult(w, review, err)
}

// waitReview answers a review's status once it is decided, or once the
// wait asked for ends.
func (h *Handler) waitReview(w http.ResponseWriter, r *http.Request) {
	var req ReviewWaitRequest
	gw, id, ok := h.connectionOf(w, r, &req, mtls.SSHGateway)
	if !ok {
		return
	}
	rid, err := uuid.Parse(r.PathValue("rid"))
	if err != nil || req.WaitSeconds < 0 || req.WaitSeconds > MaxReviewWait {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	review, err := h.Connect.ReviewStatus(r.Context(), req.OrgID, id, gw, rid, time.Duration(req.WaitSeconds)*time.Second)
	h.reviewResult(w, review, err)
}

// recordingStorage answers where recordings are to be stored, with the keys
// of the bucket chosen in the console (ADR-0166): the gateways that record
// send them there themselves.
func (h *Handler) recordingStorage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.gatewayOf(w, r, mtls.SSHGateway, mtls.DBGateway); !ok {
		return
	}
	var req struct{}
	if !decode(w, r, &req) {
		return
	}
	var l recstorage.Location
	if h.RecordingStorage != nil {
		var err error
		if l, err = h.RecordingStorage(r.Context()); err != nil {
			h.Log.Error("storage of recordings", "error", err.Error())
			fail(w, http.StatusServiceUnavailable, CodeUnavailable, "")
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	write(w, http.StatusOK, l)
}

// recording records a channel's recording reported by the gateway.
func (h *Handler) recording(w http.ResponseWriter, r *http.Request) {
	var req RecordingRequest
	// The database gateway records the streams of Kubernetes exec and
	// attach (ADR-0084).
	gw, id, ok := h.connectionOf(w, r, &req, mtls.SSHGateway, mtls.DBGateway)
	if !ok {
		return
	}
	// Recorded even when the gateway's request was cancelled.
	ctx := context.WithoutCancel(r.Context())
	err := h.Connect.AddRecording(ctx, req.OrgID, id, gw, connect.RecordingReport{Channel: req.Channel, Failed: req.Failed,
		KeyCiphertext: req.KeyCiphertext, Size: req.Size, SHA256: req.SHA256, StartedAt: req.StartedAt, EndedAt: req.EndedAt, Storage: req.StorageID})
	if errors.Is(err, connect.ErrRecordingInvalid) {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	h.stateResult(w, err)
}

// SignInWaitRequest waits for the review that holds a sign-in (ADR-0137).
type SignInWaitRequest struct {
	Session     string `json:"session"`
	WaitSeconds int    `json:"wait_seconds"`
}

// SignInWaitResponse is the state of a sign-in held for a review: status
// pending, approved (mfa_state then complete), denied (with the
// reviewer's comment) or expired.
type SignInWaitResponse struct {
	MFAState  string    `json:"mfa_state"`
	Status    string    `json:"status"`
	Reviewer  string    `json:"reviewer,omitempty"`
	Comment   string    `json:"comment,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// MaxSignInWait bounds one wait for a sign-in review, in seconds.
const MaxSignInWait = 20

// signInWait answers the state of the review that holds a session of the
// gateway, waiting at most wait_seconds for it to be decided.
func (h *Handler) signInWait(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.gateway(w, r); !ok {
		return
	}
	var req SignInWaitRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Session == "" || req.WaitSeconds < 0 || req.WaitSeconds > MaxSignInWait {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	ctx := r.Context()
	p, err := h.Auth.AuthenticateGateway(ctx, req.Session)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	case p.Session.SignInReview == nil || h.SignIn == nil:
		fail(w, http.StatusConflict, CodeState, "")
		return
	}
	review, err := h.SignIn.Wait(ctx, *p.Session.SignInReview, time.Duration(req.WaitSeconds)*time.Second)
	if err != nil {
		h.internal(w, err)
		return
	}
	state := auth.MFAApproval
	if review.Status == signin.ReviewApproved {
		if p, err = h.Auth.AuthenticateGateway(ctx, req.Session); err != nil {
			fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
			return
		}
		state = p.MFA
	}
	write(w, http.StatusOK, SignInWaitResponse{MFAState: state, Status: review.Status, Reviewer: review.DecidedName,
		Comment: review.Comment, ExpiresAt: review.ExpiresAt})
}

// ConfirmationWaitRequest waits for the confirmation a connection of the
// session asked for (ADR-0138).
type ConfirmationWaitRequest struct {
	Session     string    `json:"session"`
	OrgID       uuid.UUID `json:"org_id"`
	ReviewID    uuid.UUID `json:"review_id"`
	WaitSeconds int       `json:"wait_seconds"`
}

// ConfirmationWaitResponse is the state of the confirmation: pending,
// approved (ask for the connection again), denied or expired.
type ConfirmationWaitResponse struct {
	Status    string    `json:"status"`
	Reviewer  string    `json:"reviewer,omitempty"`
	Comment   string    `json:"comment,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (h *Handler) confirmationWait(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.gateway(w, r); !ok {
		return
	}
	var req ConfirmationWaitRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Session == "" || req.OrgID == uuid.Nil || req.ReviewID == uuid.Nil || req.WaitSeconds < 0 || req.WaitSeconds > MaxSignInWait {
		fail(w, http.StatusBadRequest, CodeBadRequest, "")
		return
	}
	ctx := r.Context()
	p, err := h.Auth.AuthenticateGateway(ctx, req.Session)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	case p.MFA != auth.MFAComplete:
		fail(w, http.StatusUnauthorized, CodeUnauthenticated, "")
		return
	}
	review, err := h.Connect.WaitConnReview(ctx, req.OrgID, p.User.ID, p.Session.ID, req.ReviewID, time.Duration(req.WaitSeconds)*time.Second)
	switch {
	case errors.Is(err, connect.ErrNotFound):
		fail(w, http.StatusNotFound, CodeTargetNotFound, "")
		return
	case err != nil:
		h.internal(w, err)
		return
	}
	write(w, http.StatusOK, ConfirmationWaitResponse{Status: review.Status, Reviewer: review.DecidedName, Comment: review.Comment,
		ExpiresAt: review.ExpiresAt})
}

// ClipboardOp is what the clipboard policies decide for one operation
// (ADR-0160).
type ClipboardOp struct {
	// Decided: a policy named the operation; otherwise it follows the
	// actions of the access (copy: download, paste: upload).
	Decided bool `json:"decided"`
	Allowed bool `json:"allowed"`
	// MaxChars and MaxBytes limit an allowed operation, 0 for the
	// gateway's own limits.
	MaxChars int   `json:"max_chars,omitempty"`
	MaxBytes int64 `json:"max_bytes,omitempty"`
}

// Clipboard is what the clipboard policies decide for a remote desktop:
// copy is from the desktop to the user, paste from the user to it.
type Clipboard struct {
	Copy  ClipboardOp `json:"copy"`
	Paste ClipboardOp `json:"paste"`
}

func clipboardOf(d *clippolicy.Decision) *Clipboard {
	if d == nil {
		return nil
	}
	op := func(o clippolicy.Op) ClipboardOp {
		return ClipboardOp{Decided: o.Decided, Allowed: o.Allowed, MaxChars: o.MaxChars, MaxBytes: o.MaxBytes}
	}
	return &Clipboard{Copy: op(d.Copy), Paste: op(d.Paste)}
}
