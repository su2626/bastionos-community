// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package connect lets a gateway open a session to an account (EP-SSH-01,
// ADR-0005): it resolves the target the user named, decides with the
// access policies, records the connection, and hands over the account's
// secret as a single-use response-wrapped token (EP-SEC-03). Gateways reach
// it through the internal mTLS API (package gatewayapi).
package connect

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/libs/go/platform/datamask"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/clippolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/commandpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/maskpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// Audit schemas of this package.
const (
	AccessDecision = "bastionos.audit.access.decision/v1"
	SessionStarted = "bastionos.audit.session.started/v1"
	SessionEnded   = "bastionos.audit.session.ended/v1"
)

// DefaultLifetime bounds a connection: the gateway ends the session when
// it expires (ADR-0005).
const DefaultLifetime = 8 * time.Hour

// Connection statuses.
const (
	StatusAuthorized = "authorized"
	StatusActive     = "active"
	StatusClosed     = "closed"
	StatusFailed     = "failed"
)

var (
	// ErrTargetNotFound means there is no account of that name on an asset of that name
	// in the user's organizations. The user is not told more.
	ErrTargetNotFound = errors.New("no such target")
	// ErrAmbiguous means the target exists in several of the user's
	// organizations; the user must name one.
	ErrAmbiguous = errors.New("target exists in several organizations")
	// ErrUnavailable means the secret store cannot deliver the credential.
	ErrUnavailable = errors.New("credential unavailable")
	// ErrGatewayOutdated means the decision grants no shell and the gateway
	// did not say it enforces actions (ADR-0024): a gateway of a previous
	// version would relay a shell anyway.
	ErrGatewayOutdated = errors.New("gateway does not enforce actions")
	// ErrNoSecret means the account has no secret to connect with.
	ErrNoSecret = errors.New("account has no secret")
	// ErrHostKeyMismatch means the target presented another host key than the
	// one trusted for the asset.
	ErrHostKeyMismatch = errors.New("host key mismatch")
	// ErrCertificateMismatch means an RDP server presented another
	// certificate than the one trusted for the asset (ADR-0083).
	ErrCertificateMismatch = errors.New("rdp certificate mismatch")
	// ErrState means the connection is not in a state that allows the change,
	// or belongs to another gateway.
	ErrState = errors.New("connection state does not allow this")
)

// DeniedError is a refusal by the access decision.
type DeniedError struct{ Reason string }

func (e *DeniedError) Error() string { return "access denied: " + e.Reason }

// Target is what a user asks to connect to.
type Target struct {
	Account string // account username on the asset
	Asset   string // asset name, compared without case
	Org     string // organization slug; empty when unambiguous
}

// ParseLogin splits an SSH login name "<user>#<account>@<asset>", with an
// optional "#<org-slug>" suffix to choose the organization. BastionOS user
// names hold no "#", so the first one ends the user; the asset follows the
// last "@", so an account name may hold one: "alice#admin@corp@web-01" is
// account "admin@corp" on asset "web-01". An asset whose name holds "#"
// is named with its organization: "alice#root@a#b#acme".
func ParseLogin(s string) (string, Target, bool) {
	user, rest, ok := strings.Cut(s, "#")
	if !ok || user == "" {
		return "", Target{}, false
	}
	var t Target
	if i := strings.LastIndexByte(rest, '#'); i >= 0 {
		rest, t.Org = rest[:i], rest[i+1:]
		if t.Org == "" {
			return "", Target{}, false
		}
	}
	i := strings.LastIndexByte(rest, '@')
	if i <= 0 || i == len(rest)-1 {
		return "", Target{}, false
	}
	t.Account, t.Asset = rest[:i], rest[i+1:]
	return user, t, true
}

// Grant is an allowed connection: where to connect, as whom, with which
// credential.
type Grant struct {
	ID             uuid.UUID
	Org            uuid.UUID
	Asset          uuid.UUID
	Account        uuid.UUID
	AssetName      string
	Address        string
	Port           int
	Username       string
	CredentialType string
	Credential     openbao.WrappedSecret
	// ClientCertificate is the client certificate issued for this
	// connection to a database (ADR-0090), nil unless the account's
	// credential type is certificate. Credential is then empty without a
	// password.
	ClientCertificate *openbao.WrappedCertificate
	// SSHCertificate is the key and SSH certificate issued for this SSH
	// connection (ADR-0120), nil unless the account's credential type is
	// certificate. Credential is then empty without a password.
	SSHCertificate *openbao.WrappedSSHCertificate
	// CredentialTemplate is the reusable account whose shared secret the
	// credential is (ADR-0028), uuid.Nil when it is the account's own.
	CredentialTemplate uuid.UUID
	// HostKey is the trusted host key of the asset (authorized_keys
	// format), "" before the first connection.
	HostKey  string
	Policies []uuid.UUID
	// Actions are what the user may do on the connection (ADR-0024):
	// connect (shells and commands), download and upload (SFTP).
	Actions []string
	// CommandPolicies are the command policies that apply to the
	// connection, in the order they are tried (ADR-0034): the gateway
	// evaluates them on each command.
	CommandPolicies []cmdpolicy.Rule
	// MaskingPolicies are the masking policies that apply to the
	// connection, in the order they are tried (ADR-0108): the database
	// gateway masks the results of the SQL workbench with them.
	MaskingPolicies []datamask.Rule
	// Command is what a connection of an ad hoc run runs (ADR-0035); set
	// by the caller that redeemed the ticket.
	Command string
	// Jump is the jump host the connection goes through when the asset is
	// in a zone (ADR-0040); nil when the gateway reaches it directly.
	Jump *Jump
	// Connector is the site connector the connection goes through when the
	// asset's zone is reached through one (ADR-0042); nil otherwise.
	Connector *Connector
	// Protocol is the protocol the connection was decided for.
	Protocol string
	// Clipboard is what the clipboard policies decide for a remote
	// desktop (ADR-0160); nil for other protocols.
	Clipboard *clippolicy.Decision
	// Web is how a connection of protocol web opens the asset (ADR-0125).
	Web       *Web
	ExpiresAt time.Time
}

// Web is how the gateway opens a web asset (ADR-0125).
type Web struct {
	Settings inventory.WebSettings
	// Certificate is the public key trusted on first use, "" before.
	Certificate string
}

// Connector names a site connector: the gateway opens the connection to
// the asset through a link that connector holds to it.
type Connector struct {
	ID   uuid.UUID
	Name string
}

// Jump is a zone's jump host: the gateway signs in on it as the zone's
// jump account, then opens the connection to the asset through it.
type Jump struct {
	Asset              uuid.UUID
	Account            uuid.UUID
	AssetName          string
	Address            string
	Port               int // its SSH port
	Username           string
	CredentialType     string
	Credential         openbao.WrappedSecret
	CredentialTemplate uuid.UUID
	// SSHCertificate is the jump account's SSH certificate for this
	// connection when its credential type is certificate (ADR-0120).
	SSHCertificate *openbao.WrappedSSHCertificate
	HostKey        string // "" before the first connection
}

// Request is a connection asked for by a gateway on behalf of a user whose
// session has a complete second factor.
type Request struct {
	User    iam.User
	Session uuid.UUID
	Target  Target
	// Org and Account name the target by ID instead of Target (a terminal
	// ticket, EP-SSH-02): the user must belong to the organization.
	Org, Account uuid.UUID
	Protocol     string
	// Internal is BastionOS's own connection on a service account
	// (ADR-0153), for a rotation: no policy is asked for the service
	// account. DecideFor, when set, is the account a push through it
	// changes: the decision is made for that account instead. Both are
	// set by the control plane from the rotation, never from what a
	// gateway says.
	Internal  bool
	DecideFor uuid.UUID
	Gateway   string // the gateway's mTLS identity
	// Instance names the replica among those sharing Gateway, and Peer is
	// where the other replicas reach it (ADR-0038); both may be empty.
	Instance, Peer string
	Client         netip.Addr
	// EnforcesActions is true when the gateway enforces the actions of
	// the grant (ADR-0024). Without it, only grants with connect are
	// issued: they hold nothing a previous gateway would widen.
	EnforcesActions bool
	// NeedsConnect refuses a grant without the connect action: a database
	// session is a connection, which no other action opens.
	NeedsConnect bool
	// Jumps is true when the gateway goes through a zone's jump host
	// (ADR-0040). A connection to an asset of a zone is refused to one
	// that does not: it would try the asset directly.
	Jumps bool
	// Connectors is true when the gateway reaches assets through site
	// connectors (ADR-0042).
	Connectors bool
	// KeyRotations is true when the SSH gateway rotates SSH keys
	// (ADR-0085): a module's key rotation is left for another gateway.
	KeyRotations bool
	// AccountPush is true when the SSH gateway pushes secrets through a
	// privileged account (ADR-0086): a pushed rotation is left for
	// another gateway.
	AccountPush bool
	// WindowsRotations is true when the SSH gateway rotates Windows
	// passwords (ADR-0139): a Windows rotation is left for another gateway.
	WindowsRotations bool
	// DatabaseRotations is true for a database gateway's claim (ADR-0139):
	// it is handed database rotations of DatabaseProtocols only, and an
	// SSH gateway none. Set from the gateway's identity, not what it says.
	DatabaseRotations bool
	DatabaseProtocols []string
	// Telnet is true when the SSH gateway reaches Telnet targets
	// (ADR-0074): an SSH connection to an asset that offers Telnet and
	// not SSH is then decided for telnet.
	Telnet bool
	// Relay is the access relay the connection came through (ADR-0043),
	// nil from inside. The target is then looked for in the relay's
	// organization only.
	Relay *Relay
	// ClientCertificates is true when the database gateway presents client
	// certificates (ADR-0090): a certificate account is refused to one
	// that does not.
	ClientCertificates bool
	// SSHCertificates is true when the SSH gateway signs in certificate
	// accounts with an SSH certificate issued for the connection
	// (ADR-0120): one is refused to a gateway that does not.
	SSHCertificates bool
	// Workbench is true for a connection of the SQL workbench (a ticket
	// of mode sql), false for a database client's (a database token).
	// Masks is true when the gateway masks the workbench's results
	// (ADR-0108). A connection masking policies apply to is refused to a
	// database client, and to a gateway that does not mask.
	Workbench, Masks bool
	// Confirmed: the ticket or token that opens the connection was
	// confirmed by a reviewer already (ADR-0138).
	Confirmed bool
	// CanConfirm: the gateway can hold the user while a reviewer confirms
	// the connection; without it a connection that needs a confirmation is
	// refused.
	CanConfirm bool
}

// CertificateIssuer issues the wrapped client certificate of one
// connection (openbao.Client).
type CertificateIssuer interface {
	WrapCertificate(ctx context.Context, issuer, commonName, org string, ttl time.Duration) (openbao.WrappedCertificate, error)
}

// ReasonCertificateUnsupported refuses a certificate account (ADR-0090)
// for a protocol whose servers the gateway does not sign in to with one.
const ReasonCertificateUnsupported = "certificate_unsupported"

// ReasonNoAuthority refuses a certificate account whose database has no
// client certificate authority yet: an administrator sets it up from the
// asset (ADR-0091).
const ReasonNoAuthority = "certificate_authority_missing"

// sshCertificateUsable tells why an SSH certificate cannot be issued for
// r: a gateway that does not sign in with one, or no SSH mount.
func (s *Service) sshCertificateUsable(r Request) (string, error) {
	switch {
	case !r.SSHCertificates:
		return "gateway_outdated", ErrGatewayOutdated
	case s.SSHCertificates == nil:
		return "credential_unavailable", ErrUnavailable
	}
	return "", nil
}

// certificateProtocols are the protocols of certificate accounts.
var certificateProtocols = []string{ProtocolPostgreSQL, ProtocolMySQL, ProtocolMongoDB, ProtocolRedis}

// SSHCertificateIssuer issues the wrapped key and SSH certificate of one
// connection from its organization's authority (openbao.Client,
// ADR-0120).
type SSHCertificateIssuer interface {
	WrapSSHCertificate(ctx context.Context, org, principal, keyID string, ttl time.Duration) (openbao.WrappedSSHCertificate, error)
}

// ReasonNoSSHAuthority refuses a certificate account on an SSH target
// whose organization has no SSH certificate authority yet: an
// administrator sets it up (ADR-0120).
const ReasonNoSSHAuthority = "ssh_authority_missing"

// sshCertificateProtocols are the protocols an SSH certificate signs in to.
var sshCertificateProtocols = []string{"ssh"}

// Relay is an access relay and its organization (ADR-0043).
type Relay struct {
	ID, Org uuid.UUID
}

// Wrapper hands out an account's secret wrapped (inventory.Store).
type Wrapper interface {
	CheckoutSecret(ctx context.Context, w inventory.SecretWrapper, org, id uuid.UUID) (openbao.WrappedSecret, inventory.Credential, error)
}

// Service decides and records connections.
type Service struct {
	// Tasks records the passes of the background loops (ADR-0128).
	Tasks  *tasks.Recorder
	db     *store.DB
	iam    *iam.Store
	access *access.Store
	inv    Wrapper
	// Vault is nil without OpenBao: every connection is then refused.
	Vault inventory.SecretWrapper
	// Certificates issues client certificates (ADR-0090); nil without
	// OpenBao or its PKI mount: certificate accounts are then refused.
	Certificates CertificateIssuer
	// SSHCertificates issues SSH certificates (ADR-0120); nil without
	// OpenBao or its SSH mount: certificate accounts on SSH targets are
	// then refused.
	SSHCertificates SSHCertificateIssuer
	// Secrets writes and destroys the passwords of rotations (ADR-0070);
	// nil without OpenBao: no rotation is made.
	Secrets   inventory.Vault
	rotations Rotations
	// Replayer is nil without object storage and OpenBao: recordings are
	// then listed but cannot be replayed.
	Replayer *Replayer
	// RecordingSearch indexes the text of recordings and searches it
	// (ADR-0122); it needs Replayer too.
	RecordingSearch bool
	textKick        chan struct{}
	// Objects deletes the recordings of an erased history (ADR-0164); nil
	// without object storage.
	Objects ObjectEraser
	// Storages opens the storages chosen in the console (ADR-0166); nil
	// knows only the installation's own (Replayer.Objects, Objects).
	Storages  Storages
	eraseKick chan struct{}
	// GatewayLossLimit returns the installation's gateway loss limit in
	// seconds (ADR-0047), nil when none is set; a nil func knows none.
	GatewayLossLimit func(ctx context.Context) (*int, error)
	// Permissions reads a member's permissions in an organization: a
	// module's rotation needs secrets:write again when a gateway claims
	// it. Nil refuses every such rotation.
	Permissions  Permissions
	Lifetime     time.Duration
	now          func() time.Time
	commandGroup commandGroup
}

// Permissions reads a member's permissions (authz.Store).
type Permissions interface {
	Permissions(ctx context.Context, org uuid.UUID, user iam.User) (authz.Set, error)
}

// New returns the service on db.
func New(db *store.DB, inv Wrapper) *Service {
	s := &Service{db: db, iam: iam.New(db), access: access.New(db), inv: inv, Lifetime: DefaultLifetime, now: time.Now,
		textKick: make(chan struct{}, 1), eraseKick: make(chan struct{}, 1)}
	if r, ok := inv.(Rotations); ok {
		s.rotations = r
	}
	return s
}

// sessionID is the audited console session, "" for none (a rotation a
// module asked for, ADR-0077).
func sessionID(id uuid.UUID) string {
	if id == uuid.Nil {
		return ""
	}
	return id.String()
}

// member checks that user belongs to org (ErrTargetNotFound otherwise:
// the inventory of another organization is never revealed).
func (s *Service) member(ctx context.Context, user, org uuid.UUID) error {
	orgs, err := s.iam.UserOrganizations(ctx, user)
	if err != nil {
		return err
	}
	if !slices.Contains(orgs, org) {
		return ErrTargetNotFound
	}
	return nil
}

// resolve finds the account the user named among the user's organizations.
func (s *Service) resolve(ctx context.Context, user uuid.UUID, t Target) (org, account uuid.UUID, err error) {
	return s.resolveIn(ctx, user, t, nil)
}

// resolveIn is resolve among the user's organizations that are in only,
// when only is not nil.
func (s *Service) resolveIn(ctx context.Context, user uuid.UUID, t Target, only []uuid.UUID) (org, account uuid.UUID, err error) {
	orgs, err := s.iam.UserOrganizations(ctx, user)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	if only != nil {
		orgs = slices.DeleteFunc(orgs, func(o uuid.UUID) bool { return !slices.Contains(only, o) })
	}
	if t.Org != "" {
		o, err := s.iam.GetOrganizationBySlug(ctx, t.Org)
		if errors.Is(err, iam.ErrNotFound) {
			return uuid.Nil, uuid.Nil, ErrTargetNotFound
		}
		if err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		// Only among the user's organizations: the inventory of another one
		// is never looked at, so its content cannot be probed.
		if !slices.Contains(orgs, o.ID) {
			return uuid.Nil, uuid.Nil, ErrTargetNotFound
		}
		orgs = []uuid.UUID{o.ID}
	}
	var found int
	for _, o := range orgs {
		var id uuid.UUID
		err := s.db.InOrg(ctx, o, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT ac.id FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
				WHERE ac.org_id = $1 AND lower(a.name) = lower($2) AND ac.username = $3`, o, t.Asset, t.Account).Scan(&id)
		})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			continue
		case err != nil:
			return uuid.Nil, uuid.Nil, err
		}
		found++
		org, account = o, id
	}
	switch found {
	case 0:
		return uuid.Nil, uuid.Nil, ErrTargetNotFound
	case 1:
		return org, account, nil
	}
	return uuid.Nil, uuid.Nil, ErrAmbiguous
}

// shellProtocol is the protocol an SSH client reaches account's asset by
// (ADR-0074): telnet when the asset offers Telnet and not SSH, ssh
// otherwise.
func (s *Service) shellProtocol(ctx context.Context, org, account uuid.UUID) (string, error) {
	var ssh, telnet bool
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce(bool_or(p.protocol = 'ssh'), false), coalesce(bool_or(p.protocol = 'telnet'), false)
			FROM accounts ac JOIN asset_protocols p ON p.org_id = ac.org_id AND p.asset_id = ac.asset_id
			WHERE ac.org_id = $1 AND ac.id = $2`, org, account).Scan(&ssh, &telnet)
	})
	if err != nil {
		return "", err
	}
	if telnet && !ssh {
		return ModeTelnet, nil
	}
	return "ssh", nil
}

// Authorize decides r. A refusal is audited (access.decision) and returned
// as *DeniedError; an allowed connection is recorded, audited with the
// decision, and returned with its wrapped credential.
func (s *Service) Authorize(ctx context.Context, r Request) (Grant, error) {
	org, account := r.Org, r.Account
	var err error
	switch {
	case account == uuid.Nil && r.Relay != nil:
		org, account, err = s.resolveIn(ctx, r.User.ID, r.Target, []uuid.UUID{r.Relay.Org})
	case account == uuid.Nil:
		org, account, err = s.resolve(ctx, r.User.ID, r.Target)
	case r.Relay != nil && org != r.Relay.Org:
		err = ErrTargetNotFound
	default:
		err = s.member(ctx, r.User.ID, org)
	}
	if err != nil {
		return Grant{}, err
	}
	if r.Protocol == "ssh" && r.Telnet {
		if r.Protocol, err = s.shellProtocol(ctx, org, account); err != nil {
			return Grant{}, err
		}
	}
	now := s.now()
	// Through an access relay, the client's address is the relay's word
	// (ADR-0043): a relay can lie about it. It is recorded, but a policy
	// meets an unknown address: an allow with source addresses does not
	// hold, a deny with source addresses does.
	source := r.Client
	if r.Relay != nil {
		source = netip.Addr{}
	}
	d, err := s.access.Decide(ctx, org, access.Request{User: r.User.ID, Account: account, Protocol: r.Protocol, SourceIP: source, At: now,
		Internal: r.Internal})
	if errors.Is(err, iam.ErrNotFound) {
		return Grant{}, ErrTargetNotFound
	}
	if err != nil {
		return Grant{}, err
	}
	if d.Reason == access.ReasonInternal && r.DecideFor != uuid.Nil && r.DecideFor != account {
		// A push through a service account (ADR-0153) is decided for the
		// account it changes; the connection holds no policy of its own,
		// as none names the service account it signs in as.
		f, err := s.access.Decide(ctx, org, access.Request{User: r.User.ID, Account: r.DecideFor, Protocol: r.Protocol, SourceIP: source, At: now})
		if errors.Is(err, iam.ErrNotFound) {
			return Grant{}, ErrTargetNotFound
		}
		if err != nil {
			return Grant{}, err
		}
		if !f.Allowed || !slices.Contains(f.Actions, access.ActionConnect) {
			d = f
			if f.Allowed {
				d = access.Decision{Reason: "action_not_allowed", Policies: f.Policies, Actions: []string{}}
			}
		} else {
			d.Until, d.Ends = f.Until, f.Ends
		}
	}
	g := Grant{ID: uuid.Must(uuid.NewV7()), Org: org, Account: account, Policies: d.Policies, Actions: d.Actions, Protocol: r.Protocol,
		ExpiresAt: expiry(now, s.Lifetime, d.Until)}
	actor := audit.UserActor(r.User.ID, r.User.Username)
	decision := func(allowed bool, reason string) audit.Event {
		policies := make([]string, len(d.Policies))
		for i, p := range d.Policies {
			policies[i] = p.String()
		}
		outcome := audit.Success
		if !allowed {
			outcome = audit.Failure
		}
		ev := audit.Event{Schema: AccessDecision, Org: org, Actor: &actor, SessionID: sessionID(r.Session),
			Target:  map[string]string{"account_id": account.String(), "protocol": r.Protocol},
			Outcome: outcome,
			Data: map[string]any{"decision_id": g.ID.String(), "allowed": allowed, "reason": reason,
				"matched_policy_ids": policies, "actions": d.Actions, "gateway": r.Gateway, "source_ip": addr(r.Client)}}
		if r.Relay != nil {
			ev.Data["relay_id"] = r.Relay.ID.String()
		}
		if d.Reason == access.ReasonInternal || r.Internal {
			ev.Data["internal"] = true
			if r.DecideFor != uuid.Nil {
				ev.Data["decided_for_account_id"] = r.DecideFor.String()
			}
		}
		return ev
	}
	deny := func(reason string, ret error) (Grant, error) {
		if err := audit.Write(ctx, s.db, decision(false, reason)); err != nil {
			return Grant{}, err
		}
		return Grant{}, ret
	}
	if !d.Allowed {
		return deny(d.Reason, &DeniedError{Reason: d.Reason})
	}
	// Panic mode (ADR-0046): checked before any secret is checked out, and
	// again under the asset's lock below.
	var frozen string
	if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var err error
		frozen, err = panicmode.FreezeReasonAccountTx(ctx, tx, org, r.User.ID, account)
		return err
	}); err != nil {
		return Grant{}, err
	}
	if frozen != "" {
		return deny(frozen, &DeniedError{Reason: frozen})
	}
	// A confirmation by a reviewer (ADR-0138), asked before any secret is
	// checked out.
	if d.Confirm != nil && !r.Confirmed {
		err := s.confirmed(ctx, r.User, r.Session, org, account, r.Protocol, r.Client, d, r.CanConfirm)
		var denied *DeniedError
		if errors.As(err, &denied) {
			return deny(denied.Reason, err)
		}
		if err != nil {
			return Grant{}, err
		}
	}
	// Masking (ADR-0108): only the workbench's results are masked, by a
	// gateway that says it masks them.
	var masks []maskpolicy.Policy
	if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var err error
		masks, err = maskpolicy.ApplicableTx(ctx, tx, org, maskpolicy.Scope{User: r.User.ID, Account: account, Protocol: r.Protocol})
		return err
	}); err != nil {
		return Grant{}, err
	}
	if len(masks) > 0 {
		switch {
		case !r.Workbench:
			return deny(ReasonMaskedWorkbenchOnly, &DeniedError{Reason: ReasonMaskedWorkbenchOnly})
		case !r.Masks:
			return deny("gateway_outdated", ErrGatewayOutdated)
		}
	}
	g.MaskingPolicies = maskpolicy.Rules(masks)
	if r.NeedsConnect && !slices.Contains(d.Actions, access.ActionConnect) {
		return deny("action_not_allowed", &DeniedError{Reason: "action_not_allowed"})
	}
	if !r.EnforcesActions && !slices.Contains(d.Actions, access.ActionConnect) {
		return deny("gateway_outdated", ErrGatewayOutdated)
	}
	if s.Vault == nil {
		return deny("credential_unavailable", ErrUnavailable)
	}
	cred, info, err := s.inv.CheckoutSecret(ctx, s.Vault, org, account)
	switch {
	case errors.Is(err, inventory.ErrNoSecret):
		return deny("no_secret", ErrNoSecret)
	case errors.Is(err, inventory.ErrAccountDisabled):
		return deny(access.ReasonAccountDisabled, &DeniedError{Reason: access.ReasonAccountDisabled})
	case errors.Is(err, inventory.ErrVaultUnavailable):
		return deny("credential_unavailable", fmt.Errorf("%w: %w", ErrUnavailable, err))
	case err != nil:
		return Grant{}, err
	}
	g.Credential, g.CredentialType, g.CredentialTemplate = cred, info.Type, info.Template
	if info.Type == inventory.CredentialCertificate {
		switch {
		case slices.Contains(sshCertificateProtocols, r.Protocol):
			// An SSH certificate (ADR-0120).
			if reason, err := s.sshCertificateUsable(r); err != nil {
				return deny(reason, err)
			}
		case !slices.Contains(certificateProtocols, r.Protocol):
			return deny(ReasonCertificateUnsupported, &DeniedError{Reason: ReasonCertificateUnsupported})
		case !r.ClientCertificates:
			return deny("gateway_outdated", ErrGatewayOutdated)
		case s.Certificates == nil:
			return deny("credential_unavailable", ErrUnavailable)
		}
	}
	jumpAccount, connector, err := s.zoneWay(ctx, org, account)
	if err != nil {
		return Grant{}, err
	}
	if connector != uuid.Nil {
		if !r.Connectors {
			return deny(ReasonConnectorUnsupported, &DeniedError{Reason: ReasonConnectorUnsupported})
		}
		g.Connector = &Connector{ID: connector}
	}
	if jumpAccount != uuid.Nil {
		if !r.Jumps {
			return deny(ReasonJumpUnsupported, &DeniedError{Reason: ReasonJumpUnsupported})
		}
		jcred, jinfo, err := s.inv.CheckoutSecret(ctx, s.Vault, org, jumpAccount)
		switch {
		case errors.Is(err, inventory.ErrNoSecret), errors.Is(err, inventory.ErrAccountDisabled):
			return deny(ReasonJumpUnavailable, &DeniedError{Reason: ReasonJumpUnavailable})
		case errors.Is(err, inventory.ErrVaultUnavailable):
			return deny("credential_unavailable", fmt.Errorf("%w: %w", ErrUnavailable, err))
		case err != nil:
			return Grant{}, err
		}
		if jinfo.Type == inventory.CredentialCertificate {
			// The jump host is reached by SSH: its certificate is an SSH
			// one, signed with the target's below (ADR-0120).
			if reason, err := s.sshCertificateUsable(r); err != nil {
				return deny(reason, err)
			}
		}
		g.Jump = &Jump{Account: jumpAccount, CredentialType: jinfo.Type, Credential: jcred, CredentialTemplate: jinfo.Template}
	}
	// lost is the reason the way to the asset no longer holds once it is
	// read under its locks.
	var lost string
	var certErr error
	refuse := func(tx pgx.Tx, reason string) error {
		lost = reason
		return audit.Append(ctx, tx, decision(false, reason))
	}
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var hostKey *string
		var zoned bool
		// The asset is locked: its address and its zone are read together,
		// and stay as read until the connection is recorded.
		if err := tx.QueryRow(ctx, `SELECT a.id, a.name, a.address, p.port, ac.username, a.ssh_host_key, a.zone_id IS NOT NULL
				FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
				JOIN asset_protocols p ON p.org_id = a.org_id AND p.asset_id = a.id AND p.protocol = $3
				WHERE ac.org_id = $1 AND ac.id = $2 FOR SHARE OF a`, org, account, r.Protocol).
			Scan(&g.Asset, &g.AssetName, &g.Address, &g.Port, &g.Username, &hostKey, &zoned); errors.Is(err, pgx.ErrNoRows) {
			// Deleted since the access was decided.
			return ErrTargetNotFound
		} else if err != nil {
			return err
		}
		if g.CredentialType == inventory.CredentialCertificate && slices.Contains(certificateProtocols, r.Protocol) {
			// Issued by the database's own authority (ADR-0091) for the
			// account's user name and organization, wrapped for the
			// gateway: the control plane never holds the key (ADR-0090),
			// and servers tell organizations apart (PT-07).
			wc, err := s.Certificates.WrapCertificate(ctx, openbao.AssetIssuer(g.Asset.String()), g.Username, org.String(), openbao.MaxWrapTTL)
			if errors.Is(err, openbao.ErrNoIssuer) {
				return refuse(tx, ReasonNoAuthority)
			}
			if err != nil {
				certErr = err
				return refuse(tx, "credential_unavailable")
			}
			g.ClientCertificate = &wc
		}
		if frozen, err := panicmode.FreezeReasonTx(ctx, tx, org, r.User.ID, g.Asset); err != nil {
			return err
		} else if frozen != "" {
			return refuse(tx, frozen)
		}
		sshCert := func(username string) (*openbao.WrappedSSHCertificate, string) {
			// Issued by the organization's authority for the account's
			// user name, wrapped for the gateway: the control plane never
			// holds the key, and servers trust only the organization's
			// authority (ADR-0120). Never before the freezes are checked.
			wc, err := s.SSHCertificates.WrapSSHCertificate(ctx, org.String(), username, openbao.SSHKeyID(r.User.Username, g.ID.String()), openbao.MaxWrapTTL)
			if errors.Is(err, openbao.ErrNoSSHAuthority) {
				return nil, ReasonNoSSHAuthority
			}
			if err != nil {
				certErr = err
				return nil, "credential_unavailable"
			}
			return &wc, ""
		}
		if g.CredentialType == inventory.CredentialCertificate && slices.Contains(sshCertificateProtocols, r.Protocol) {
			if !openbao.ValidSSHPrincipal(g.Username) {
				return refuse(tx, ReasonCertificateUnsupported)
			}
			var reason string
			if g.SSHCertificate, reason = sshCert(g.Username); reason != "" {
				return refuse(tx, reason)
			}
		}
		if zoned && g.Jump == nil && g.Connector == nil {
			// Put in a zone since its zone was looked up: never reached
			// directly at an address meant for the zone's network.
			return refuse(tx, ReasonJumpUnavailable)
		}
		if hostKey != nil {
			g.HostKey = *hostKey
		}
		if r.Protocol == ModeWeb {
			a, err := inventory.AssetTx(ctx, tx, org, g.Asset)
			if err != nil {
				return err
			}
			w := Web{Settings: inventory.DefaultWebSettings(), Certificate: a.WebCertificate}
			if a.Web != nil {
				w.Settings = *a.Web
			}
			g.Web = &w
		}
		if g.Jump != nil {
			// Read again under the asset's zone lock: the zone may have
			// changed its jump account, or the jump host its SSH port,
			// since the secret was checked out.
			var jumpKey *string
			err := tx.QueryRow(ctx, `SELECT j.id, j.name, j.address, p.port, ac.username, j.ssh_host_key
					FROM assets a JOIN zones z ON z.org_id = a.org_id AND z.id = a.zone_id
					JOIN accounts ac ON ac.org_id = z.org_id AND ac.id = z.jump_account_id
					JOIN assets j ON j.org_id = ac.org_id AND j.id = ac.asset_id
					JOIN asset_protocols p ON p.org_id = j.org_id AND p.asset_id = j.id AND p.protocol = 'ssh'
					WHERE a.org_id = $1 AND a.id = $2 AND z.jump_account_id = $3 AND j.status = 'active'
					FOR SHARE OF z`, org, g.Asset, g.Jump.Account).
				Scan(&g.Jump.Asset, &g.Jump.AssetName, &g.Jump.Address, &g.Jump.Port, &g.Jump.Username, &jumpKey)
			if errors.Is(err, pgx.ErrNoRows) {
				return refuse(tx, ReasonJumpUnavailable)
			}
			if err != nil {
				return err
			}
			if jumpKey != nil {
				g.Jump.HostKey = *jumpKey
			}
			if g.Jump.CredentialType == inventory.CredentialCertificate {
				if !openbao.ValidSSHPrincipal(g.Jump.Username) {
					return refuse(tx, ReasonCertificateUnsupported)
				}
				var reason string
				if g.Jump.SSHCertificate, reason = sshCert(g.Jump.Username); reason != "" {
					return refuse(tx, ReasonJumpUnavailable)
				}
			}
		}
		if g.Connector != nil {
			// Under the zone's lock as well: the zone still goes through
			// this connector, and the connector is not disabled.
			err := tx.QueryRow(ctx, `SELECT c.name FROM assets a JOIN zones z ON z.org_id = a.org_id AND z.id = a.zone_id
					JOIN connectors c ON c.org_id = z.org_id AND c.id = z.connector_id
					WHERE a.org_id = $1 AND a.id = $2 AND z.connector_id = $3 AND c.status = 'active'
					FOR SHARE OF z`, org, g.Asset, g.Connector.ID).Scan(&g.Connector.Name)
			if errors.Is(err, pgx.ErrNoRows) {
				return refuse(tx, ReasonConnectorUnavailable)
			}
			if err != nil {
				return err
			}
		}
		cps, err := commandpolicy.ApplicableTx(ctx, tx, org, commandpolicy.Scope{User: r.User.ID, Account: account, Protocol: r.Protocol})
		if err != nil {
			return err
		}
		g.CommandPolicies = commandpolicy.Rules(cps)
		if r.Protocol == "rdp" || r.Protocol == "vnc" {
			cd, err := clippolicy.DecideTx(ctx, tx, org, r.User.ID, account)
			if err != nil {
				return err
			}
			g.Clipboard = &cd
		}
		var jumpID, connectorID *uuid.UUID
		if g.Jump != nil {
			jumpID = &g.Jump.Account
		}
		if g.Connector != nil {
			connectorID = &g.Connector.ID
		}
		if _, err := tx.Exec(ctx, `INSERT INTO connections (id, org_id, user_id, asset_id, account_id, protocol, gateway,
				client_address, policies, actions, authorized_at, expires_at, gateway_instance, gateway_peer, jump_account_id,
				connector_id, relay_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
			g.ID, org, r.User.ID, g.Asset, account, r.Protocol, r.Gateway, addr(r.Client), g.Policies, g.Actions, now, g.ExpiresAt,
			nullText(r.Instance), nullText(r.Peer), jumpID, connectorID, relayID(r.Relay)); err != nil {
			return err
		}
		ev := decision(true, d.Reason)
		ev.Target["asset_id"] = g.Asset.String()
		if g.Jump != nil {
			ev.Data["jump_account_id"] = g.Jump.Account.String()
			ev.Data["jump_asset_id"] = g.Jump.Asset.String()
		}
		if g.Connector != nil {
			ev.Data["connector_id"] = g.Connector.ID.String()
		}
		if len(cps) > 0 {
			applied := make([]string, len(cps))
			for i, p := range cps {
				applied[i] = fmt.Sprintf("%s@%d", p.ID, p.Version)
			}
			ev.Data["command_policies"] = applied
		}
		if len(masks) > 0 {
			applied := make([]string, len(masks))
			for i, p := range masks {
				applied[i] = fmt.Sprintf("%s@%d", p.ID, p.Version)
			}
			ev.Data["masking_policies"] = applied
		}
		return audit.Append(ctx, tx, ev)
	})
	if err != nil {
		return Grant{}, err
	}
	if certErr != nil {
		return Grant{}, fmt.Errorf("%w: %w", ErrUnavailable, certErr)
	}
	if lost != "" {
		return Grant{}, &DeniedError{Reason: lost}
	}
	return g, nil
}

// Reasons of a refused connection to an asset of a zone (ADR-0040).
const (
	// ReasonJumpUnsupported: the gateway does not go through jump hosts
	// (the database gateway, or a previous version).
	ReasonJumpUnsupported = "jump_unsupported"
	// ReasonJumpUnavailable: the zone's jump account is disabled or has no
	// secret, or its asset is disabled or no longer reached with SSH.
	ReasonJumpUnavailable = "jump_unavailable"
	// ReasonJumpHostKeyMismatch ends a connection whose jump host
	// presented another host key than the trusted one.
	ReasonJumpHostKeyMismatch = "jump_host_key_mismatch"
)

// Reasons of a refused connection to an asset of a zone reached through a
// site connector (ADR-0042).
const (
	// ReasonConnectorUnsupported: the gateway does not reach assets through
	// connectors (the database gateway, or a previous version).
	ReasonConnectorUnsupported = "connector_unsupported"
	// ReasonConnectorUnavailable: the zone's connector is disabled.
	ReasonConnectorUnavailable = "connector_unavailable"
)

// ReasonMaskedWorkbenchOnly refuses a database client a connection that
// masking policies apply to (ADR-0108): only the SQL workbench's results
// are masked.
const ReasonMaskedWorkbenchOnly = "masking_workbench_only"

// zoneWay returns how the zone of account's asset is reached: its jump
// account or its connector. Both are uuid.Nil when the asset is in no zone.
func (s *Service) zoneWay(ctx context.Context, org, account uuid.UUID) (uuid.UUID, uuid.UUID, error) {
	var jump, connector *uuid.UUID
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT z.jump_account_id, z.connector_id FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			LEFT JOIN zones z ON z.org_id = a.org_id AND z.id = a.zone_id
			WHERE ac.org_id = $1 AND ac.id = $2`, org, account).Scan(&jump, &connector)
	})
	switch {
	case err != nil:
		return uuid.Nil, uuid.Nil, err
	case jump != nil:
		return *jump, uuid.Nil, nil
	case connector != nil:
		return uuid.Nil, *connector, nil
	}
	return uuid.Nil, uuid.Nil, nil
}

func addr(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// expiry is when a connection authorized at now ends at the latest: after
// lifetime, or sooner when the access that allows it ends sooner (a
// time-bound policy, a module grant).
func expiry(now time.Time, lifetime time.Duration, until *time.Time) time.Time {
	end := now.Add(lifetime)
	if until != nil && until.Before(end) {
		return *until
	}
	return end
}

// conn locks a connection of gateway and returns it.
type conn struct {
	user, asset, account uuid.UUID
	protocol, status     string
	expiresAt            time.Time
	startedAt            *time.Time
}

func lockConn(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, gateway string) (conn, error) {
	var c conn
	if org == uuid.Nil {
		return conn{}, ErrState
	}
	var gw string
	err := tx.QueryRow(ctx, `SELECT user_id, asset_id, account_id, protocol, status, expires_at, started_at, gateway
		FROM connections WHERE org_id = $1 AND id = $2 FOR UPDATE`, org, id).
		Scan(&c.user, &c.asset, &c.account, &c.protocol, &c.status, &c.expiresAt, &c.startedAt, &gw)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && gw != gateway) {
		return conn{}, ErrState
	}
	return c, err
}

// TrustHostKey checks the host key the target presented for a connection
// still being set up. The first key seen for an asset is trusted (and
// audited); afterwards only that key is accepted. A mismatch fails the
// connection. jump checks the key of the connection's jump host instead
// (ADR-0040), trusted on first use the same way; a connection that goes
// through none is refused.
func (s *Service) TrustHostKey(ctx context.Context, org, id uuid.UUID, gateway, key string, jump bool) error {
	if key == "" || len(key) > 8192 || strings.ContainsAny(key, "\r\n\x00") {
		return ErrState
	}
	var mismatch bool
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		c, err := lockConn(ctx, tx, org, id, gateway)
		if err != nil {
			return err
		}
		if c.status != StatusAuthorized {
			return ErrState
		}
		asset := c.asset
		if jump {
			err := tx.QueryRow(ctx, `SELECT ac.asset_id FROM connections c JOIN accounts ac ON ac.org_id = c.org_id AND ac.id = c.jump_account_id
				WHERE c.org_id = $1 AND c.id = $2`, org, id).Scan(&asset)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrState
			}
			if err != nil {
				return err
			}
		}
		var known *string
		if err := tx.QueryRow(ctx, "SELECT ssh_host_key FROM assets WHERE org_id = $1 AND id = $2 FOR UPDATE", org, asset).
			Scan(&known); err != nil {
			return err
		}
		switch {
		case known != nil && *known == key:
			return nil
		case known != nil:
			mismatch = true
			reason := "host_key_mismatch"
			if jump {
				reason = ReasonJumpHostKeyMismatch
			}
			return s.end(ctx, tx, org, id, c, StatusFailed, reason)
		}
		if _, err := tx.Exec(ctx, "UPDATE assets SET ssh_host_key = $3 WHERE org_id = $1 AND id = $2", org, asset, key); err != nil {
			return err
		}
		extra := map[string]any{"connection_id": id.String()}
		if jump {
			extra["as_jump_host"] = true
		}
		return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org,
			Actor:   &audit.Actor{Type: audit.ActorSystem, Display: gateway},
			Outcome: audit.Success, Data: audit.Change("asset", "ssh_host_key.trusted", asset, extra)})
	})
	if err != nil {
		return err
	}
	if mismatch {
		return ErrHostKeyMismatch
	}
	return nil
}

// rdpFingerprint is the form of an RDP certificate's SHA-256 fingerprint.
var rdpFingerprint = regexp.MustCompile(`^([0-9a-f]{2}:){31}[0-9a-f]{2}$`)

// TrustRDPCertificate checks the certificate an RDP server presented for a
// desktop still being set up, as the asset says (ADR-0135): by default as
// TrustHostKey does for SSH (ADR-0083), the first one seen for the asset
// trusted and audited, afterwards only that one; only the fingerprint an
// administrator pinned; or a chain to the asset's authorities for its
// name, the fingerprint then following renewals. A refusal fails the
// connection. chain is what the server sent, its own certificate first.
func (s *Service) TrustRDPCertificate(ctx context.Context, org, id uuid.UUID, gateway, fingerprint string, chain [][]byte) error {
	if !rdpFingerprint.MatchString(fingerprint) {
		return ErrState
	}
	var refused bool
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		c, err := lockConn(ctx, tx, org, id, gateway)
		if err != nil {
			return err
		}
		if c.status != StatusAuthorized || c.protocol != ModeRDP {
			return ErrState
		}
		var known *string
		var check, ca, name, address string
		if err := tx.QueryRow(ctx, `SELECT rdp_certificate, rdp_certificate_check, coalesce(rdp_certificate_ca, ''),
				coalesce(rdp_certificate_name, ''), address FROM assets WHERE org_id = $1 AND id = $2 FOR UPDATE`, org, c.asset).
			Scan(&known, &check, &ca, &name, &address); err != nil {
			return err
		}
		refuse := func(reason string) error {
			refused = true
			return s.end(ctx, tx, org, id, c, StatusFailed, reason)
		}
		trust := func(action string) error {
			if _, err := tx.Exec(ctx, "UPDATE assets SET rdp_certificate = $3 WHERE org_id = $1 AND id = $2", org, c.asset, fingerprint); err != nil {
				return err
			}
			return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org,
				Actor:   &audit.Actor{Type: audit.ActorSystem, Display: gateway},
				Outcome: audit.Success, Data: audit.Change("asset", "rdp_certificate."+action, c.asset,
					map[string]any{"connection_id": id.String(), "fingerprint": fingerprint, "check": check})})
		}
		switch check {
		case inventory.RDPCheckPinned:
			switch {
			case known == nil:
				return refuse("rdp_certificate_unpinned")
			case *known != fingerprint:
				return refuse("rdp_certificate_mismatch")
			}
			return nil
		case inventory.RDPCheckAuthority:
			if err := verifyRDPChain(fingerprint, chain, ca, rdpCertName(name, address), s.now()); err != nil {
				return refuse("rdp_certificate_untrusted")
			}
			switch {
			case known != nil && *known == fingerprint:
				return nil
			case known != nil:
				return trust("renewed")
			}
			return trust("trusted")
		}
		switch {
		case known != nil && *known == fingerprint:
			return nil
		case known != nil:
			return refuse("rdp_certificate_mismatch")
		}
		return trust("trusted")
	})
	if err != nil {
		return err
	}
	if refused {
		return ErrCertificateMismatch
	}
	return nil
}

// rdpCertName is the name an authority's certificate must be for: the
// asset's own, else the host of its address.
func rdpCertName(name, address string) string {
	if name != "" {
		return name
	}
	if h, _, err := net.SplitHostPort(address); err == nil {
		return h
	}
	return strings.Trim(address, "[]")
}

// maxRDPChain bounds the certificates of a chain, and the size of each.
const (
	maxRDPChain     = 8
	maxRDPChainCert = 16 << 10
)

// verifyRDPChain checks that chain, whose first certificate has
// fingerprint, leads to the authorities ca (PEM; the system's when empty)
// for name. Any extended key usage is accepted: certificates of Windows'
// Remote Desktop Authentication template carry their own.
func verifyRDPChain(fingerprint string, chain [][]byte, ca, name string, now time.Time) error {
	if len(chain) == 0 || len(chain) > maxRDPChain {
		return errors.New("no chain")
	}
	certs := make([]*x509.Certificate, 0, len(chain))
	for _, der := range chain {
		if len(der) > maxRDPChainCert {
			return errors.New("certificate too large")
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		certs = append(certs, c)
	}
	sum := sha256.Sum256(certs[0].Raw)
	if fp, _ := inventory.NormalizeRDPFingerprint(hex.EncodeToString(sum[:])); fp != fingerprint {
		return errors.New("the chain is not the fingerprint's")
	}
	opts := x509.VerifyOptions{DNSName: name, Intermediates: x509.NewCertPool(), CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	for _, c := range certs[1:] {
		opts.Intermediates.AddCert(c)
	}
	if ca != "" {
		pool, ok := inventory.ParseRDPCA(ca)
		if !ok {
			return errors.New("unreadable authorities")
		}
		opts.Roots = pool
	}
	_, err := certs[0].Verify(opts)
	return err
}

// TrustSQLServerCertificate does the same for the certificate a SQL
// Server presented to the database gateway before the account's LOGIN7
// (ADR-0105), when the gateway does not verify it against authorities.
func (s *Service) TrustSQLServerCertificate(ctx context.Context, org, id uuid.UUID, gateway, fingerprint string) error {
	return s.trustCertificate(ctx, org, id, gateway, fingerprint, ProtocolSQLServer)
}

// certificateColumns are the asset columns that keep the certificate
// trusted on first use for a protocol, and the names of their audit events
// and mismatch reasons.
var certificateColumns = map[string]string{ModeRDP: "rdp_certificate", ProtocolSQLServer: "sqlserver_certificate", ModeWeb: "web_certificate"}

// TrustWebCertificate checks the public key of the certificate a web
// interface presented that no system authority vouches for (ADR-0125): as
// for RDP, the first one is trusted and audited, then only that one.
func (s *Service) TrustWebCertificate(ctx context.Context, org, id uuid.UUID, gateway, fingerprint string) error {
	return s.trustCertificate(ctx, org, id, gateway, fingerprint, ModeWeb)
}

func (s *Service) trustCertificate(ctx context.Context, org, id uuid.UUID, gateway, fingerprint, protocol string) error {
	column := certificateColumns[protocol]
	if column == "" || !rdpFingerprint.MatchString(fingerprint) {
		return ErrState
	}
	var mismatch bool
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		c, err := lockConn(ctx, tx, org, id, gateway)
		if err != nil {
			return err
		}
		if c.status != StatusAuthorized || c.protocol != protocol {
			return ErrState
		}
		var known *string
		if err := tx.QueryRow(ctx, "SELECT "+column+" FROM assets WHERE org_id = $1 AND id = $2 FOR UPDATE", org, c.asset). // #nosec G202 -- a column of certificateColumns
																	Scan(&known); err != nil {
			return err
		}
		switch {
		case known != nil && *known == fingerprint:
			return nil
		case known != nil:
			mismatch = true
			return s.end(ctx, tx, org, id, c, StatusFailed, column+"_mismatch")
		}
		if _, err := tx.Exec(ctx, "UPDATE assets SET "+column+" = $3 WHERE org_id = $1 AND id = $2", org, c.asset, fingerprint); err != nil { // #nosec G202 -- a column of certificateColumns
			return err
		}
		return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org,
			Actor:   &audit.Actor{Type: audit.ActorSystem, Display: gateway},
			Outcome: audit.Success, Data: audit.Change("asset", column+".trusted", c.asset,
				map[string]any{"connection_id": id.String(), "fingerprint": fingerprint})})
	})
	if err != nil {
		return err
	}
	if mismatch {
		return ErrCertificateMismatch
	}
	return nil
}

// Start records that the gateway opened the session to the target.
func (s *Service) Start(ctx context.Context, org, id uuid.UUID, gateway string) error {
	return s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		c, err := lockConn(ctx, tx, org, id, gateway)
		if err != nil {
			return err
		}
		now := s.now()
		if c.status != StatusAuthorized || !now.Before(c.expiresAt) {
			return ErrState
		}
		if _, err := tx.Exec(ctx, "UPDATE connections SET status = 'active', started_at = $3 WHERE org_id = $1 AND id = $2",
			org, id, now); err != nil {
			return err
		}
		return audit.Append(ctx, tx, s.sessionEvent(ctx, tx, SessionStarted, org, id, c, audit.Success, nil))
	})
}

// End records that the session ended: closed normally, or failed with
// reason. Ending an ended connection changes nothing.
func (s *Service) End(ctx context.Context, org, id uuid.UUID, gateway string, failed bool, reason string) error {
	if !reasonOK(reason) {
		return ErrState
	}
	return s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		c, err := lockConn(ctx, tx, org, id, gateway)
		if err != nil {
			return err
		}
		if c.status == StatusClosed || c.status == StatusFailed {
			return nil
		}
		status := StatusClosed
		if failed {
			status = StatusFailed
		}
		return s.end(ctx, tx, org, id, c, status, reason)
	})
}

func (s *Service) end(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, c conn, status, reason string) error {
	now := s.now()
	if _, err := tx.Exec(ctx, "UPDATE connections SET status = $3, reason = $4, ended_at = $5 WHERE org_id = $1 AND id = $2",
		org, id, status, reason, now); err != nil {
		return err
	}
	outcome := audit.Success
	if status == StatusFailed {
		outcome = audit.Failure
	}
	data := map[string]any{"status": status, "reason": reason}
	if c.startedAt != nil {
		data["duration_seconds"] = int64(now.Sub(*c.startedAt) / time.Second)
	}
	return audit.Append(ctx, tx, s.sessionEvent(ctx, tx, SessionEnded, org, id, c, outcome, data))
}

func (s *Service) sessionEvent(ctx context.Context, tx pgx.Tx, schema string, org, id uuid.UUID, c conn, outcome string, data map[string]any) audit.Event {
	actor := audit.Actor{Type: audit.ActorUser, ID: c.user.String()}
	var username string
	if err := tx.QueryRow(ctx, "SELECT username FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 AND m.user_id = $2",
		org, c.user).Scan(&username); err == nil {
		actor.Display = username
	}
	if data == nil {
		data = map[string]any{}
	}
	data["connection_id"] = id.String()
	return audit.Event{Schema: schema, Org: org, Actor: &actor, SessionID: id.String(),
		Target:  map[string]string{"asset_id": c.asset.String(), "account_id": c.account.String(), "protocol": c.protocol},
		Outcome: outcome, Data: data}
}

func reasonOK(r string) bool {
	if len(r) > 64 {
		return false
	}
	for _, c := range r {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// relayID is the relay a connection came through, nil from inside.
func relayID(r *Relay) *uuid.UUID {
	if r == nil {
		return nil
	}
	return &r.ID
}
