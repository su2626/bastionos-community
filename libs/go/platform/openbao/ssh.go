// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/openbao/openbao/api/v2"
	"golang.org/x/crypto/ssh"
)

// Ephemeral SSH user certificates (ADR-0120). Each organization has its
// own authority, an issuer of OpenBao's SSH mount whose key never leaves
// OpenBao, and a role of the same name that signs with it. For a
// connection on an account of credential type certificate, the control
// plane asks that role to issue a new key pair and its certificate for
// the account's user name, response-wrapped, so that it never holds the
// key; the SSH gateway checks what the token wraps, unwraps it once and
// signs in with the key and its certificate. Servers trust the authority
// with TrustedUserCAKeys and need nothing per user or per connection.

// DefaultSSHMount is the SSH mount of the authorities by default.
const DefaultSSHMount = "bastionos-ssh"

// Lifetimes of an SSH certificate.
const (
	// SSHCertificateTTL is what the control plane asks for: long enough
	// for the sign-in once the wrapping token is spent. The connection
	// lasts as long as it lasts: a certificate is checked at sign-in only.
	SSHCertificateTTL = 5 * time.Minute
	// MaxSSHCertificateTTL is the longest life the gateway accepts; it is
	// also the role's max_ttl.
	MaxSSHCertificateTTL = 15 * time.Minute
)

// SSHExtensions are the extensions of every certificate: a terminal, and
// the TCP forwarding a jump host gives the gateway. Neither agent nor X11
// forwarding, nor the user's rc file.
var SSHExtensions = []string{"permit-port-forwarding", "permit-pty"}

// ErrSSHUnavailable means no SSH mount is configured (BASTION_OPENBAO_SSH_MOUNT empty).
var ErrSSHUnavailable = errors.New("openbao: no SSH mount for SSH certificates")

// ErrNoSSHAuthority means the organization has no SSH authority yet: an
// administrator sets it up (EnsureSSHAuthority).
var ErrNoSSHAuthority = errors.New("openbao: the organization has no SSH certificate authority")

// SSHIssuer names the issuer, and the role, of the organization org.
func SSHIssuer(org string) string { return "org-" + org }

// sshIssuerRE accepts an SSHIssuer name.
var sshIssuerRE = regexp.MustCompile(`^org-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// principalRE accepts the user name of a certificate: what a Unix or
// Windows OpenSSH server compares with the login name. No comma, which
// would split the list of principals, and no space or control character.
var principalRE = regexp.MustCompile(`^[A-Za-z0-9_.@\\$-]{1,64}$`)

// ValidSSHPrincipal tells whether user can be the principal of a certificate.
func ValidSSHPrincipal(user string) bool { return principalRE.MatchString(user) }

// keyIDRE accepts a key ID: printable ASCII without quotes, which servers write in their logs.
var keyIDRE = regexp.MustCompile(`^[\x21\x23-\x26\x28-\x7e]{1,128}$`)

// SSHKeyID is the key ID of the certificate of one connection: sshd logs
// it ("ID bastionos:alice:<connection>"), so a server's own log names the
// BastionOS user and the connection. Characters a log could mistake are
// replaced.
func SSHKeyID(user, connection string) string {
	clean := func(s string, n int) string {
		var b strings.Builder
		for _, r := range s {
			if b.Len() >= n {
				break
			}
			if r > 0x20 && r < 0x7f && r != '"' && r != '\'' && r != ':' {
				b.WriteRune(r)
			} else {
				b.WriteByte('_')
			}
		}
		return b.String()
	}
	return "bastionos:" + clean(user, 64) + ":" + clean(connection, 40)
}

// SSHAuthority is the public key of an organization's authority: what its
// servers trust. It is no secret.
type SSHAuthority struct {
	PublicKey string // authorized_keys form, with a comment naming it
	SHA256    string // ssh-keygen's fingerprint, "SHA256:..."
}

func parseSSHAuthority(p, name string) (SSHAuthority, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(p))
	if err != nil {
		return SSHAuthority{}, errors.New("openbao ssh: no authority public key")
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " bastionos-" + name
	return SSHAuthority{PublicKey: line, SHA256: ssh.FingerprintSHA256(k)}, nil
}

// sshNotFound tells an OpenBao answer about a missing issuer or role,
// which the SSH engine gives with status 400.
func sshNotFound(err error) bool {
	var re *api.ResponseError
	if errors.As(err, &re) {
		if re.StatusCode == http.StatusNotFound {
			return true
		}
		for _, e := range re.Errors {
			if strings.Contains(e, "unable to find issuer") || strings.Contains(e, "unknown role") {
				return true
			}
		}
	}
	return false
}

// SSHAuthorityOf returns the authority of the organization org,
// ErrNoSSHAuthority when it has none.
func (c *Client) SSHAuthorityOf(ctx context.Context, org string) (SSHAuthority, error) {
	if c.cfg.SSHMount == "" {
		return SSHAuthority{}, ErrSSHUnavailable
	}
	name := SSHIssuer(org)
	if !sshIssuerRE.MatchString(name) {
		return SSHAuthority{}, errors.New("openbao ssh: invalid organization")
	}
	s, err := c.api.Logical().ReadWithContext(ctx, c.cfg.SSHMount+"/issuer/"+name)
	if err != nil {
		if sshNotFound(err) {
			return SSHAuthority{}, ErrNoSSHAuthority
		}
		return SSHAuthority{}, fmt.Errorf("openbao ssh: %w", scrub(err))
	}
	if s == nil {
		return SSHAuthority{}, ErrNoSSHAuthority
	}
	if n, _ := s.Data["issuer_name"].(string); n != name {
		return SSHAuthority{}, errors.New("openbao ssh: another issuer answered")
	}
	p, _ := s.Data["public_key"].(string)
	return parseSSHAuthority(p, name)
}

// sshRole is the role of an organization: user certificates only, from
// the organization's issuer, for the principals the control plane names,
// with a key OpenBao generates (ed25519), short-lived.
func sshRole(issuer string) map[string]any {
	ext := map[string]any{}
	for _, e := range SSHExtensions {
		ext[e] = ""
	}
	return map[string]any{
		"key_type": "ca", "issuer_ref": issuer,
		"allow_user_certificates": true, "allow_host_certificates": false,
		"allowed_users": "*", "allow_empty_principals": false, "default_user": "",
		"allow_user_key_ids": true,
		"ttl":                strconv.Itoa(int(SSHCertificateTTL/time.Second)) + "s",
		"max_ttl":            strconv.Itoa(int(MaxSSHCertificateTTL/time.Second)) + "s",
		"default_extensions": ext, "allowed_extensions": strings.Join(SSHExtensions, ","),
		"allowed_critical_options": "", "default_critical_options": map[string]any{},
		"allowed_user_key_types_lengths": map[string]any{"ssh-ed25519": []int{0}},
		"not_before_duration":            "30s",
	}
}

// EnsureSSHAuthority returns the authority of the organization org,
// generating it first when it has none (an ed25519 key that never leaves
// OpenBao). created tells which. The organization's role is written
// either way, so that a role lost or changed is set back.
func (c *Client) EnsureSSHAuthority(ctx context.Context, org string) (a SSHAuthority, created bool, err error) {
	a, err = c.SSHAuthorityOf(ctx, org)
	if err != nil && !errors.Is(err, ErrNoSSHAuthority) {
		return a, false, err
	}
	name := SSHIssuer(org)
	l := c.api.Logical()
	if errors.Is(err, ErrNoSSHAuthority) {
		s, err := l.WriteWithContext(ctx, c.cfg.SSHMount+"/issuers/import/"+name, map[string]any{
			"generate_signing_key": true, "key_type": "ssh-ed25519",
		})
		if err != nil {
			// Another control plane made it at the same time.
			if a, err2 := c.SSHAuthorityOf(ctx, org); err2 == nil {
				return c.ensureSSHRole(ctx, name, a, false)
			}
			return SSHAuthority{}, false, fmt.Errorf("openbao ssh: %w", scrub(err))
		}
		if s == nil {
			return SSHAuthority{}, false, errors.New("openbao ssh: empty answer")
		}
		p, _ := s.Data["public_key"].(string)
		if a, err = parseSSHAuthority(p, name); err != nil {
			return SSHAuthority{}, false, err
		}
		created = true
	}
	return c.ensureSSHRole(ctx, name, a, created)
}

func (c *Client) ensureSSHRole(ctx context.Context, name string, a SSHAuthority, created bool) (SSHAuthority, bool, error) {
	if _, err := c.api.Logical().WriteWithContext(ctx, c.cfg.SSHMount+"/roles/"+name, sshRole(name)); err != nil {
		return SSHAuthority{}, false, fmt.Errorf("openbao ssh role: %w", scrub(err))
	}
	return a, created, nil
}

// WrappedSSHCertificate is a response-wrapped issue of an SSH key pair and
// its certificate. Its token is a credential: it is never logged
// (LogValue, String).
type WrappedSSHCertificate struct {
	Token     string    `json:"token"`     // single-use wrapping token
	Mount     string    `json:"mount"`     // SSH mount
	Role      string    `json:"role"`      // the organization's role (SSHIssuer)
	Principal string    `json:"principal"` // the account's user name
	KeyID     string    `json:"key_id"`    // what the server logs (SSHKeyID)
	Expires   time.Time `json:"expires"`   // the token is useless after this
}

// String hides the token.
func (w WrappedSSHCertificate) String() string {
	return fmt.Sprintf("wrapped SSH certificate %s/%s for %q (%s) until %s", w.Mount, w.Role, w.Principal, w.KeyID,
		w.Expires.UTC().Format(time.RFC3339))
}

// GoString hides the token from %#v.
func (w WrappedSSHCertificate) GoString() string { return w.String() }

// LogValue hides the token from slog.
func (w WrappedSSHCertificate) LogValue() slog.Value {
	return slog.GroupValue(slog.String("mount", w.Mount), slog.String("role", w.Role), slog.String("principal", w.Principal),
		slog.String("key_id", w.KeyID), slog.Time("expires", w.Expires))
}

func sshIssuePath(mount, role string) string { return mount + "/issue/" + role }

// WrapSSHCertificate has the role of the organization org issue a key pair
// and its certificate for principal, response-wrapped (ttl at most
// MaxWrapTTL). Only the wrapping token comes back. ErrNoSSHAuthority
// means the organization has no authority or no role.
func (c *Client) WrapSSHCertificate(ctx context.Context, org, principal, keyID string, ttl time.Duration) (WrappedSSHCertificate, error) {
	if c.cfg.SSHMount == "" {
		return WrappedSSHCertificate{}, ErrSSHUnavailable
	}
	role := SSHIssuer(org)
	if !sshIssuerRE.MatchString(role) || !principalRE.MatchString(principal) || !keyIDRE.MatchString(keyID) || ttl < time.Second || ttl > MaxWrapTTL {
		return WrappedSSHCertificate{}, errors.New("openbao ssh issue: invalid organization, principal, key ID or TTL")
	}
	r := c.api.NewRequest(http.MethodPost, "/v1/"+sshIssuePath(c.cfg.SSHMount, role))
	if err := r.SetJSONBody(map[string]any{
		"key_type": "ed25519", "cert_type": "user", "valid_principals": principal, "key_id": keyID,
		"ttl": strconv.Itoa(int(SSHCertificateTTL/time.Second)) + "s",
	}); err != nil {
		return WrappedSSHCertificate{}, errors.New("openbao ssh issue: request")
	}
	r.WrapTTL = strconv.Itoa(int(ttl/time.Second)) + "s"
	resp, err := c.api.RawRequestWithContext(ctx, r)
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil {
		if sshNotFound(err) {
			return WrappedSSHCertificate{}, ErrNoSSHAuthority
		}
		return WrappedSSHCertificate{}, fmt.Errorf("openbao ssh issue: %w", scrub(err))
	}
	s, err := api.ParseSecret(resp.Body)
	if err != nil {
		return WrappedSSHCertificate{}, errors.New("openbao ssh issue: unreadable response")
	}
	// Fail closed if the server ignored the wrapping request: the key
	// itself would be in Data, and it is dropped here.
	if s == nil || s.WrapInfo == nil || s.WrapInfo.Token == "" || len(s.Data) != 0 {
		return WrappedSSHCertificate{}, errors.New("openbao ssh issue: response is not wrapped")
	}
	created := s.WrapInfo.CreationTime
	if created.IsZero() {
		created = time.Now()
	}
	return WrappedSSHCertificate{Token: s.WrapInfo.Token, Mount: c.cfg.SSHMount, Role: role, Principal: principal, KeyID: keyID,
		Expires: created.Add(time.Duration(s.WrapInfo.TTL) * time.Second)}, nil
}

// UnwrapSSHCertificate checks that w wraps an issue of w.Role made with a
// TTL of at most MaxWrapTTL, unwraps it, and checks the certificate (see
// checkSSHCertificate). It returns a signer that signs in with the key and
// presents the certificate. The token is spent by the unwrap even when a
// later check fails.
func (c *Client) UnwrapSSHCertificate(ctx context.Context, w WrappedSSHCertificate) (ssh.Signer, *ssh.Certificate, error) {
	if w.Token == "" || !validPath(w.Mount) || !sshIssuerRE.MatchString(w.Role) || !principalRE.MatchString(w.Principal) || !keyIDRE.MatchString(w.KeyID) {
		return nil, nil, ErrWrapMismatch
	}
	l := c.api.Logical()
	info, err := l.WriteWithContext(ctx, "sys/wrapping/lookup", map[string]any{"token": w.Token})
	if err != nil {
		return nil, nil, wrapError("lookup", err)
	}
	if info == nil {
		return nil, nil, ErrWrapInvalid
	}
	path, _ := info.Data["creation_path"].(string)
	ttl, ok := number(info.Data["creation_ttl"])
	if path != sshIssuePath(w.Mount, w.Role) || !ok || ttl < 1 || time.Duration(ttl)*time.Second > MaxWrapTTL {
		return nil, nil, ErrWrapMismatch
	}
	s, err := l.WriteWithContext(ctx, "sys/wrapping/unwrap", map[string]any{"token": w.Token})
	if err != nil {
		return nil, nil, wrapError("unwrap", err)
	}
	if s == nil {
		return nil, nil, ErrWrapInvalid
	}
	keyPEM, _ := s.Data["private_key"].(string)
	signed, _ := s.Data["signed_key"].(string)
	return checkSSHCertificate(keyPEM, signed, w.Principal, w.KeyID, time.Now())
}

// checkSSHCertificate parses an issued key and its certificate, and
// checks them: a user certificate, signed by the key it names, for the
// one principal and key ID asked for, valid now and for at most
// MaxSSHCertificateTTL, with no critical option and no other extension
// than SSHExtensions, certifying that key.
func checkSSHCertificate(keyPEM, signed, principal, keyID string, now time.Time) (ssh.Signer, *ssh.Certificate, error) {
	key, err := ssh.ParsePrivateKey([]byte(keyPEM))
	if err != nil {
		return nil, nil, errors.New("openbao ssh unwrap: no usable private key")
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(signed))
	if err != nil {
		return nil, nil, errors.New("openbao ssh unwrap: unreadable certificate")
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, nil, fmt.Errorf("%w: not a certificate", ErrWrapMismatch)
	}
	if cert.CertType != ssh.UserCert {
		return nil, nil, fmt.Errorf("%w: not a user certificate", ErrWrapMismatch)
	}
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != principal {
		return nil, nil, fmt.Errorf("%w: the certificate is not for that user", ErrWrapMismatch)
	}
	if cert.KeyId != keyID {
		return nil, nil, fmt.Errorf("%w: the certificate has another key ID", ErrWrapMismatch)
	}
	if len(cert.CriticalOptions) != 0 {
		return nil, nil, fmt.Errorf("%w: the certificate has critical options", ErrWrapMismatch)
	}
	for e := range cert.Extensions {
		if !contains(SSHExtensions, e) {
			return nil, nil, fmt.Errorf("%w: the certificate has the extension %q", ErrWrapMismatch, e)
		}
	}
	if !bytes.Equal(cert.Key.Marshal(), key.PublicKey().Marshal()) {
		return nil, nil, fmt.Errorf("%w: the certificate is for another key", ErrWrapMismatch)
	}
	after := time.Unix(int64(cert.ValidAfter), 0)   // #nosec G115 -- checked against now below
	before := time.Unix(int64(cert.ValidBefore), 0) // #nosec G115 -- a value past int64 is refused as too long
	if cert.ValidBefore > uint64(1)<<62 || now.Before(after.Add(-time.Minute)) || !now.Before(before) || before.Sub(now) > MaxSSHCertificateTTL {
		return nil, nil, fmt.Errorf("%w: the certificate is not valid now or lives too long", ErrWrapMismatch)
	}
	checker := ssh.CertChecker{Clock: func() time.Time { return now.Add(time.Minute) }}
	if now.After(after) {
		checker.Clock = func() time.Time { return now }
	}
	if err := checker.CheckCert(principal, cert); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrWrapMismatch, err)
	}
	signer, err := ssh.NewCertSigner(cert, key)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrWrapMismatch, err)
	}
	return signer, cert, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
