// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openbao/openbao/api/v2"
)

// Client certificates of database connections (ADR-0090). The control
// plane asks the PKI role to issue one with response wrapping, so that it
// never holds the private key; the database gateway checks what the token
// wraps, unwraps it once, and presents the certificate to the server.
// Each database asset has its own authority, an issuer of the PKI mount
// (ADR-0091): a server trusts only the certificates issued for it.

// Lifetimes of a database client certificate.
const (
	// CertificateTTL is what the control plane asks for: long enough for a
	// handshake after the wrapping token is spent.
	CertificateTTL = 5 * time.Minute
	// MaxCertificateTTL is the longest life the gateway accepts.
	MaxCertificateTTL = 15 * time.Minute
)

// WrappedCertificate is a response-wrapped issue of a client certificate.
// Its token is a credential: it is never logged (LogValue, String).
type WrappedCertificate struct {
	Token      string `json:"token"`       // single-use wrapping token
	Mount      string `json:"mount"`       // PKI mount
	Issuer     string `json:"issuer"`      // the asset's issuer (AssetIssuer)
	Role       string `json:"role"`        // PKI role
	CommonName string `json:"common_name"` // the account's user name
	// Organization is the ID of the account's organization: the subject's
	// serialNumber, which servers check so that one organization's
	// certificates never sign in to another's databases (PT-07).
	Organization string    `json:"organization"`
	Expires      time.Time `json:"expires"` // the token is useless after this
}

// String hides the token.
func (w WrappedCertificate) String() string {
	return fmt.Sprintf("wrapped certificate %s/%s/%s for %q of %s until %s", w.Mount, w.Issuer, w.Role, w.CommonName, w.Organization,
		w.Expires.UTC().Format(time.RFC3339))
}

// GoString hides the token from %#v.
func (w WrappedCertificate) GoString() string { return w.String() }

// LogValue hides the token from slog.
func (w WrappedCertificate) LogValue() slog.Value {
	return slog.GroupValue(slog.String("mount", w.Mount), slog.String("issuer", w.Issuer), slog.String("role", w.Role),
		slog.String("common_name", w.CommonName), slog.String("organization", w.Organization), slog.Time("expires", w.Expires))
}

// orgRE accepts an organization ID, the subject's serialNumber.
var orgRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ErrPKIUnavailable means no PKI mount is configured (BASTION_OPENBAO_PKI_MOUNT empty).
var ErrPKIUnavailable = errors.New("openbao: no PKI mount for database client certificates")

// ErrNoIssuer means the asset has no authority yet: an administrator
// sets it up from the asset (EnsureIssuer).
var ErrNoIssuer = errors.New("openbao: the database has no client certificate authority")

// AssetIssuer is the name of the issuer, and of its key, that signs the
// client certificates of the database asset (ADR-0091).
func AssetIssuer(asset string) string { return "asset-" + asset }

// issuerRE accepts an AssetIssuer name.
var issuerRE = regexp.MustCompile(`^asset-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func issuePath(mount, issuer, role string) string {
	return mount + "/issuer/" + issuer + "/issue/" + role
}

// notFound tells an OpenBao answer about a missing issuer, which the PKI
// engine gives as an error with status 500 or 400.
func notFound(err error) bool {
	var re *api.ResponseError
	if errors.As(err, &re) {
		if re.StatusCode == http.StatusNotFound {
			return true
		}
		for _, e := range re.Errors {
			if strings.Contains(e, "unable to find PKI issuer") {
				return true
			}
		}
	}
	return false
}

// WrapCertificate issues a client certificate for commonName of the
// organization org (the subject's serialNumber) from issuer with the
// configured PKI role, response-wrapped (ttl at most MaxWrapTTL). Only
// the wrapping token comes back. ErrNoIssuer means the issuer does not
// exist.
func (c *Client) WrapCertificate(ctx context.Context, issuer, commonName, org string, ttl time.Duration) (WrappedCertificate, error) {
	if c.cfg.PKIMount == "" {
		return WrappedCertificate{}, ErrPKIUnavailable
	}
	if !issuerRE.MatchString(issuer) || commonName == "" || len(commonName) > 64 || !orgRE.MatchString(org) || ttl < time.Second || ttl > MaxWrapTTL {
		return WrappedCertificate{}, errors.New("openbao issue: invalid issuer, common name, organization or TTL")
	}
	r := c.api.NewRequest(http.MethodPost, "/v1/"+issuePath(c.cfg.PKIMount, issuer, c.cfg.PKIRole))
	if err := r.SetJSONBody(map[string]any{
		"common_name": commonName, "serial_number": org, "ttl": strconv.Itoa(int(CertificateTTL/time.Second)) + "s",
		"exclude_cn_from_sans": true, "format": "pem", "private_key_format": "pkcs8",
	}); err != nil {
		return WrappedCertificate{}, errors.New("openbao issue: request")
	}
	r.WrapTTL = strconv.Itoa(int(ttl/time.Second)) + "s"
	resp, err := c.api.RawRequestWithContext(ctx, r)
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil {
		if notFound(err) {
			return WrappedCertificate{}, ErrNoIssuer
		}
		return WrappedCertificate{}, fmt.Errorf("openbao issue: %w", scrub(err))
	}
	s, err := api.ParseSecret(resp.Body)
	if err != nil {
		return WrappedCertificate{}, errors.New("openbao issue: unreadable response")
	}
	// Fail closed if the server ignored the wrapping request: the key
	// itself would be in Data, and it is dropped here.
	if s == nil || s.WrapInfo == nil || s.WrapInfo.Token == "" || len(s.Data) != 0 {
		return WrappedCertificate{}, errors.New("openbao issue: response is not wrapped")
	}
	created := s.WrapInfo.CreationTime
	if created.IsZero() {
		created = time.Now()
	}
	return WrappedCertificate{Token: s.WrapInfo.Token, Mount: c.cfg.PKIMount, Issuer: issuer, Role: c.cfg.PKIRole, CommonName: commonName, Organization: org,
		Expires: created.Add(time.Duration(s.WrapInfo.TTL) * time.Second)}, nil
}

// ClientCertificate is an unwrapped client certificate and its key.
type ClientCertificate struct {
	TLS    tls.Certificate
	Serial string
}

// UnwrapCertificate checks that w wraps an issue of w.Role by w.Issuer made
// with a TTL of at most MaxWrapTTL, unwraps it, and checks the
// certificate: its common name is w.CommonName, it allows client
// authentication, it is valid now and for at most MaxCertificateTTL, and
// its key matches. The token is spent by the unwrap even when a later
// check fails.
func (c *Client) UnwrapCertificate(ctx context.Context, w WrappedCertificate) (ClientCertificate, error) {
	if w.Token == "" || !validPath(w.Mount) || !issuerRE.MatchString(w.Issuer) || !roleRE.MatchString(w.Role) || w.CommonName == "" || !orgRE.MatchString(w.Organization) {
		return ClientCertificate{}, ErrWrapMismatch
	}
	l := c.api.Logical()
	info, err := l.WriteWithContext(ctx, "sys/wrapping/lookup", map[string]any{"token": w.Token})
	if err != nil {
		return ClientCertificate{}, wrapError("lookup", err)
	}
	if info == nil {
		return ClientCertificate{}, ErrWrapInvalid
	}
	path, _ := info.Data["creation_path"].(string)
	ttl, ok := number(info.Data["creation_ttl"])
	if path != issuePath(w.Mount, w.Issuer, w.Role) || !ok || ttl < 1 || time.Duration(ttl)*time.Second > MaxWrapTTL {
		return ClientCertificate{}, ErrWrapMismatch
	}
	s, err := l.WriteWithContext(ctx, "sys/wrapping/unwrap", map[string]any{"token": w.Token})
	if err != nil {
		return ClientCertificate{}, wrapError("unwrap", err)
	}
	if s == nil {
		return ClientCertificate{}, ErrWrapInvalid
	}
	certPEM, _ := s.Data["certificate"].(string)
	keyPEM, _ := s.Data["private_key"].(string)
	var chain []string
	if arr, ok := s.Data["ca_chain"].([]any); ok {
		for _, v := range arr {
			if p, ok := v.(string); ok {
				chain = append(chain, p)
			}
		}
	}
	cc, err := parseClientCertificate(certPEM, keyPEM, w.CommonName, w.Organization, time.Now())
	if err != nil {
		return ClientCertificate{}, err
	}
	cc.TLS.Certificate = append(cc.TLS.Certificate, intermediates(chain)...)
	return cc, nil
}

// intermediates returns the DER of the authorities in an issue's
// ca_chain that are not self-signed, in their order, so that a server
// trusting the root above an intermediate mount can build the chain. A
// root is left out: the server has it.
func intermediates(chain []string) [][]byte {
	var out [][]byte
	for _, p := range chain {
		rest := []byte(p)
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil || !c.IsCA || bytes.Equal(c.RawSubject, c.RawIssuer) {
				continue
			}
			out = append(out, c.Raw)
		}
	}
	return out
}

// parseClientCertificate checks an issued certificate and its key.
func parseClientCertificate(certPEM, keyPEM, commonName, org string, now time.Time) (ClientCertificate, error) {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil || len(pair.Certificate) != 1 {
		return ClientCertificate{}, errors.New("openbao unwrap: not one certificate with its key")
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return ClientCertificate{}, errors.New("openbao unwrap: unreadable certificate")
	}
	switch {
	case cert.Subject.CommonName != commonName:
		return ClientCertificate{}, fmt.Errorf("%w: the certificate is not for that user", ErrWrapMismatch)
	case cert.Subject.SerialNumber != org:
		return ClientCertificate{}, fmt.Errorf("%w: the certificate is not for that organization", ErrWrapMismatch)
	case !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth):
		return ClientCertificate{}, fmt.Errorf("%w: the certificate is not a client certificate only", ErrWrapMismatch)
	case cert.IsCA:
		return ClientCertificate{}, fmt.Errorf("%w: the certificate is an authority", ErrWrapMismatch)
	case now.Before(cert.NotBefore.Add(-time.Minute)) || !now.Before(cert.NotAfter) || cert.NotAfter.Sub(now) > MaxCertificateTTL:
		return ClientCertificate{}, fmt.Errorf("%w: the certificate is not valid now or lives too long", ErrWrapMismatch)
	}
	switch k := pair.PrivateKey.(type) {
	case *ecdsa.PrivateKey:
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return ClientCertificate{}, fmt.Errorf("%w: the RSA key is shorter than 2048 bits", ErrWrapMismatch)
		}
	default:
		return ClientCertificate{}, fmt.Errorf("%w: the key is neither ECDSA nor RSA", ErrWrapMismatch)
	}
	pair.Leaf = cert
	return ClientCertificate{TLS: pair, Serial: cert.SerialNumber.Text(16)}, nil
}

// Authority is the certificate of a database's issuer: what its server
// trusts (ADR-0091). It is no secret.
type Authority struct {
	Certificate string    // PEM
	SHA256      string    // fingerprint of the DER, lower-case hex
	NotAfter    time.Time // end of validity
}

// Issuer returns the authority of the issuer name, ErrNoIssuer when it
// does not exist.
func (c *Client) Issuer(ctx context.Context, name string) (Authority, error) {
	if c.cfg.PKIMount == "" {
		return Authority{}, ErrPKIUnavailable
	}
	if !issuerRE.MatchString(name) {
		return Authority{}, errors.New("openbao pki: invalid issuer name")
	}
	s, err := c.api.Logical().ReadWithContext(ctx, c.cfg.PKIMount+"/issuer/"+name+"/json")
	if err != nil {
		if notFound(err) {
			return Authority{}, ErrNoIssuer
		}
		return Authority{}, fmt.Errorf("openbao pki: %w", scrub(err))
	}
	if s == nil {
		return Authority{}, ErrNoIssuer
	}
	if n, _ := s.Data["issuer_name"].(string); n != name {
		return Authority{}, errors.New("openbao pki: another issuer answered")
	}
	p, _ := s.Data["certificate"].(string)
	return parseAuthority(p)
}

func parseAuthority(p string) (Authority, error) {
	b, _ := pem.Decode([]byte(p))
	if b == nil || b.Type != "CERTIFICATE" {
		return Authority{}, errors.New("openbao pki: no authority certificate")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil || !cert.IsCA {
		return Authority{}, errors.New("openbao pki: the issuer is not an authority")
	}
	sum := sha256.Sum256(cert.Raw)
	return Authority{Certificate: string(pem.EncodeToMemory(b)), SHA256: hex.EncodeToString(sum[:]), NotAfter: cert.NotAfter}, nil
}

// AuthorityTTL is the life of a database's authority.
const AuthorityTTL = 10 * 365 * 24 * time.Hour

// EnsureIssuer returns the authority of the issuer name, generating it
// first (a root whose key never leaves OpenBao, named after the issuer)
// when it does not exist. created tells which. commonName names the
// database in the authority's subject.
func (c *Client) EnsureIssuer(ctx context.Context, name, commonName string) (a Authority, created bool, err error) {
	a, err = c.Issuer(ctx, name)
	if !errors.Is(err, ErrNoIssuer) {
		return a, false, err
	}
	if commonName == "" || len(commonName) > 64 {
		return Authority{}, false, errors.New("openbao pki: invalid common name")
	}
	s, err := c.api.Logical().WriteWithContext(ctx, c.cfg.PKIMount+"/issuers/generate/root/internal", map[string]any{
		"common_name": commonName, "organization": "BastionOS", "issuer_name": name, "key_name": name,
		"key_type": "ec", "key_bits": 256, "ttl": strconv.Itoa(int(AuthorityTTL/time.Hour)) + "h",
		"exclude_cn_from_sans": true,
	})
	if err != nil {
		// Another control plane made it at the same time.
		if a, err2 := c.Issuer(ctx, name); err2 == nil {
			return a, false, nil
		}
		return Authority{}, false, fmt.Errorf("openbao pki: %w", scrub(err))
	}
	if s == nil {
		return Authority{}, false, errors.New("openbao pki: empty answer")
	}
	p, _ := s.Data["certificate"].(string)
	a, err = parseAuthority(p)
	return a, err == nil, err
}

// DeleteIssuer removes the issuer name and its key: certificates it
// issued are no longer made, and its server trusts nothing BastionOS
// issues after. A missing issuer is no error.
func (c *Client) DeleteIssuer(ctx context.Context, name string) error {
	if c.cfg.PKIMount == "" {
		return nil
	}
	if !issuerRE.MatchString(name) {
		return errors.New("openbao pki: invalid issuer name")
	}
	l := c.api.Logical()
	if _, err := l.DeleteWithContext(ctx, c.cfg.PKIMount+"/issuer/"+name); err != nil && !notFound(err) {
		return fmt.Errorf("openbao pki: %w", scrub(err))
	}
	if _, err := l.DeleteWithContext(ctx, c.cfg.PKIMount+"/key/"+name); err != nil && !notFound(err) {
		return fmt.Errorf("openbao pki: %w", scrub(err))
	}
	return nil
}
