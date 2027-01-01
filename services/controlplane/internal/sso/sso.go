// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package sso is the core's side of single sign-on through OpenID Connect
// and SAML 2.0 identity providers (EP-IAM-03, ADR-0031, ADR-0058), an
// Enterprise Basic function (ADR-0098): the types the API speaks and the
// Service the Enterprise build implements. The core holds no code that
// talks to an identity provider; with no Service (Community), the login
// page offers no provider and the API answers EDITION_REQUIRED.
package sso

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Protocols of an identity provider.
const (
	ProtocolOIDC = "oidc"
	ProtocolSAML = "saml"
)

// NameIDClaim names the subject's NameID among the claims of a SAML
// login, for the username claim (its default).
const NameIDClaim = "NameID"

// Second-factor policies of a provider.
const (
	// MFAProvider trusts the provider for the second factor (decision of
	// 18/11/2026: MFA is delegated to the identity provider under SSO).
	MFAProvider = "provider"
	// MFALocal asks for the BastionOS second factor after the provider.
	MFALocal = "local"
)

// Errors. Like iam's, they never wrap database or provider messages.
var (
	ErrNotFound = iam.ErrNotFound
	ErrConflict = iam.ErrConflict
	ErrInvalid  = iam.ErrInvalid
	// ErrVaultUnavailable wraps every failure of OpenBao.
	ErrVaultUnavailable = errors.New("secret store unavailable")
	// ErrInUse is returned when deleting a provider users logged in with:
	// it is disabled instead.
	ErrInUse = errors.New("identity provider has users")
	// ErrIssuerInUse is returned when changing the issuer of a provider
	// users logged in with: subjects are only unique within one issuer,
	// so the links would let another provider's users into these accounts.
	ErrIssuerInUse = errors.New("identity provider issuer has users")
	// ErrUnavailable is returned when single sign-on is not configured
	// (no public URL).
	ErrUnavailable = errors.New("single sign-on is not configured")
	// ErrInvalidMetadata is returned when the identity provider's metadata
	// is not usable.
	ErrInvalidMetadata = errors.New("invalid SAML metadata")
)

// Provider is an identity provider of an organization: OpenID Connect,
// or SAML 2.0 (ADR-0058).
type Provider struct {
	ID               uuid.UUID
	OrgID            uuid.UUID
	Name             string
	Protocol         string
	Issuer           string
	ClientID         string
	HasClientSecret  bool
	Scopes           string
	UsernameClaim    string
	DisplayNameClaim string
	EmailClaim       string
	GroupsClaim      string
	CreateUsers      bool
	MFA              string
	ShowOnLogin      bool
	// ThroughRelays opens sign-in with this provider through the
	// organization's access relays (ADR-0043); off by default.
	ThroughRelays bool
	// IDPMetadata is a SAML provider's metadata (XML); Issuer is then its
	// entity ID and ClientID BastionOS' own.
	IDPMetadata string
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time

	// SecretRef is where the client secret is kept in OpenBao (path@version),
	// "" for none. It is a reference, never the secret, and the API never
	// returns it.
	SecretRef string
}

// Config holds the fields to set; nil leaves a field as it is.
type Config struct {
	// Protocol is read at creation only (ProtocolOIDC when nil).
	Protocol         *string
	IDPMetadata      *string
	Name             *string
	Issuer           *string
	ClientID         *string
	Scopes           *string
	UsernameClaim    *string
	DisplayNameClaim *string
	EmailClaim       *string
	GroupsClaim      *string
	CreateUsers      *bool
	MFA              *string
	ShowOnLogin      *bool
	ThroughRelays    *bool
	Status           *string
}

// CheckIssuer accepts an https:// issuer, or http:// on a loopback address
// when insecure is false only for those (development); insecure accepts any
// http:// issuer (BASTION_SSO_ALLOW_HTTP_ISSUERS, demonstration only).
func CheckIssuer(raw string, insecure bool) bool {
	if len(raw) > 512 || strings.ContainsAny(raw, " \t\r\n?#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		if insecure {
			return true
		}
		host := u.Hostname()
		if host == "localhost" {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}
	return false
}

// Vault stores client secrets (vault.Store).
type Vault interface {
	Write(ctx context.Context, path string, data map[string]any) (int, error)
	Read(ctx context.Context, path string, version int) (map[string]any, error)
	DestroyBefore(ctx context.Context, path string, keep int) error
	DestroyAll(ctx context.Context, path string) error
}

// SecretPath is where the client secret of a provider lives.
func SecretPath(org, id uuid.UUID) string {
	return "orgs/" + org.String() + "/identity-providers/" + id.String()
}

// Mapping maps a value of the provider's groups claim to a BastionOS group.
type Mapping struct {
	Value     string
	GroupID   uuid.UUID
	GroupName string // read only
}

// LoginProvider is a provider the login page shows.
type LoginProvider struct {
	ID   uuid.UUID
	Name string
}

// Refusal is a login the provider or BastionOS refused; Reason is a stable
// code for the audit trail, never shown in detail to the client.
type Refusal struct {
	Reason string
	// User is the user the refusal concerns, when known.
	User *iam.User
	// Provider is the provider of the login, when known.
	Provider uuid.UUID
	// Method is the protocol of the login (ProtocolOIDC when empty).
	Method string
}

func (r *Refusal) Error() string { return "single sign-on refused: " + r.Reason }

// RefusalReason is the reason, for callers that do not import this package.
func (r *Refusal) RefusalReason() string { return r.Reason }

// RefusalMethod is the authentication method of the refusal.
func (r *Refusal) RefusalMethod() string {
	if r.Method == "" {
		return ProtocolOIDC
	}
	return r.Method
}

// Reasons of a refusal.
const (
	RefusedUnknownState     = "unknown_state"
	RefusedExpiredState     = "expired_state"
	RefusedBrowserMismatch  = "browser_mismatch"
	RefusedProviderDisabled = "provider_disabled"
	RefusedProviderError    = "provider_error"
	RefusedUnavailable      = "provider_unavailable"
	RefusedCode             = "code_rejected"
	RefusedIDToken          = "invalid_id_token"
	RefusedNonce            = "nonce_mismatch"
	RefusedNotProvisioned   = "not_provisioned"
	RefusedUsername         = "invalid_username"
	RefusedUsernameTaken    = "username_taken"
	RefusedNotMember        = "not_member"
	RefusedUserDisabled     = "user_disabled"
	// RefusedRelay: a login started through an access relay finishes
	// through another, or from inside, or the reverse (ADR-0043).
	RefusedRelay = "relay_mismatch"
	// RefusedUseSSO refuses a local password to a user who logs in through
	// an identity provider.
	RefusedUseSSO = "use_single_sign_on"
	// The user has not signed in through their provider for a while: their
	// SSH key does not open by itself (ADR-0161).
	RefusedSSOTooOld = "single_sign_on_too_old"
	// RefusedAssertion: a SAML response that does not verify.
	RefusedAssertion = "invalid_assertion"
	// RefusedTransient: a transient NameID changes at each login and
	// cannot link a user.
	RefusedTransient = "transient_name_id"
)

// Endpoints are what a provider's discovery document announces.
type Endpoints struct {
	Authorization string
	Token         string
	EndSession    string
}

// SafeReturn keeps a console path to come back to after the login: an
// absolute path on this origin, nothing else.
func SafeReturn(p string) string {
	if p == "" || len(p) > 1024 || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") ||
		strings.ContainsAny(p, "\\\r\n\t") || strings.HasPrefix(p, "/api/") || !utf8.ValidString(p) {
		return "/"
	}
	return p
}

// Started is a login sent to its provider.
type Started struct {
	// URL is the provider's authorization address to send the browser to.
	URL string
	// Binding is the value of the cookie that ties the login to the
	// browser that started it.
	Binding string
}

// Relay is the access relay a login goes through (ADR-0043), and its
// organization.
type Relay struct {
	ID, Org uuid.UUID
}

// RelayRedirectURI is the callback address to register at a provider for
// sign-in through a relay of public name name.
func RelayRedirectURI(name string) string {
	return "https://" + name + "/api/v1/auth/sso/callback"
}

// Result is a finished login: the user to open a session for.
type Result struct {
	User     iam.User
	Org      uuid.UUID
	Provider Provider
	// Created is true when this login created the user.
	Created bool
	// ReturnTo is the console path to go back to.
	ReturnTo string
	// Claims kept for the audit trail (acr, amr).
	Audit map[string]any
}

// Service is single sign-on, implemented by the Enterprise build.
type Service interface {
	// PublicURL is the address users reach the console at; "" leaves
	// single sign-on unavailable.
	PublicURL() string
	// RedirectURI is the callback address to register at a provider.
	RedirectURI() string
	// SAMLACSURL is BastionOS' assertion consumer service.
	SAMLACSURL() string
	// SAMLEntityID is BastionOS' entity ID for SAML provider id.
	SAMLEntityID(id uuid.UUID) string
	// SPMetadata is BastionOS' service provider metadata for provider id.
	SPMetadata(ctx context.Context, id uuid.UUID) ([]byte, error)

	Create(ctx context.Context, org uuid.UUID, c Config) (Provider, error)
	Get(ctx context.Context, org, id uuid.UUID) (Provider, error)
	List(ctx context.Context, org uuid.UUID) ([]Provider, error)
	Update(ctx context.Context, org, id uuid.UUID, c Config) (Provider, error)
	Delete(ctx context.Context, org, id uuid.UUID) error
	SetClientSecret(ctx context.Context, org, id uuid.UUID, secret string) error
	Mappings(ctx context.Context, org, id uuid.UUID) ([]Mapping, error)
	SetMappings(ctx context.Context, org, id uuid.UUID, ms []Mapping) error
	// Test fetches the provider's discovery document; it changes nothing.
	Test(ctx context.Context, org, id uuid.UUID) (Endpoints, error)

	LoginProviders(ctx context.Context) ([]LoginProvider, error)
	RelayLoginProviders(ctx context.Context, org, relay uuid.UUID) ([]LoginProvider, error)
	Start(ctx context.Context, id uuid.UUID, returnTo string, relay *Relay) (Started, error)
	ParkSAMLResponse(ctx context.Context, relayState, response string) error
	// Finish completes a login; a *Refusal refuses it.
	Finish(ctx context.Context, state, code, binding string, relay *Relay) (Result, error)
	// Owns reports whether user logs in through an identity provider.
	Owns(ctx context.Context, user uuid.UUID) (bool, error)
	// Check asks the provider of user whether it still accepts them,
	// without a browser (ADR-0031, amended 2026-12-30): a *Refusal when it
	// does not, nil when it does or cannot be asked about them.
	Check(ctx context.Context, user uuid.UUID) error
}
