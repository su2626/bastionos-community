// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Vault stores account secrets (EP-SEC-02). The control plane writes and
// destroys them; it never returns them through the API. Paths are relative
// to the KV v2 mount.
type Vault interface {
	// Write stores data as a new version at path and returns that version.
	Write(ctx context.Context, path string, data map[string]any) (int, error)
	// DestroyBefore permanently destroys the versions of path older than keep.
	DestroyBefore(ctx context.Context, path string, keep int) error
	// DestroyAll permanently removes path and every version of it.
	DestroyAll(ctx context.Context, path string) error
	// DestroyVersions permanently destroys the given versions of path.
	DestroyVersions(ctx context.Context, path string, versions []int) error
}

// ErrVaultUnavailable wraps every failure of the vault, so callers can tell
// "OpenBao failed" from a database error.
var ErrVaultUnavailable = errors.New("secret store unavailable")

// SecretWrapper hands out one version of a secret as a response-wrapped
// token for a gateway (EP-SEC-03). The control plane never reads the
// material itself.
type SecretWrapper interface {
	Wrap(ctx context.Context, path string, version int) (openbao.WrappedSecret, error)
}

// ErrNoSecret is returned when an account has no secret to deliver.
var ErrNoSecret = errors.New("account has no secret")

// ErrAccountDisabled is returned when the secret of a disabled account is
// asked for.
var ErrAccountDisabled = errors.New("account is disabled")

// ErrHasSecret is returned when changing the credential type of an account
// that still has a secret: the stored secret would no longer match.
var ErrHasSecret = errors.New("account has a secret")

// Secret is the material of one account. Exactly the fields of the
// account's credential type are set.
type Secret struct {
	Password   string
	PrivateKey string
	Passphrase string
	// Token and CACertificate are a token account's (ADR-0072): the
	// bearer token and, optionally, the PEM certificates of the authority
	// of the server's certificate.
	Token         string
	CACertificate string
}

// Limits of a secret, matching the API contract.
const (
	maxPassword      = 1024
	maxPrivateKey    = 16384
	maxToken         = 16384
	maxCACertificate = 65536
)

func validSecretText(s string, limit int) bool {
	return s != "" && len(s) <= limit && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// data checks the secret against the credential type and returns what is
// written to the vault.
func (sec Secret) data(credentialType string) (map[string]any, error) {
	switch credentialType {
	case CredentialPassword:
		if sec.Token != "" || sec.CACertificate != "" || sec.PrivateKey != "" || sec.Passphrase != "" || !validSecretText(sec.Password, maxPassword) {
			return nil, iam.ErrInvalid
		}
		return map[string]any{"password": sec.Password}, nil
	case CredentialCertificate:
		// The certificate is issued per connection; the secret can only
		// add a password (Redis always needs one).
		if sec.Token != "" || sec.CACertificate != "" || sec.PrivateKey != "" || sec.Passphrase != "" || !validSecretText(sec.Password, maxPassword) {
			return nil, iam.ErrInvalid
		}
		return map[string]any{"password": sec.Password}, nil
	case CredentialToken:
		if sec.Password != "" || sec.PrivateKey != "" || sec.Passphrase != "" || !validSecretText(sec.Token, maxToken) ||
			strings.ContainsAny(sec.Token, " \t\r\n") {
			return nil, iam.ErrInvalid
		}
		d := map[string]any{"token": sec.Token}
		if sec.CACertificate != "" {
			if !validSecretText(sec.CACertificate, maxCACertificate) || !validCertificates(sec.CACertificate) {
				return nil, iam.ErrInvalid
			}
			d["ca_certificate"] = sec.CACertificate
		}
		return d, nil
	case CredentialSSHKey:
		if sec.Token != "" || sec.CACertificate != "" || sec.Password != "" || !validSecretText(sec.PrivateKey, maxPrivateKey) ||
			(sec.Passphrase != "" && !validSecretText(sec.Passphrase, maxPassword)) {
			return nil, iam.ErrInvalid
		}
		// Refuse what the gateway could not use: a key that does not parse,
		// or an encrypted key without its passphrase (or with a wrong one).
		var err error
		if sec.Passphrase == "" {
			_, err = ssh.ParseRawPrivateKey([]byte(sec.PrivateKey))
		} else {
			_, err = ssh.ParseRawPrivateKeyWithPassphrase([]byte(sec.PrivateKey), []byte(sec.Passphrase))
		}
		if err != nil {
			return nil, iam.ErrInvalid
		}
		d := map[string]any{"private_key": sec.PrivateKey}
		if sec.Passphrase != "" {
			d["passphrase"] = sec.Passphrase
		}
		return d, nil
	}
	return nil, iam.ErrInvalid
}

// validCertificates reports whether s is one or more PEM certificates,
// and nothing else.
func validCertificates(s string) bool {
	rest := []byte(s)
	n := 0
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return false
		}
		n++
	}
	return n > 0 && strings.TrimSpace(string(rest)) == ""
}

// SecretPath is where the secret of an account lives inside the KV mount.
func SecretPath(org, account uuid.UUID) string {
	return "orgs/" + org.String() + "/accounts/" + account.String()
}

// lockAccount locks one account of org and returns its credential type.
func lockAccount(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (string, error) {
	var credentialType string
	err := tx.QueryRow(ctx, "SELECT credential_type FROM accounts WHERE org_id = $1 AND id = $2 FOR UPDATE", org, id).
		Scan(&credentialType)
	return credentialType, mapError(err)
}

// SetSecret stores sec as the secret of an account and returns the
// account. The account row stays locked while the vault is written, so
// concurrent changes are recorded in order; superseded versions are
// destroyed once the new one is committed (destroySuperseded).
func (s *Store) SetSecret(ctx context.Context, v Vault, org, id uuid.UUID, sec Secret) (Account, error) {
	path := SecretPath(org, id)
	var a Account
	var version int
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		credentialType, err := lockAccount(ctx, tx, org, id)
		if err != nil {
			return err
		}
		data, err := sec.data(credentialType)
		if err != nil {
			return err
		}
		superseded, err := supersedeRotation(ctx, tx, org, id)
		if err != nil {
			return err
		}
		if version, err = v.Write(ctx, path, data); err != nil {
			return fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
		}
		rows, err := tx.Query(ctx, `UPDATE accounts SET secret_ref = $3, secret_updated_at = $4, updated_at = $4,
				secret_from_template = false
			WHERE org_id = $1 AND id = $2 RETURNING `+accountColumns,
			org, id, path+"@"+strconv.Itoa(version), now())
		if err != nil {
			return err
		}
		if a, err = pgx.CollectExactlyOneRow(rows, scanAccount); err != nil {
			return err
		}
		extra := map[string]any{"credential_type": credentialType, "version": version}
		if superseded != uuid.Nil {
			extra["superseded_rotation_id"] = superseded.String()
		}
		return changed(ctx, tx, org, "account", "secret.set", id, extra)
	})
	if err != nil {
		return Account{}, err
	}
	// A failure here leaves old versions behind but readable by nobody but
	// the control plane; the next change destroys them too.
	if err := s.destroySuperseded(ctx, v, org, id); err != nil {
		s.log(ctx, "destroying superseded secret versions failed", "account", id.String(), "error", err)
	}
	return a, nil
}

// parseSecretRef splits a recorded secret_ref ("<path>@<version>") and
// checks that it is the path of the account, or of its template while the
// account follows it (ADR-0028).
func parseSecretRef(ref string, org, id uuid.UUID, template *uuid.UUID, fromTemplate bool) (string, int, error) {
	path, ver, ok := strings.Cut(ref, "@")
	version, err := strconv.Atoi(ver)
	want := SecretPath(org, id)
	if fromTemplate {
		if template == nil {
			return "", 0, fmt.Errorf("unexpected secret_ref %q", ref)
		}
		want = TemplateSecretPath(org, *template)
	}
	if !ok || err != nil || version < 1 || path != want {
		return "", 0, fmt.Errorf("unexpected secret_ref %q", ref)
	}
	return path, version, nil
}

// Credential describes a checked-out secret: the account's credential type
// and, when the account follows a reusable account, that template, whose
// secret path the wrapped credential then names (ADR-0028).
type Credential struct {
	Type     string
	Template uuid.UUID
}

// CheckoutSecret returns the recorded version of an account's secret,
// response-wrapped for the gateway that connects with it, and the
// account's credential type and template. The account row is share-locked while the
// token is made, so the version cannot be destroyed in between by a
// replacement (destroySuperseded takes the row lock). Authorization is the
// caller's: this only refuses a disabled account or one without a secret.
func (s *Store) CheckoutSecret(ctx context.Context, w SecretWrapper, org, id uuid.UUID) (openbao.WrappedSecret, Credential, error) {
	var out openbao.WrappedSecret
	var cred Credential
	var credentialType string
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var status string
		var ref *string
		var template *uuid.UUID
		var fromTemplate bool
		err := tx.QueryRow(ctx, `SELECT credential_type, status, secret_ref, template_id, secret_from_template
			FROM accounts WHERE org_id = $1 AND id = $2 FOR SHARE`,
			org, id).Scan(&credentialType, &status, &ref, &template, &fromTemplate)
		if err != nil {
			return mapError(err)
		}
		if status != iam.StatusActive {
			return ErrAccountDisabled
		}
		cred.Type = credentialType
		if ref == nil {
			if credentialType == CredentialCertificate {
				// The certificate alone signs in (ADR-0090).
				return nil
			}
			return ErrNoSecret
		}
		path, version, err := parseSecretRef(*ref, org, id, template, fromTemplate)
		if err != nil {
			return err
		}
		if out, err = w.Wrap(ctx, path, version); err != nil {
			return fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
		}
		cred.Type = credentialType
		if fromTemplate && template != nil {
			cred.Template = *template
		}
		return nil
	})
	if err != nil {
		return openbao.WrappedSecret{}, Credential{}, err
	}
	return out, cred, nil
}

// destroySuperseded destroys the versions older than the one the account
// records, under the account lock. It must not reuse the version a caller
// wrote: once that caller's lock is released, a delete may remove the path
// and a new store recreate it from version 1, and destroying "before the
// caller's version" would then destroy the live secret. The recorded
// version, read under the lock, is always the live one of the current path.
func (s *Store) destroySuperseded(ctx context.Context, v Vault, org, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		if _, err := lockAccount(ctx, tx, org, id); err != nil {
			return err
		}
		var ref *string
		var fromTemplate bool
		if err := tx.QueryRow(ctx, "SELECT secret_ref, secret_from_template FROM accounts WHERE org_id = $1 AND id = $2", org, id).
			Scan(&ref, &fromTemplate); err != nil {
			return err
		}
		// The template's versions are the template's to destroy.
		if ref == nil || fromTemplate {
			return nil
		}
		path, version, err := parseSecretRef(*ref, org, id, nil, false)
		if err != nil {
			return err
		}
		return v.DestroyBefore(ctx, path, version)
	})
}

// DeleteSecret destroys the secret of an account and records that it has
// none. The secret is destroyed before the change is committed: if the
// commit then fails, the account still claims a secret that no longer
// exists, which fails safely at checkout, rather than leaving a secret
// behind that nothing refers to.
func (s *Store) DeleteSecret(ctx context.Context, v Vault, org, id uuid.UUID) (Account, error) {
	var a Account
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		credentialType, err := lockAccount(ctx, tx, org, id)
		if err != nil {
			return err
		}
		superseded, err := supersedeRotation(ctx, tx, org, id)
		if err != nil {
			return err
		}
		var had bool
		if err := tx.QueryRow(ctx, "SELECT secret_ref IS NOT NULL FROM accounts WHERE org_id = $1 AND id = $2", org, id).Scan(&had); err != nil {
			return err
		}
		// Destroyed even when the account records none: a previous write
		// may have reached the vault without being committed.
		if err := v.DestroyAll(ctx, SecretPath(org, id)); err != nil {
			return fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
		}
		rows, err := tx.Query(ctx, `UPDATE accounts SET secret_ref = NULL, secret_updated_at = NULL, secret_from_template = false,
				updated_at = CASE WHEN secret_ref IS NULL THEN updated_at ELSE $3 END
			WHERE org_id = $1 AND id = $2 RETURNING `+accountColumns, org, id, now())
		if err != nil {
			return err
		}
		if a, err = pgx.CollectExactlyOneRow(rows, scanAccount); err != nil {
			return err
		}
		if !had {
			return nil
		}
		extra := map[string]any{"credential_type": credentialType}
		if superseded != uuid.Nil {
			extra["superseded_rotation_id"] = superseded.String()
		}
		return changed(ctx, tx, org, "account", "secret.delete", id, extra)
	})
	return a, err
}
