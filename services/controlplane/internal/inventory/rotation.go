// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Manual password rotation (ADR-0070, docs/features/PASSWORD-ROTATION.md).
//
// BeginRotation writes a new password as a pending version of the
// account's own secret path; secret_ref still names the current one. A
// gateway, through a terminal ticket of mode rotate, changes the password
// on the target and reports. Only a rotation that succeeded (or that an
// administrator says the target took) makes secret_ref name the pending
// version; a failed one destroys it; an uncertain one keeps it until an
// administrator resolves it, because the target may hold either password.

// Rotation states.
const (
	RotationPending    = "pending"
	RotationRunning    = "running"
	RotationSucceeded  = "succeeded"
	RotationFailed     = "failed"
	RotationUncertain  = "uncertain"
	RotationSuperseded = "superseded"
)

// Reasons the control plane records for a rotation it ends itself.
const (
	// RotationTicketExpired: the console never opened the rotation; nothing
	// ran on the target.
	RotationTicketExpired = "ticket_expired"
	// RotationGatewayLost: the gateway took the rotation and never
	// reported; the target may hold either password.
	RotationGatewayLost = "gateway_lost"
	// RotationResolvedNew and RotationResolvedOld: an administrator said
	// which password the target holds after an uncertain rotation.
	RotationResolvedNew = "resolved_new"
	RotationResolvedOld = "resolved_old"
)

// ErrRotationOpen is returned when the account has a rotation that is not
// over: one at a time, and its secret is not replaced meanwhile.
var ErrRotationOpen = errors.New("a rotation of the account is in progress")

// ErrNotRotatable is returned for an account whose secret cannot be
// rotated: neither a password nor an SSH key account, no secret, or
// disabled.
var ErrNotRotatable = errors.New("account password cannot be rotated")

// ErrPushVia is returned when the account a secret is pushed through
// cannot be used: not another active, privileged password or SSH key
// account of the same asset with a stored secret (ADR-0086).
var ErrPushVia = errors.New("the account cannot push secrets")

// ErrRotationState is returned when a rotation is not in the state the
// change needs (already reported, already resolved).
var ErrRotationState = errors.New("rotation is not in that state")

// Rotation is one rotation of an account's password.
type Rotation struct {
	ID          uuid.UUID
	Org         uuid.UUID
	Account     uuid.UUID
	RequestedBy uuid.UUID
	Status      string
	Connection  *uuid.UUID
	Reason      string
	CreatedAt   time.Time
	StartedAt   *time.Time
	EndedAt     *time.Time
	ResolvedBy  *uuid.UUID
	// Module and Reference: the premium module that asked for it and its
	// reference (ADR-0077); empty for a rotation an administrator made.
	Module    string
	Reference string
	// Via is the privileged account of the same asset the gateway signs
	// in as to set the secret (account push, ADR-0086); nil for a
	// rotation made as the account itself. Create: the account is created
	// on the target first.
	Via    *uuid.UUID
	Create bool
}

// RotationOptions are how a rotation is made.
type RotationOptions struct {
	// Length is the new password's length (0: DefaultPasswordLength).
	Length int
	// Via, when set, is the privileged account the secret is pushed
	// through (ADR-0086): an active privileged account of the same asset
	// with a stored secret. The rotated account then needs no secret.
	Via uuid.UUID
	// Create asks the gateway to create the account on the target when it
	// does not exist; only with Via.
	Create bool
	// Module and Reference: the premium module that asks for it and its
	// reference (ADR-0077); both empty for an administrator's rotation.
	Module, Reference string
}

// Password generation: 24 characters by default, at least one of each
// class, from an alphabet that every shell, passwd and PAM stack take as
// typed (no quotes, backslash, space or characters a terminal treats).
const (
	DefaultPasswordLength = 24
	MinPasswordLength     = 16
	MaxPasswordLength     = 64
)

var passwordClasses = []string{
	"abcdefghijkmnopqrstuvwxyz",
	"ABCDEFGHJKLMNPQRSTUVWXYZ",
	"23456789",
	GeneratorSymbols,
}

// GeneratorSymbols are the symbols a generated password may hold.
const GeneratorSymbols = "!#%+-.:=@_"

// PasswordRules narrow how a password is generated (ADR-0154): its
// length (0: the default) and the symbols it may hold. A reusable
// account sets them for the accounts made from it, for systems that
// refuse some symbols.
type PasswordRules struct {
	Length int
	// NoSymbols: letters and digits only.
	NoSymbols bool
	// Exclude: symbols of GeneratorSymbols left out.
	Exclude string
}

// Valid reports whether the rules can be used: a length of 0 or 16 to
// 64, and symbols left out from GeneratorSymbols only.
func (r PasswordRules) Valid() bool {
	if r.Length != 0 && (r.Length < MinPasswordLength || r.Length > MaxPasswordLength) || len(r.Exclude) > len(GeneratorSymbols) {
		return false
	}
	for _, c := range r.Exclude {
		if !strings.ContainsRune(GeneratorSymbols, c) {
			return false
		}
	}
	return true
}

// symbols returns the symbols the rules let a password hold.
func (r PasswordRules) symbols() string {
	if r.NoSymbols {
		return ""
	}
	return strings.Map(func(c rune) rune {
		if strings.ContainsRune(r.Exclude, c) {
			return -1
		}
		return c
	}, GeneratorSymbols)
}

// GeneratePassword returns a random password of n characters
// (MinPasswordLength to MaxPasswordLength) with every class in it.
func GeneratePassword(n int) (string, error) {
	return GeneratePasswordWith(PasswordRules{Length: n})
}

// GeneratePasswordWith returns a random password drawn under r (its
// length: DefaultPasswordLength when 0), with a lower-case letter, an
// upper-case letter, a digit and, unless r leaves every symbol out, a
// symbol.
func GeneratePasswordWith(r PasswordRules) (string, error) {
	n := r.Length
	if n == 0 {
		n = DefaultPasswordLength
	}
	if !r.Valid() || n < MinPasswordLength || n > MaxPasswordLength {
		return "", iam.ErrInvalid
	}
	classes := passwordClasses[:3:3]
	if sym := r.symbols(); sym != "" {
		classes = append(classes, sym)
	}
	pick := func(set string) (byte, error) {
		i, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err
		}
		return set[i.Int64()], nil
	}
	all := strings.Join(classes, "")
	out := make([]byte, n)
	for i := range out {
		set := all
		if i < len(classes) {
			set = classes[i]
		}
		b, err := pick(set)
		if err != nil {
			return "", err
		}
		out[i] = b
	}
	// Shuffle, so that the guaranteed classes are not at the start.
	for i := n - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return string(out), nil
}

const rotationColumns = `id, org_id, account_id, requested_by, status, connection_id, COALESCE(reason, ''),
	created_at, started_at, ended_at, resolved_by, COALESCE(module, ''), COALESCE(reference, ''), via_account_id, create_account`

func scanRotation(r pgx.CollectableRow) (Rotation, error) {
	var x Rotation
	err := r.Scan(&x.ID, &x.Org, &x.Account, &x.RequestedBy, &x.Status, &x.Connection, &x.Reason,
		&x.CreatedAt, &x.StartedAt, &x.EndedAt, &x.ResolvedBy, &x.Module, &x.Reference, &x.Via, &x.Create)
	return x, err
}

// openRotation returns the status and ID of the account's rotation that is
// not over, "" when none. The account row must be locked.
func openRotation(ctx context.Context, tx pgx.Tx, org, account uuid.UUID) (string, uuid.UUID, error) {
	var status string
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT status, id FROM account_rotations
		WHERE org_id = $1 AND account_id = $2 AND status IN ('pending', 'running', 'uncertain') FOR UPDATE`, org, account).
		Scan(&status, &id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", uuid.Nil, nil
	}
	return status, id, err
}

// supersedeRotation is called, the account locked, before its secret is
// replaced or removed: a rotation in progress refuses it (its pending
// version would be lost while a gateway uses it); an uncertain one is
// superseded, since the administrator now says what the secret is. It
// returns the superseded rotation, uuid.Nil when none.
func supersedeRotation(ctx context.Context, tx pgx.Tx, org, account uuid.UUID) (uuid.UUID, error) {
	status, id, err := openRotation(ctx, tx, org, account)
	switch {
	case err != nil:
		return uuid.Nil, err
	case status == RotationPending || status == RotationRunning:
		return uuid.Nil, ErrRotationOpen
	case status != RotationUncertain:
		return uuid.Nil, nil
	}
	var by *uuid.UUID
	if a := audit.ActorFrom(ctx); a.Type == audit.ActorUser {
		if u, err := uuid.Parse(a.ID); err == nil {
			by = &u
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE account_rotations SET status = 'superseded', ended_at = $3, resolved_by = $4
		WHERE org_id = $1 AND id = $2`, org, id, now(), by); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// BeginRotation writes a new secret as a pending version of the
// account's secret and records a pending rotation requested by user: a
// random password of o.Length characters (0: its template's length, else
// DefaultPasswordLength), drawn under its template's rules (ADR-0154), for
// a password account, a new Ed25519 key for an SSH key account
// (ADR-0085). The account must be active, have no rotation in progress,
// and have a secret unless the new one is pushed through o.Via
// (ADR-0086). A module's rotation (o.Module, ADR-0077) waits for a
// gateway to claim it (ClaimQueuedRotation) instead of a ticket. The
// account row is locked while the vault is written.
func (s *Store) BeginRotation(ctx context.Context, v Vault, org, account, user uuid.UUID, o RotationOptions) (Rotation, error) {
	module, reference, length := o.Module, o.Reference, o.Length
	if (module == "") != (reference == "") || len(reference) > 128 || (o.Create && o.Via == uuid.Nil) || o.Via == account {
		return Rotation{}, iam.ErrInvalid
	}
	if length != 0 && (length < MinPasswordLength || length > MaxPasswordLength) {
		return Rotation{}, iam.ErrInvalid
	}
	var via *uuid.UUID
	if o.Via != uuid.Nil {
		via = &o.Via
	}
	var r Rotation
	err := s.vaultTx(ctx, org, func(tx pgx.Tx) error {
		credentialType, err := lockAccount(ctx, tx, org, account)
		if err != nil {
			return err
		}
		var status, platform string
		var ref *string
		var asset uuid.UUID
		// The passwords of an account made from a template follow the
		// template's rules (ADR-0154); a length asked for wins over its.
		var rules PasswordRules
		var ruleLength *int
		if err := tx.QueryRow(ctx, `SELECT ac.status, ac.secret_ref, ac.asset_id, a.platform,
				t.password_length, coalesce(NOT t.password_symbols, false), coalesce(t.password_exclude, '')
			FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			LEFT JOIN account_templates t ON t.org_id = ac.org_id AND t.id = ac.template_id
			WHERE ac.org_id = $1 AND ac.id = $2`, org, account).
			Scan(&status, &ref, &asset, &platform, &ruleLength, &rules.NoSymbols, &rules.Exclude); err != nil {
			return err
		}
		rules.Length = length
		if rules.Length == 0 && ruleLength != nil {
			rules.Length = *ruleLength
		}
		if (credentialType != CredentialPassword && credentialType != CredentialSSHKey) || (ref == nil && via == nil) || status != iam.StatusActive ||
			!methodRotates(RotationMethod(platform), credentialType, via != nil, module != "") {
			return ErrNotRotatable
		}
		if via != nil {
			if err := pushVia(ctx, tx, org, asset, *via); err != nil {
				return err
			}
		}
		if open, _, err := openRotation(ctx, tx, org, account); err != nil {
			return err
		} else if open != "" {
			return ErrRotationOpen
		}
		next, err := newRotationSecret(credentialType, rules)
		if err != nil {
			return err
		}
		vctx, cancel := vaultCtx(ctx)
		version, err := v.Write(vctx, SecretPath(org, account), next)
		cancel()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
		}
		rows, err := tx.Query(ctx, `INSERT INTO account_rotations (id, org_id, account_id, requested_by, status, pending_version, created_at,
				module, reference, via_account_id, create_account)
			VALUES ($1, $2, $3, $4, 'pending', $5, $6, NULLIF($7, ''), NULLIF($8, ''), $9, $10) RETURNING `+rotationColumns,
			uuid.Must(uuid.NewV7()), org, account, user, version, now(), module, reference, via, o.Create)
		if err != nil {
			return err
		}
		if r, err = pgx.CollectExactlyOneRow(rows, scanRotation); err != nil {
			return err
		}
		data := map[string]any{"rotation_id": r.ID.String(), "version": version}
		if module != "" {
			data["module"], data["reference"] = module, reference
		}
		if via != nil {
			data["via_account_id"], data["create_account"] = via.String(), o.Create
		}
		return changed(ctx, tx, org, "account", "secret.rotation.start", account, data)
	})
	if err != nil {
		return Rotation{}, err
	}
	return r, nil
}

// methodRotates reports whether a rotation by method rotates an account
// of credentialType (ADR-0139): passwd rotates passwords and keys, pushed
// or not; Windows, passwords only; a database, its own password only,
// for a module (database rotations are queued for the database gateway,
// which no ticket opens).
func methodRotates(method, credentialType string, push, module bool) bool {
	switch method {
	case RotationPasswd:
		return true
	case RotationWindows:
		return credentialType == CredentialPassword
	case RotationDatabase:
		return credentialType == CredentialPassword && !push && module
	}
	return false
}

// pushVia checks that via can push a secret to an account of asset: an
// active, privileged password or SSH key account of the same asset with
// a stored secret, or an SSH certificate account (ADR-0153). Its row is locked, after the rotated account's.
func pushVia(ctx context.Context, tx pgx.Tx, org, asset, via uuid.UUID) error {
	var viaAsset uuid.UUID
	var status, credentialType string
	var privileged bool
	var ref *string
	err := tx.QueryRow(ctx, `SELECT asset_id, status, credential_type, privileged, secret_ref FROM accounts
		WHERE org_id = $1 AND id = $2 FOR SHARE`, org, via).Scan(&viaAsset, &status, &credentialType, &privileged, &ref)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrPushVia
	} else if err != nil {
		return err
	}
	// A certificate account (ADR-0120) signs in with an SSH certificate
	// OpenBao issues for the connection: it needs no stored secret, and
	// its sudo no password (ADR-0153).
	certificate := credentialType == CredentialCertificate
	if viaAsset != asset || status != iam.StatusActive || !privileged || (ref == nil && !certificate) ||
		(credentialType != CredentialPassword && credentialType != CredentialSSHKey && !certificate) {
		return ErrPushVia
	}
	return nil
}

// newRotationSecret returns the secret a rotation writes: a password
// drawn under rules, or an Ed25519 private key in the OpenSSH format
// without a passphrase (it lives in OpenBao only).
func newRotationSecret(credentialType string, rules PasswordRules) (map[string]any, error) {
	if credentialType == CredentialSSHKey {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(key, "bastionos")
		if err != nil {
			return nil, err
		}
		return map[string]any{"private_key": string(pem.EncodeToMemory(block))}, nil
	}
	password, err := GeneratePasswordWith(rules)
	if err != nil {
		return nil, err
	}
	return map[string]any{"password": password}, nil
}

// ClaimRotationTx marks a pending rotation running, once: the redemption
// of its ticket. It reports false when the rotation is not pending.
func ClaimRotationTx(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, at time.Time) (bool, error) {
	tag, err := tx.Exec(ctx, `UPDATE account_rotations SET status = 'running', started_at = $3
		WHERE org_id = $1 AND id = $2 AND status = 'pending'`, org, id, at)
	return tag.RowsAffected() == 1, err
}

// QueuedRotation is a module's rotation waiting for a gateway.
type QueuedRotation struct {
	Org, ID   uuid.UUID
	CreatedAt time.Time
}

// QueuedRotations returns the oldest module rotations waiting for a
// gateway, across organizations, at most limit (100).
func (s *Store) QueuedRotations(ctx context.Context, limit int) ([]QueuedRotation, error) {
	var out []QueuedRotation
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT org_id, id, created_at FROM bastionos_queued_rotations($1)", limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (QueuedRotation, error) {
			var q QueuedRotation
			return q, r.Scan(&q.Org, &q.ID, &q.CreatedAt)
		})
		return err
	})
	return out, err
}

// RotationKind is what a gateway must know to make a rotation.
type RotationKind struct {
	// CredentialType of the account the rotation changes
	// (CredentialPassword or CredentialSSHKey).
	CredentialType string
	// Push: the secret is pushed through another account (ADR-0086).
	Push bool
	// Method is how it is made (RotationPasswd, RotationWindows,
	// RotationDatabase) and Protocol what it signs in with (ADR-0139).
	Method, Protocol string
}

// RotationKind returns the kind of a rotation.
func (s *Store) RotationKind(ctx context.Context, org, id uuid.UUID) (RotationKind, error) {
	var k RotationKind
	var platform string
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT ac.credential_type, r.via_account_id IS NOT NULL, a.platform FROM account_rotations r
			JOIN accounts ac ON ac.org_id = r.org_id AND ac.id = r.account_id
			JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE r.org_id = $1 AND r.id = $2`, org, id).Scan(&k.CredentialType, &k.Push, &platform)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return RotationKind{}, iam.ErrNotFound
	}
	k.Method, k.Protocol = RotationMethod(platform), RotationProtocol(platform)
	return k, err
}

// RotationTarget returns the username and credential type of the account
// a rotation changes. For a push it checks again, as the secret is about to
// be handed out, what BeginRotation checked: the account is still active
// and the account it goes through can still push (ErrPushVia otherwise),
// so that a change made while the push was queued is not overridden.
func (s *Store) RotationTarget(ctx context.Context, org, id uuid.UUID) (string, string, error) {
	var username, t string
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var status string
		var asset uuid.UUID
		var via *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT ac.username, ac.credential_type, ac.status, ac.asset_id, r.via_account_id FROM account_rotations r
			JOIN accounts ac ON ac.org_id = r.org_id AND ac.id = r.account_id
			WHERE r.org_id = $1 AND r.id = $2 FOR SHARE OF ac`, org, id).Scan(&username, &t, &status, &asset, &via); err != nil {
			return err
		}
		if via == nil {
			return nil
		}
		if status != iam.StatusActive {
			return ErrPushVia
		}
		return pushVia(ctx, tx, org, asset, *via)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", iam.ErrNotFound
	}
	return username, t, err
}

// ClaimQueuedRotation marks a module's pending rotation running, once, for
// the gateway that claimed it, and returns it. It reports false when the
// rotation is not waiting any more (claimed by another gateway, ended).
func (s *Store) ClaimQueuedRotation(ctx context.Context, org, id uuid.UUID) (Rotation, bool, error) {
	var r Rotation
	claimed := false
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE account_rotations SET status = 'running', started_at = $3
			WHERE org_id = $1 AND id = $2 AND status = 'pending' AND module IS NOT NULL RETURNING `+rotationColumns, org, id, now())
		if err != nil {
			return err
		}
		r, err = pgx.CollectExactlyOneRow(rows, scanRotation)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		claimed = err == nil
		return err
	})
	return r, claimed, err
}

// GetRotation returns one rotation of the organization.
func (s *Store) GetRotation(ctx context.Context, org, id uuid.UUID) (Rotation, error) {
	var r Rotation
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+rotationColumns+` FROM account_rotations WHERE org_id = $1 AND id = $2`, org, id)
		if err != nil {
			return err
		}
		r, err = pgx.CollectExactlyOneRow(rows, scanRotation)
		if errors.Is(err, pgx.ErrNoRows) {
			return iam.ErrNotFound
		}
		return err
	})
	return r, err
}

// CheckoutRotation records connection as the one changing a running
// rotation and returns the pending password, response-wrapped for the
// gateway of that connection, with the account it is for. A rotation is
// handed out once. No database connection is held while the token is
// made: the rotation is read in one short transaction and claimed in a
// second one, under its row lock, only if it is still running, unclaimed
// and of the same pending version. A token made for a rotation that was
// claimed or finished in between is dropped unused.
func (s *Store) CheckoutRotation(ctx context.Context, w SecretWrapper, org, id, connection uuid.UUID) (openbao.WrappedSecret, uuid.UUID, error) {
	var account uuid.UUID
	var version int
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var status string
		var conn *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT account_id, pending_version, status, connection_id FROM account_rotations
			WHERE org_id = $1 AND id = $2`, org, id).Scan(&account, &version, &status, &conn); err != nil {
			return err
		}
		if status != RotationRunning || conn != nil {
			return ErrRotationState
		}
		return nil
	})
	if err != nil {
		return openbao.WrappedSecret{}, uuid.Nil, err
	}
	vctx, cancel := vaultCtx(ctx)
	out, wrapErr := w.Wrap(vctx, SecretPath(org, account), version)
	cancel()
	if wrapErr != nil {
		return openbao.WrappedSecret{}, uuid.Nil, fmt.Errorf("%w: %w", ErrVaultUnavailable, wrapErr)
	}
	err = s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var current int
		var status string
		var conn *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT pending_version, status, connection_id FROM account_rotations
			WHERE org_id = $1 AND id = $2 FOR UPDATE`, org, id).Scan(&current, &status, &conn); err != nil {
			return err
		}
		if status != RotationRunning || conn != nil || current != version {
			return ErrRotationState
		}
		_, err := tx.Exec(ctx, "UPDATE account_rotations SET connection_id = $3 WHERE org_id = $1 AND id = $2", org, id, connection)
		return err
	})
	if err != nil {
		return openbao.WrappedSecret{}, uuid.Nil, err
	}
	return out, account, nil
}

// RotationOfConnection returns the running rotation that connection
// changes, iam.ErrNotFound when it changes none.
func (s *Store) RotationOfConnection(ctx context.Context, org, connection uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id FROM account_rotations WHERE org_id = $1 AND connection_id = $2`, org, connection).Scan(&id)
	})
	return id, err
}

// FinishRotation records what became of a rotation: succeeded (the target
// holds the new password, which becomes the account's secret), failed
// (it holds the old one; the new one is destroyed) or uncertain (not
// known; the new one is kept until an administrator resolves it). from
// lists the states it may be finished from. actor is who says so; nil
// takes the context's. resolvedBy is the administrator who resolved an
// uncertain rotation.
func (s *Store) FinishRotation(ctx context.Context, v Vault, org, id uuid.UUID, from []string, outcome, reason string,
	actor *audit.Actor, resolvedBy *uuid.UUID) (Rotation, error) {
	if outcome != RotationSucceeded && outcome != RotationFailed && outcome != RotationUncertain {
		return Rotation{}, iam.ErrInvalid
	}
	if len(reason) > 64 {
		reason = reason[:64]
	}
	var r Rotation
	var version int
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var status string
		var account uuid.UUID
		if err := tx.QueryRow(ctx, "SELECT account_id FROM account_rotations WHERE org_id = $1 AND id = $2", org, id).Scan(&account); err != nil {
			return err
		}
		// The account first, then the rotation: the order of SetSecret and
		// DeleteSecret.
		if _, err := lockAccount(ctx, tx, org, account); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT status, pending_version FROM account_rotations WHERE org_id = $1 AND id = $2 FOR UPDATE`, org, id).
			Scan(&status, &version); err != nil {
			return err
		}
		ok := false
		for _, f := range from {
			ok = ok || f == status
		}
		if !ok {
			return ErrRotationState
		}
		at := now()
		if outcome == RotationSucceeded {
			if _, err := tx.Exec(ctx, `UPDATE accounts SET secret_ref = $3, secret_updated_at = $4, updated_at = $4, secret_from_template = false
				WHERE org_id = $1 AND id = $2`, org, account, SecretPath(org, account)+"@"+strconv.Itoa(version), at); err != nil {
				return err
			}
		}
		var ended *time.Time
		if outcome != RotationUncertain {
			ended = &at
		}
		rows, err := tx.Query(ctx, `UPDATE account_rotations SET status = $3, reason = NULLIF($4, ''), ended_at = $5, resolved_by = $6,
				started_at = COALESCE(started_at, $7)
			WHERE org_id = $1 AND id = $2 RETURNING `+rotationColumns, org, id, outcome, reason, ended, resolvedBy, at)
		if err != nil {
			return err
		}
		if r, err = pgx.CollectExactlyOneRow(rows, scanRotation); err != nil {
			return err
		}
		result := audit.Failure
		if outcome == RotationSucceeded {
			result = audit.Success
		}
		data := audit.Change("account", "secret.rotate", account, map[string]any{
			"rotation_id": id.String(), "result": outcome, "reason": reason})
		if outcome == RotationSucceeded {
			data["version"] = version
		}
		if r.Connection != nil {
			data["connection_id"] = r.Connection.String()
		}
		return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org, Actor: actor, Outcome: result,
			Target: map[string]string{"account_id": account.String()}, Data: data})
	})
	if err != nil {
		return Rotation{}, err
	}
	switch outcome {
	case RotationSucceeded:
		if err := s.destroySuperseded(ctx, v, org, r.Account); err != nil {
			s.log(ctx, "destroying superseded secret versions failed", "account", r.Account.String(), "error", err)
		}
	case RotationFailed:
		if err := s.destroyPending(ctx, v, org, r.Account, version); err != nil {
			s.log(ctx, "destroying the password of a failed rotation failed", "account", r.Account.String(), "error", err)
		}
	}
	return r, nil
}

// destroyPending destroys the version a failed rotation wrote, under the
// account lock, unless the account's path moved on meanwhile: a recorded
// version at or above it, or another rotation open. The next secret
// change destroys what is left (destroySuperseded).
func (s *Store) destroyPending(ctx context.Context, v Vault, org, account uuid.UUID, version int) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		if _, err := lockAccount(ctx, tx, org, account); err != nil {
			return err
		}
		if open, _, err := openRotation(ctx, tx, org, account); err != nil || open != "" {
			return err
		}
		var ref *string
		var fromTemplate bool
		if err := tx.QueryRow(ctx, "SELECT secret_ref, secret_from_template FROM accounts WHERE org_id = $1 AND id = $2", org, account).
			Scan(&ref, &fromTemplate); err != nil {
			return err
		}
		if ref != nil && !fromTemplate {
			if _, recorded, err := parseSecretRef(*ref, org, account, nil, false); err != nil || recorded >= version {
				return err
			}
		}
		return v.DestroyVersions(ctx, SecretPath(org, account), []int{version})
	})
}

// ResolveRotation records which password the target holds after an
// uncertain rotation: the new one (keepNew) or the old one.
func (s *Store) ResolveRotation(ctx context.Context, v Vault, org, account, id, user uuid.UUID, keepNew bool) (Rotation, error) {
	var mine bool
	if err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM account_rotations WHERE org_id = $1 AND id = $2 AND account_id = $3)",
			org, id, account).Scan(&mine)
	}); err != nil {
		return Rotation{}, err
	}
	if !mine {
		return Rotation{}, iam.ErrNotFound
	}
	outcome, reason := RotationFailed, RotationResolvedOld
	if keepNew {
		outcome, reason = RotationSucceeded, RotationResolvedNew
	}
	return s.FinishRotation(ctx, v, org, id, []string{RotationUncertain}, outcome, reason, nil, &user)
}

// ListRotations returns the rotations of an account, newest first, at
// most limit.
func (s *Store) ListRotations(ctx context.Context, org, account uuid.UUID, limit int) ([]Rotation, error) {
	var out []Rotation
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM accounts WHERE org_id = $1 AND id = $2)", org, account).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return iam.ErrNotFound
		}
		rows, err := tx.Query(ctx, `SELECT `+rotationColumns+` FROM account_rotations WHERE org_id = $1 AND account_id = $2
			ORDER BY created_at DESC, id DESC LIMIT $3`, org, account, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanRotation)
		return err
	})
	return out, err
}

// SweepRotations ends the rotations nobody will report: pending ones whose
// ticket expired unused (failed: nothing ran), and running ones no gateway
// reported within runningFor (uncertain, unless no gateway ever took the
// new password: failed). It returns how many it ended.
func (s *Store) SweepRotations(ctx context.Context, v Vault, pendingFor, runningFor time.Duration) (int, error) {
	return s.SweepRotationsQueued(ctx, v, pendingFor, QueuedRotationWait, runningFor)
}

// QueuedRotationWait is how long a module's rotation waits for a gateway
// to claim it before it fails (RotationNoGateway): nothing ran.
const QueuedRotationWait = 10 * time.Minute

// RotationNoGateway is the reason of a module's rotation no gateway claimed in time.
const RotationNoGateway = "no_gateway"

// SweepRotationsQueued is SweepRotations with queuedFor, how long a
// module's rotation waits for a gateway.
func (s *Store) SweepRotationsQueued(ctx context.Context, v Vault, pendingFor, queuedFor, runningFor time.Duration) (int, error) {
	type stale struct {
		org, id uuid.UUID
		status  string
		taken   bool
		queued  bool
	}
	var orgs []uuid.UUID
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	}); err != nil {
		return 0, err
	}
	var found []stale
	at := now()
	for _, org := range orgs {
		err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT org_id, id, status, connection_id IS NOT NULL, module IS NOT NULL FROM account_rotations
				WHERE org_id = $1 AND ((status = 'pending' AND module IS NULL AND created_at < $2)
					OR (status = 'pending' AND module IS NOT NULL AND created_at < $4)
					OR (status = 'running' AND started_at < $3))
				ORDER BY created_at LIMIT 100`, org, at.Add(-pendingFor), at.Add(-runningFor), at.Add(-queuedFor))
			if err != nil {
				return err
			}
			more, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (stale, error) {
				var x stale
				err := r.Scan(&x.org, &x.id, &x.status, &x.taken, &x.queued)
				return x, err
			})
			found = append(found, more...)
			return err
		})
		if err != nil {
			return 0, err
		}
	}
	ended := 0
	for _, x := range found {
		outcome, reason := RotationFailed, RotationTicketExpired
		if x.queued {
			reason = RotationNoGateway
		}
		if x.status == RotationRunning {
			reason = RotationGatewayLost
			if x.taken {
				outcome = RotationUncertain
			}
		}
		_, err := s.FinishRotation(ctx, v, x.org, x.id, []string{x.status}, outcome, reason, nil, nil)
		switch {
		case errors.Is(err, ErrRotationState), errors.Is(err, iam.ErrNotFound):
			// Reported or removed meanwhile.
		case err != nil:
			return ended, err
		default:
			ended++
		}
	}
	return ended, nil
}
