// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package mfa implements the TOTP second factor and its recovery codes
// (EP-IAM-03, ADR-0022).
//
// Seeds are encrypted by a Sealer (a local AES-256-GCM key by default, or
// OpenBao Transit) before they reach the database; recovery codes are stored as SHA-256. Checking a code is
// split in two: Prepare decrypts the seed and matches the code outside any
// transaction (it may call OpenBao), and the returned Proof commits the use of
// the code (the step or the recovery code) inside the caller's transaction,
// which also opens the new session. A replayed or concurrently used code
// commits nothing and fails.
package mfa

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"image/png"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/radius"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/vault"
)

// TOTP parameters (ADR-0022): what every authenticator app supports.
const (
	Period        = 30 // seconds
	Digits        = otp.DigitsSix
	Skew          = 1 // steps accepted either side of the current one
	SeedBytes     = 20
	RecoveryCodes = 10
	// recoveryBytes: 120 bits, 24 base32 characters, six full groups of
	// four (ASVS 6.5.2 asks for 112 bits at least).
	recoveryBytes = 15
	// legacyRecoveryBytes is the size of the codes issued before: 80
	// bits, 16 characters. They are accepted until used or regenerated.
	legacyRecoveryBytes = 10
	Issuer              = "BastionOS"
)

// Errors.
var (
	ErrInvalidCode     = errors.New("invalid code")
	ErrNotEnrolled     = errors.New("no confirmed TOTP")
	ErrAlreadyEnrolled = errors.New("TOTP already confirmed")
	ErrNotEnrolling    = errors.New("no TOTP enrolment in progress")
	// ErrSealedForAnother: the stored ciphertext does not open as this
	// user's seed (copied from another row, or refused by OpenBao).
	ErrSealedForAnother = errors.New("TOTP seed sealed for another user")
	// ErrSeedUnreadable: the stored seed can no longer be opened. The key
	// that sealed it is gone (an OpenBao replaced by an empty one, a
	// local key changed) or its sealer is not configured any more. Only a
	// reset of the second factor helps; retrying does not.
	ErrSeedUnreadable = errors.New("TOTP seed can no longer be opened")
)

// Sealer encrypts seeds; vault.Transit implements it.
type Sealer interface {
	Encrypt(ctx context.Context, plaintext []byte) (string, error)
	Decrypt(ctx context.Context, ciphertext string) ([]byte, error)
}

// Store manages users' second factors.
type Store struct {
	db   *store.DB
	seal Sealer
	now  func() time.Time
	wa   *webauthn.WebAuthn // nil: security keys are off
	// remote is the second factor checked elsewhere (RADIUS, ADR-0102);
	// nil: none.
	remote Remote
}

// Remote is a second factor checked by another server: RADIUS
// (ADR-0102). Check returns nil when the code is accepted, an error of
// package radius otherwise.
type Remote interface {
	Active(ctx context.Context) (bool, error)
	Check(ctx context.Context, user iam.User, code string) error
}

// SetRemote sets the remote second factor.
func (s *Store) SetRemote(r Remote) { s.remote = r }

// RemoteActive reports whether the remote second factor is asked now.
func (s *Store) RemoteActive(ctx context.Context) (bool, error) {
	if s.remote == nil {
		return false, nil
	}
	return s.remote.Active(ctx)
}

// MethodRADIUS is the Method of a Proof checked by the RADIUS servers.
const MethodRADIUS = "radius"

// PrepareCode checks a code user typed to sign in or confirm an action:
// a code of their authenticator app or, when allowRecovery, a recovery
// code, else, while it is active, the code of their RADIUS token. The
// RADIUS server keeps its own record of used codes: the proof of a RADIUS
// code commits nothing.
func (s *Store) PrepareCode(ctx context.Context, user iam.User, code string, allowRecovery bool) (Proof, error) {
	p, err := s.Prepare(ctx, user.ID, code, allowRecovery)
	if err == nil || (!errors.Is(err, ErrInvalidCode) && !errors.Is(err, ErrNotEnrolled)) {
		return p, err
	}
	on, rerr := s.RemoteActive(ctx)
	if rerr != nil {
		return Proof{}, rerr
	}
	if !on {
		return p, err
	}
	switch rerr := s.remote.Check(ctx, user, strings.TrimSpace(code)); {
	case rerr == nil:
		return Proof{Method: MethodRADIUS, commit: func(context.Context, pgx.Tx) error { return nil }}, nil
	case errors.Is(rerr, radius.ErrRejected), errors.Is(rerr, radius.ErrChallenge), errors.Is(rerr, radius.ErrInvalid):
		return Proof{}, fmt.Errorf("%w: %w", ErrInvalidCode, rerr)
	case errors.Is(rerr, radius.ErrUnreachable), errors.Is(rerr, radius.ErrUnavailable):
		return Proof{}, fmt.Errorf("%w: %w", ErrUnavailable, rerr)
	default:
		return Proof{}, rerr
	}
}

// New returns a store. seal may be nil when no sealer is configured: every
// operation needing a seed then fails.
func New(db *store.DB, seal Sealer) *Store {
	return &Store{db: db, seal: seal, now: func() time.Time { return time.Now().UTC() }}
}

// SetNow replaces the clock, for tests that use many codes.
func (s *Store) SetNow(now func() time.Time) { s.now = now }

// ErrUnavailable is returned when no sealer is configured or the sealer of
// a seed cannot be reached.
var ErrUnavailable = errors.New("mfa: the seed sealer is unavailable")

// Status is what a user has set up.
type Status struct {
	TOTP              bool // confirmed
	ConfirmedAt       *time.Time
	RecoveryCodesLeft int
}

// Status returns user's second-factor status.
func (s *Store) Status(ctx context.Context, user uuid.UUID) (Status, error) {
	var st Status
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT
				(SELECT confirmed_at FROM user_totp WHERE user_id = $1),
				(SELECT count(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL)`, user).
			Scan(&st.ConfirmedAt, &st.RecoveryCodesLeft)
		st.TOTP = st.ConfirmedAt != nil
		return err
	})
	return st, err
}

// Enrollment is what the user's app needs, shown once.
type Enrollment struct {
	Secret string // base32
	URI    string // otpauth://
	QRCode []byte // PNG of URI
}

// sealed binds the seed to the user: a ciphertext copied to another user's
// row does not open as theirs.
func sealed(user uuid.UUID, seed []byte) []byte { return append(user[:], seed...) }

func (s *Store) open(ctx context.Context, user uuid.UUID, ct string) ([]byte, error) {
	pt, err := s.seal.Decrypt(ctx, ct)
	if errors.Is(err, vault.ErrUndecryptable) || errors.Is(err, errNoSealer) {
		return nil, ErrSeedUnreadable
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if len(pt) != 16+SeedBytes || !bytes.Equal(pt[:16], user[:]) {
		return nil, ErrSealedForAnother
	}
	return pt[16:], nil
}

// Begin starts (or restarts) the enrolment of user: a new seed replaces any
// unconfirmed one. A confirmed TOTP must be removed first.
func (s *Store) Begin(ctx context.Context, user iam.User) (Enrollment, error) {
	if s.seal == nil {
		return Enrollment{}, ErrUnavailable
	}
	seed := make([]byte, SeedBytes)
	if _, err := rand.Read(seed); err != nil {
		return Enrollment{}, err
	}
	ct, err := s.seal.Encrypt(ctx, sealed(user.ID, seed))
	if err != nil {
		return Enrollment{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	now := s.now()
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO user_totp (user_id, seed_ciphertext, created_at, updated_at)
			VALUES ($1, $2, $3, $3)
			ON CONFLICT (user_id) DO UPDATE SET seed_ciphertext = EXCLUDED.seed_ciphertext, last_step = 0,
				updated_at = EXCLUDED.updated_at
			WHERE user_totp.confirmed_at IS NULL`, user.ID, ct, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrAlreadyEnrolled
		}
		return nil
	})
	if err != nil {
		return Enrollment{}, err
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer: Issuer, AccountName: user.Username, Period: Period, Digits: Digits,
		Algorithm: otp.AlgorithmSHA1, Secret: seed,
	})
	if err != nil {
		return Enrollment{}, err
	}
	img, err := key.Image(240, 240)
	if err != nil {
		return Enrollment{}, err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return Enrollment{}, err
	}
	return Enrollment{Secret: key.Secret(), URI: key.URL(), QRCode: buf.Bytes()}, nil
}

// Proof commits the use of a checked code in the caller's transaction. It
// returns ErrInvalidCode when the code was used meanwhile.
type Proof struct {
	// Method is "totp", "recovery_code" or "radius".
	Method string
	commit func(ctx context.Context, tx pgx.Tx) error
}

// Commit records the code as used.
func (p Proof) Commit(ctx context.Context, tx pgx.Tx) error { return p.commit(ctx, tx) }

// normalize removes spaces and dashes and lowercases a typed code.
func normalize(code string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(code))
}

// matchStep returns the step in [now-Skew, now+Skew] whose code is code, or
// -1. Every candidate is compared, in constant time.
func matchStep(seed []byte, code string, now time.Time) int64 {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed)
	opts := totp.ValidateOpts{Period: Period, Digits: Digits, Algorithm: otp.AlgorithmSHA1}
	cur := now.Unix() / Period
	found := int64(-1)
	for step := cur - Skew; step <= cur+Skew; step++ {
		want, err := totp.GenerateCodeCustom(secret, time.Unix(step*Period, 0), opts)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && found < 0 {
			found = step
		}
	}
	return found
}

// totpProof checks a 6-digit code against the seed in row; confirmed says
// which row (enrolling or confirmed) the code must belong to.
func (s *Store) totpProof(ctx context.Context, user uuid.UUID, code string, confirmed bool) (Proof, error) {
	if s.seal == nil {
		return Proof{}, ErrUnavailable
	}
	var ct string
	var confirmedAt *time.Time
	var last int64
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT seed_ciphertext, confirmed_at, last_step FROM user_totp WHERE user_id = $1", user).
			Scan(&ct, &confirmedAt, &last)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows) && confirmed:
		return Proof{}, ErrNotEnrolled
	case errors.Is(err, pgx.ErrNoRows):
		return Proof{}, ErrNotEnrolling
	case err != nil:
		return Proof{}, err
	case confirmed && confirmedAt == nil:
		return Proof{}, ErrNotEnrolled
	case !confirmed && confirmedAt != nil:
		return Proof{}, ErrAlreadyEnrolled
	}
	seed, err := s.open(ctx, user, ct)
	if err != nil {
		return Proof{}, err
	}
	if len(code) != int(Digits) {
		return Proof{}, ErrInvalidCode
	}
	step := matchStep(seed, code, s.now())
	if step <= last {
		return Proof{}, ErrInvalidCode
	}
	return Proof{Method: "totp", commit: func(ctx context.Context, tx pgx.Tx) error {
		// The seed must be the one checked, and the step newer than any
		// accepted since: a concurrent use or a re-enrolment fails it.
		tag, err := tx.Exec(ctx, `UPDATE user_totp SET last_step = $3, updated_at = $4
				WHERE user_id = $1 AND seed_ciphertext = $2 AND last_step < $3`, user, ct, step, s.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalidCode
		}
		return nil
	}}, nil
}

func hashCode(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

// Prepare checks a code of user's confirmed second factor: a TOTP code or,
// when allowRecovery, an unused recovery code.
func (s *Store) Prepare(ctx context.Context, user uuid.UUID, code string, allowRecovery bool) (Proof, error) {
	code = normalize(code)
	if len(code) == int(Digits) {
		return s.totpProof(ctx, user, code, true)
	}
	if !allowRecovery || (len(code) != base32Len(recoveryBytes) && len(code) != base32Len(legacyRecoveryBytes)) {
		return Proof{}, ErrInvalidCode
	}
	st, err := s.Status(ctx, user)
	if err != nil {
		return Proof{}, err
	}
	if !st.TOTP {
		return Proof{}, ErrNotEnrolled
	}
	h := hashCode(code)
	// An unknown code is not a recovery code: it is refused here, so that a
	// RADIUS token of the same length still reaches the RADIUS servers
	// (PrepareCode). Commit checks again, under the transaction.
	var known bool
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_recovery_codes
				WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL)`, user, h).Scan(&known)
	}); err != nil {
		return Proof{}, err
	}
	if !known {
		return Proof{}, ErrInvalidCode
	}
	return Proof{Method: "recovery_code", commit: func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE user_recovery_codes SET used_at = $3
				WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, user, h, s.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalidCode
		}
		return nil
	}}, nil
}

func base32Len(n int) int { return base32.StdEncoding.WithPadding(base32.NoPadding).EncodedLen(n) }

// newCodes returns fresh recovery codes, formatted in groups of four
// (xxxx-xxxx-xxxx-xxxx-xxxx-xxxx), and their hashes.
func newCodes() ([]string, [][]byte, error) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	codes := make([]string, RecoveryCodes)
	hashes := make([][]byte, RecoveryCodes)
	for i := range codes {
		b := make([]byte, recoveryBytes)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
		raw := strings.ToLower(enc.EncodeToString(b))
		groups := make([]string, 0, len(raw)/4)
		for j := 0; j < len(raw); j += 4 {
			groups = append(groups, raw[j:j+4])
		}
		codes[i] = strings.Join(groups, "-")
		hashes[i] = hashCode(raw)
	}
	return codes, hashes, nil
}

func replaceCodes(ctx context.Context, tx pgx.Tx, user uuid.UUID, hashes [][]byte, now time.Time) error {
	if _, err := tx.Exec(ctx, "DELETE FROM user_recovery_codes WHERE user_id = $1", user); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(ctx, "INSERT INTO user_recovery_codes (user_id, code_hash, created_at) VALUES ($1, $2, $3)",
			user, h, now); err != nil {
			return err
		}
	}
	return nil
}

func changed(ctx context.Context, tx pgx.Tx, user uuid.UUID, action string) error {
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
		Target: map[string]string{"user_id": user.String()},
		Data:   audit.Change("user_mfa", action, user, map[string]any{"factor": "totp"}),
	})
}

// PrepareConfirm checks the first code of an enrolment. The returned proof
// confirms the TOTP and stores new recovery codes, which it returns.
func (s *Store) PrepareConfirm(ctx context.Context, user uuid.UUID, code string) (Proof, []string, error) {
	p, err := s.totpProof(ctx, user, normalize(code), false)
	if err != nil {
		return Proof{}, nil, err
	}
	codes, hashes, err := newCodes()
	if err != nil {
		return Proof{}, nil, err
	}
	use := p.commit
	p.commit = func(ctx context.Context, tx pgx.Tx) error {
		if err := use(ctx, tx); err != nil {
			return err
		}
		now := s.now()
		tag, err := tx.Exec(ctx, "UPDATE user_totp SET confirmed_at = $2 WHERE user_id = $1 AND confirmed_at IS NULL", user, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalidCode
		}
		if err := replaceCodes(ctx, tx, user, hashes, now); err != nil {
			return err
		}
		return changed(ctx, tx, user, "enroll")
	}
	return p, codes, nil
}

// RegenerateCodes replaces user's recovery codes after checking a current
// TOTP code.
func (s *Store) RegenerateCodes(ctx context.Context, user uuid.UUID, code string) ([]string, error) {
	p, err := s.Prepare(ctx, user, code, false)
	if err != nil {
		return nil, err
	}
	codes, hashes, err := newCodes()
	if err != nil {
		return nil, err
	}
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if err := p.Commit(ctx, tx); err != nil {
			return err
		}
		if err := replaceCodes(ctx, tx, user, hashes, s.now()); err != nil {
			return err
		}
		return changed(ctx, tx, user, "regenerate_recovery_codes")
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// Disable removes user's TOTP and recovery codes after checking a current
// TOTP code.
func (s *Store) Disable(ctx context.Context, user uuid.UUID, code string) error {
	p, err := s.Prepare(ctx, user, code, false)
	if err != nil {
		return err
	}
	return s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if err := p.Commit(ctx, tx); err != nil {
			return err
		}
		return remove(ctx, tx, user, "disable")
	})
}

func remove(ctx context.Context, tx pgx.Tx, user uuid.UUID, action string) error {
	// The user's row lock serializes this with a key registration
	// (FinishRegistration), which checks the TOTP under the same lock: a
	// key cannot be added while the factor is being removed.
	if _, err := tx.Exec(ctx, "SELECT 1 FROM users WHERE id = $1 FOR UPDATE", user); err != nil {
		return err
	}
	// Security keys go with the TOTP they were added to (ADR-0056).
	if _, err := tx.Exec(ctx, "DELETE FROM user_webauthn_credentials WHERE user_id = $1", user); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM user_recovery_codes WHERE user_id = $1", user); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, "DELETE FROM user_totp WHERE user_id = $1", user)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	return changed(ctx, tx, user, action)
}

// Reset removes user's second factor without a code, for an installation
// administrator or the break-glass command, and revokes the user's
// sessions. It reports whether there was anything to remove.
func (s *Store) Reset(ctx context.Context, user uuid.UUID) (bool, error) {
	var had bool
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = $1)", user).Scan(&had); err != nil {
			return err
		}
		if !had {
			return nil
		}
		if _, err := tx.Exec(ctx, "UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL", user, s.now()); err != nil {
			return err
		}
		if _, _, err := iam.RevokeConnectionTokens(ctx, tx, user, s.now()); err != nil {
			return err
		}
		return remove(ctx, tx, user, "reset")
	})
	return had, err
}

// Resealed is the outcome of ResealLocal.
type Resealed struct {
	Resealed   int         `json:"resealed"`   // seeds now sealed by the local key
	Unreadable []uuid.UUID `json:"unreadable"` // users whose seed no longer opens: reset them
}

// ResealLocal seals again, with the local key, every seed that OpenBao
// Transit sealed ("vault:" ciphertexts), so that second factors no longer
// depend on that OpenBao: run it while Transit still opens them, before
// OpenBao is replaced or emptied. The store's sealer must open "vault:"
// ciphertexts. A seed Transit refuses is listed, not changed; an OpenBao
// that cannot be reached stops the run.
func (s *Store) ResealLocal(ctx context.Context, local *LocalSealer) (Resealed, error) {
	out := Resealed{Unreadable: []uuid.UUID{}}
	if s.seal == nil || local == nil {
		return out, ErrUnavailable
	}
	type row struct {
		user uuid.UUID
		ct   string
	}
	var rows []row
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		r, err := tx.Query(ctx, "SELECT user_id, seed_ciphertext FROM user_totp WHERE seed_ciphertext LIKE 'vault:%' ORDER BY user_id")
		if err != nil {
			return err
		}
		rows, err = pgx.CollectRows(r, func(r pgx.CollectableRow) (row, error) {
			var x row
			err := r.Scan(&x.user, &x.ct)
			return x, err
		})
		return err
	})
	if err != nil {
		return out, err
	}
	for _, x := range rows {
		seed, err := s.open(ctx, x.user, x.ct)
		if errors.Is(err, ErrSeedUnreadable) || errors.Is(err, ErrSealedForAnother) {
			out.Unreadable = append(out.Unreadable, x.user)
			continue
		}
		if err != nil {
			return out, err
		}
		ct, err := local.Encrypt(ctx, sealed(x.user, seed))
		if err != nil {
			return out, err
		}
		err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
			// Only if the row still holds what was read: an enrolment
			// started again meanwhile keeps its new seed.
			tag, err := tx.Exec(ctx, "UPDATE user_totp SET seed_ciphertext = $3, updated_at = $4 WHERE user_id = $1 AND seed_ciphertext = $2",
				x.user, x.ct, ct, s.now())
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
			out.Resealed++
			return audit.Append(ctx, tx, audit.Event{
				Schema: audit.AdminChange, Org: store.SystemOrgID, Outcome: audit.Success,
				Target: map[string]string{"user_id": x.user.String()},
				Data:   audit.Change("mfa", "reseal", x.user, map[string]any{"from": "openbao", "to": "local"}),
			})
		})
		if err != nil {
			return out, err
		}
	}
	return out, nil
}
