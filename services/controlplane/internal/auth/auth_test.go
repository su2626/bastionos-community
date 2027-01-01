// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

var production = current

func TestMain(m *testing.M) {
	// Cheap parameters keep the suite fast; TestProductionParameters pins
	// the real ones.
	current = params{memory: 8 * 1024, time: 1, threads: 1}
	os.Exit(m.Run())
}

func TestProductionParameters(t *testing.T) {
	if production != (params{memory: 64 * 1024, time: 3, threads: 4}) {
		t.Fatalf("Argon2id parameters changed: %+v (update ADR-0019)", production)
	}
}

func TestHashAndVerify(t *testing.T) {
	h := newHasher(1, time.Second)
	ctx := t.Context()
	enc, err := h.hash(ctx, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("encoding %q", enc)
	}
	if again, _ := h.hash(ctx, "correct horse battery"); again == enc {
		t.Error("salt not random")
	}
	if ok, rehash, err := h.verify(ctx, enc, "correct horse battery"); !ok || rehash || err != nil {
		t.Errorf("verify: %v %v %v", ok, rehash, err)
	}
	if ok, _, _ := h.verify(ctx, enc, "correct horse batterY"); ok {
		t.Error("wrong password accepted")
	}
	// A hash with weaker parameters verifies and asks for an upgrade.
	weak := enc
	saved := current
	current = params{memory: 8 * 1024, time: 2, threads: 1}
	if ok, rehash, _ := h.verify(ctx, weak, "correct horse battery"); !ok || !rehash {
		t.Errorf("weaker hash: ok=%v rehash=%v", ok, rehash)
	}
	current = saved
	for _, bad := range []string{
		"", "$argon2i$v=19$m=8192,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=16$m=8192,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=99999999,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=8192,t=1000,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=8192,t=1,p=1,x=2$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=8192,t=1,p=1$!!$aGFzaGhhc2hoYXNoaGFzaA",
	} {
		if _, _, _, err := decodePHC(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
		if ok, _, err := h.verify(ctx, bad, "x"); ok || err != nil {
			t.Errorf("verify(%q) = %v %v", bad, ok, err)
		}
	}
}

func TestHasherBusy(t *testing.T) {
	h := newHasher(1, 20*time.Millisecond)
	release, err := h.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := h.hash(t.Context(), "whatever password"); !errors.Is(err, ErrBusy) {
		t.Errorf("got %v, want ErrBusy", err)
	}
}

func TestPolicy(t *testing.T) {
	cases := map[string]error{
		"short":                  ErrPasswordTooShort,
		strings.Repeat("a", 257): ErrPasswordTooLong,
		"bad\x00password-long":   ErrPasswordEncoding,
		"bad\xffpassword-long":   ErrPasswordEncoding,
		"Alice.Admin@corp":       ErrPasswordUsername,
		"Password1234":           ErrPasswordCommon,
		"correct horse battery":  nil,
		"éléphant rose 🐘":        nil,
		strings.Repeat("é", 12):  nil, // characters, not bytes
	}
	for pw, want := range cases {
		if got := CheckPolicy("alice.admin@corp", pw); !errors.Is(got, want) {
			t.Errorf("CheckPolicy(%q) = %v, want %v", pw, got, want)
		}
	}
}

// A client holds an IPv6 /64 at least: its attempts are counted together,
// whichever addresses of the prefix it makes them from. IPv4 addresses and
// other prefixes stay apart.
func TestLimiterKey(t *testing.T) {
	for address, want := range map[string]string{
		"192.0.2.7":            "192.0.2.7",
		"::ffff:192.0.2.7":     "192.0.2.7",
		"2001:db8:1:2::1":      "2001:db8:1:2::/64",
		"2001:db8:1:2:a:b:c:d": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
		"fe80::1%eth0":         "fe80::/64",
		"":                     "",
		"not an address":       "not an address",
	} {
		if got := limiterKey(address); got != want {
			t.Errorf("limiterKey(%q) = %q, want %q", address, got, want)
		}
	}

	s := &Service{limiter: newLimiter(DefaultConfig().AttemptsPerMinute, time.Minute), now: time.Now}
	rotated, other, v4 := 0, 0, 0
	for i := range 1000 {
		if s.AllowAttempt(Client{Address: fmt.Sprintf("2001:db8:1:2::%x", i+1)}) {
			rotated++
		}
		if s.AllowAttempt(Client{Address: fmt.Sprintf("2001:db8:1:%x::1", i+3)}) {
			other++
		}
		if s.AllowAttempt(Client{Address: fmt.Sprintf("198.51.%d.%d", i/256, i%256)}) {
			v4++
		}
	}
	if limit := DefaultConfig().AttemptsPerMinute; rotated != limit {
		t.Errorf("%d attempts allowed from one /64, want %d", rotated, limit)
	}
	if other != 1000 || v4 != 1000 {
		t.Errorf("other prefixes: %d/1000, IPv4 addresses: %d/1000 allowed", other, v4)
	}
	// A success gives the attempt back to the prefix it was charged to.
	a, _ := s.Attempt(Client{Address: "2001:db8:9:9::1"})
	s.Succeeded(a, 0)
	if w := s.limiter.counts["2001:db8:9:9::/64"]; w == nil || w.n != 0 {
		t.Errorf("refund: %+v", w)
	}
}

// A full table drops its least used windows, the oldest first: a spray of addresses does
// not reset the count of a client that is being held back.
func TestLimiterEviction(t *testing.T) {
	l := newLimiter(2, time.Minute)
	t0 := time.Unix(0, 0)
	for i := range maxKeys - 1 {
		l.allow(fmt.Sprintf("old-%d", i), t0.Add(time.Duration(i)*time.Microsecond))
	}
	now := t0.Add(30 * time.Second)
	for range 3 {
		l.allow("guesser", now)
	}
	l.allow("one more", now)
	if n := len(l.counts); n > maxKeys || n < maxKeys/2 {
		t.Errorf("%d keys after the eviction", n)
	}
	if _, ok := l.allow("guesser", now); ok {
		t.Error("the eviction reset a limited client")
	}
	if l.counts["old-0"] != nil || l.counts[fmt.Sprintf("old-%d", maxKeys-2)] == nil {
		t.Error("the eviction did not drop the oldest windows")
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter(2, time.Minute)
	t0 := time.Unix(0, 0)
	allow := func(key string, now time.Time) bool { _, ok := l.allow(key, now); return ok }
	for i, want := range []bool{true, true, false} {
		if got := allow("a", t0); got != want {
			t.Errorf("attempt %d: allowed=%v", i+1, got)
		}
	}
	if !allow("b", t0) {
		t.Error("other address limited")
	}
	if !allow("a", t0.Add(time.Minute)) {
		t.Error("new window still limited")
	}

	// An attempt given back (it succeeded) does not count.
	l = newLimiter(2, time.Minute)
	for range 10 {
		c, ok := l.allow("office", t0)
		if !ok {
			t.Fatal("successful attempts limited")
		}
		l.refund("office", c, 5, t0) // no pending step: only itself
	}
	for i, want := range []bool{true, true, false} {
		if got := allow("office", t0); got != want {
			t.Errorf("failed attempt %d: allowed=%v", i+1, got)
		}
	}

	// A refund falling in a later window erases nothing recorded there.
	l = newLimiter(2, time.Minute)
	c, _ := l.allow("late", t0)
	t1 := t0.Add(time.Minute)
	allow("late", t1) // a failure of the new window
	l.refund("late", c, 1, t1)
	allow("late", t1)
	if allow("late", t1) {
		t.Error("a refund from an earlier window erased a failure")
	}

	// A sign-in's earlier steps are given back with its end, only as far
	// as they are pending in the current window.
	l = newLimiter(3, time.Minute)
	for range 10 {
		s1, _ := l.allow("sso", t0) // start
		l.pend("sso", s1, t0)
		s2, _ := l.allow("sso", t0) // SAML assertion consumer
		l.pend("sso", s2, t0)
		end, ok := l.allow("sso", t0)
		if !ok {
			t.Fatal("successful single sign-ons limited")
		}
		l.refund("sso", end, 2, t0)
	}
	allow("sso", t0) // a failure
	start, _ := l.allow("sso", t0)
	l.pend("sso", start, t0)
	end, _ := l.allow("sso", t0)
	l.refund("sso", end, 5, t0) // asks too much: the failure stays
	allow("sso", t0)
	allow("sso", t0)
	if allow("sso", t0) {
		t.Error("a sign-in's end gave back a failure")
	}

	// The steps of a sign-in that began in an earlier window are gone with
	// it: its end in the new window gives back only itself.
	l = newLimiter(2, time.Minute)
	s1, _ := l.allow("edge", t0)
	l.pend("edge", s1, t0)
	allow("edge", t1) // a failure of the new window
	end, _ = l.allow("edge", t1)
	l.refund("edge", end, 1, t1)
	allow("edge", t1)
	if allow("edge", t1) {
		t.Error("a step of an earlier window erased a failure")
	}
}

// Integration tests below need BASTION_TEST_DATABASE_URL (see storetest).

type fixture struct {
	svc   *Service
	iam   *iam.Store
	db    *store.DB
	clock time.Time
	slept []time.Duration
	alice iam.User
}

const alicePassword = "correct horse battery"

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db := storetest.Migrated(t)
	cfg := DefaultConfig()
	cfg.AttemptsPerMinute = 1000
	svc, err := New(t.Context(), db, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{svc: svc, iam: iam.New(db), db: db, clock: time.Date(2030, 1, 1, 8, 0, 0, 0, time.UTC)}
	svc.now = func() time.Time { return f.clock }
	svc.sleep = func(_ context.Context, d time.Duration) { f.slept = append(f.slept, d) }
	f.alice, err = f.iam.CreateMember(t.Context(), store.SystemOrgID, iam.UserCreate{Username: "alice", DisplayName: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SetPassword(t.Context(), f.alice, alicePassword); err != nil {
		t.Fatal(err)
	}
	return f
}

var client = Client{Address: "192.0.2.10", UserAgent: "test"}

func (f *fixture) login(t *testing.T, user, pw string) (string, error) {
	t.Helper()
	cookie, p, err := f.svc.Login(t.Context(), user, pw, client)
	if err == nil && (p.User.ID != f.alice.ID || p.Session.CSRFToken == "" || cookie == "") {
		t.Fatalf("login returned %+v", p)
	}
	return cookie, err
}

func TestLoginAndSession(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	cookie, err := f.login(t, "ALICE", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.svc.Authenticate(ctx, cookie)
	if err != nil || p.User.ID != f.alice.ID {
		t.Fatalf("authenticate: %+v %v", p, err)
	}
	// The database never holds the token.
	err = f.db.InSystem(ctx, func(tx pgx.Tx) error {
		var n int
		err := tx.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE encode(token_hash, 'base64') LIKE '%' || $1 || '%'", cookie[:20]).Scan(&n)
		if n != 0 {
			t.Error("token stored in clear")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "x", cookie + "A", strings.ToUpper(cookie), uuid.NewString()} {
		if _, err := f.svc.Authenticate(ctx, bad); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Authenticate(%q) = %v", bad, err)
		}
	}
	if err := f.svc.Logout(ctx, p.Session); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authenticate(ctx, cookie); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("after logout: %v", err)
	}
}

func TestLoginFailuresLookAlike(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	if _, err := f.iam.CreateUser(ctx, iam.UserCreate{Username: "bob", DisplayName: "Bob"}); err != nil { // no password
		t.Fatal(err)
	}
	carol, err := f.iam.CreateUser(ctx, iam.UserCreate{Username: "carol", DisplayName: "Carol"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.SetPassword(ctx, carol, alicePassword); err != nil {
		t.Fatal(err)
	}
	if _, err := f.iam.SetUserStatus(ctx, carol.ID, iam.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ user, pw string }{
		{"alice", "wrong password!!"}, {"nobody", alicePassword}, {"bob", alicePassword},
		{"carol", alicePassword}, {"not a username", alicePassword},
	} {
		if _, err := f.login(t, c.user, c.pw); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: %v", c.user, err)
		}
	}
}

// No number of wrong passwords locks an account (recette of 2026-12-10):
// once the wait of the last failure is over (TestBlock), the right
// password opens it, and an earlier version's lock is ignored and cleared.
func TestNoLockout(t *testing.T) {
	f := newFixture(t)
	if f.svc.cfg.FailureDelay != 500*time.Millisecond || f.svc.cfg.FailureDelayMax != 5*time.Second {
		t.Fatalf("defaults %v %v", f.svc.cfg.FailureDelay, f.svc.cfg.FailureDelayMax)
	}
	for i := range 100 {
		if _, err := f.login(t, "alice", "wrong password!!"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
		f.clock = f.clock.Add(f.svc.cfg.BlockForMax)
	}
	if _, err := f.login(t, "alice", alicePassword); err != nil {
		t.Fatalf("right password after 100 failures: %v", err)
	}
	// A lock left by an earlier version locks nothing, and the next
	// failure clears it.
	ctx := t.Context()
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE local_credentials SET failed_attempts = 30, locked_until = $2 WHERE user_id = $1",
			f.alice.ID, f.clock.Add(time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = f.login(t, "alice", "wrong password!!")
	var until *time.Time
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT locked_until FROM local_credentials WHERE user_id = $1", f.alice.ID).Scan(&until)
	}); err != nil || until != nil {
		t.Fatalf("old lock: %v, %v", until, err)
	}
	if _, err := f.login(t, "alice", alicePassword); err != nil {
		t.Fatalf("right password: %v", err)
	}
}

func TestSlowdown(t *testing.T) {
	f := newFixture(t)
	f.svc.cfg.BlockAfter = 0 // the waits alone (TestBlock)
	for range 12 {
		_, _ = f.login(t, "alice", "wrong password!!")
	}
	for i, d := range f.slept {
		if want := min(time.Duration(i+1)*f.svc.cfg.FailureDelay, f.svc.cfg.FailureDelayMax); d != want {
			t.Fatalf("failure %d waited %v, want %v", i+1, d, want)
		}
	}
	// An unknown username is slowed the same way: the delay tells nothing.
	f.slept = nil
	_, _ = f.login(t, "nobody", "wrong password!!")
	_, _ = f.login(t, "nobody", "wrong password!!")
	if len(f.slept) != 2 || f.slept[1] != 2*f.svc.cfg.FailureDelay {
		t.Fatalf("unknown user: %v", f.slept)
	}
	// A successful login ends the slowdown; so does an hour without failure.
	f.slept = nil
	if _, err := f.login(t, "alice", alicePassword); err != nil {
		t.Fatal(err)
	}
	_, _ = f.login(t, "alice", "wrong password!!")
	f.clock = f.clock.Add(slowdownForget)
	_, _ = f.login(t, "nobody", "wrong password!!")
	if len(f.slept) != 2 || f.slept[0] != f.svc.cfg.FailureDelay || f.slept[1] != f.svc.cfg.FailureDelay {
		t.Fatalf("after success or an hour: %v", f.slept)
	}
}

// From BlockAfter failures of a username on, whatever the client
// addresses, its next attempts are refused for a while, the right password
// too, without checking it (pentest of 2026-12-21, F1); the wait doubles
// with each further failure up to BlockForMax and ends by itself.
func TestBlock(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	cfg := f.svc.cfg
	if cfg.BlockAfter != 5 || cfg.BlockFor != time.Minute || cfg.BlockForMax != 15*time.Minute {
		t.Fatalf("defaults %d %v %v", cfg.BlockAfter, cfg.BlockFor, cfg.BlockForMax)
	}
	from := func(i int) Client { return Client{Address: fmt.Sprintf("198.51.100.%d", i), UserAgent: "test"} }
	for i := range cfg.BlockAfter {
		if _, _, err := f.svc.Login(ctx, "alice", "wrong password!!", from(i)); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d: %v", i+1, err)
		}
	}
	slept := len(f.slept)
	if _, _, err := f.svc.Login(ctx, "alice", alicePassword, from(99)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("right password while refused: %v", err)
	}
	if len(f.slept) != slept {
		t.Fatal("a refused attempt waited")
	}
	// The username as typed: case and spaces do not get around it.
	if _, _, err := f.svc.Login(ctx, " ALICE ", alicePassword, from(98)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("other spelling: %v", err)
	}
	// Other usernames are not held.
	if _, _, err := f.svc.Login(ctx, "bob", "wrong password!!", from(1)); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("other username: %v", err)
	}
	// Refused attempts do not lengthen the wait.
	f.clock = f.clock.Add(cfg.BlockFor - time.Second)
	_, _, err := f.svc.Login(ctx, "alice", "wrong password!!", from(2))
	var w *WaitError
	if !errors.Is(err, ErrRateLimited) || !errors.As(err, &w) || w.Wait != time.Second {
		t.Fatalf("still refused, one second left: %v %+v", err, w)
	}
	f.clock = f.clock.Add(time.Second)
	// Each further failure doubles the wait, up to BlockForMax.
	for _, want := range []time.Duration{2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute} {
		if _, _, err := f.svc.Login(ctx, "alice", "wrong password!!", from(3)); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure after the wait: %v", err)
		}
		if d, _ := f.svc.slow.blocked(passwordKey("alice"), f.clock); d != want {
			t.Fatalf("wait %v, want %v", d, want)
		}
		f.clock = f.clock.Add(want)
	}
	// However many failures, the wait stays BlockForMax (no overflow).
	for range 40 {
		_, _, _ = f.svc.Login(ctx, "alice", "wrong password!!", from(3))
		if d, _ := f.svc.slow.blocked(passwordKey("alice"), f.clock); d != cfg.BlockForMax {
			t.Fatalf("wait %v after many failures", d)
		}
		f.clock = f.clock.Add(cfg.BlockForMax)
	}
	// The right password, once the wait is over, opens and starts again.
	if _, err := f.login(t, "alice", alicePassword); err != nil {
		t.Fatalf("after the wait: %v", err)
	}
	if _, _, err := f.svc.Login(ctx, "alice", "wrong password!!", from(4)); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("after a success: %v", err)
	}
	// A password set since the last failure ends the wait.
	for range cfg.BlockAfter {
		_, _, _ = f.svc.Login(ctx, "alice", "wrong password!!", from(8))
	}
	f.clock = f.clock.Add(time.Second)
	if err := f.svc.SetPassword(ctx, f.alice, "another good password"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.Login(ctx, "alice", "another good password", from(9)); err != nil {
		t.Fatalf("after a reset: %v", err)
	}
	// An unknown username is held the same way: the refusal tells nothing.
	for range cfg.BlockAfter {
		_, _, _ = f.svc.Login(ctx, "nobody", "wrong password!!", from(5))
	}
	if _, _, err := f.svc.Login(ctx, "nobody", "x", from(6)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("unknown username: %v", err)
	}
	// 0 never refuses.
	f.svc.cfg.BlockAfter = 0
	for range 10 {
		if _, _, err := f.svc.Login(ctx, "carol", "wrong password!!", from(7)); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("BlockAfter 0: %v", err)
		}
	}
}

// A name@domain that is nobody's canonicalizes to nothing; its failures are
// still held by the name as typed, not by one shared key. Holding one such
// name must not hold a different one, which would tell, through the refusal,
// that the first names an account and the second does not.
func TestBlockUnresolvedWindowsFormByTypedName(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	from := func(i int) Client { return Client{Address: fmt.Sprintf("203.0.113.%d", i), UserAgent: "test"} }
	for range f.svc.cfg.BlockAfter {
		_, _, _ = f.svc.Login(ctx, "ghost@corp.example", "wrong password!!", from(1))
	}
	if _, _, err := f.svc.Login(ctx, "ghost@corp.example", "x", from(2)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("the same unknown name is not held: %v", err)
	}
	if _, _, err := f.svc.Login(ctx, "other@corp.example", "x", from(3)); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("a different unknown name is held (enumeration oracle): %v", err)
	}
}

func TestRateLimit(t *testing.T) {
	f := newFixture(t)
	f.svc.limiter = newLimiter(2, time.Minute)
	// Users behind one address who sign in are not held back.
	for i := range 5 {
		if _, err := f.login(t, "alice", alicePassword); err != nil {
			t.Fatalf("sign-in %d: %v", i+1, err)
		}
	}
	// Failures are.
	_, _ = f.login(t, "alice", "wrong password")
	_, _ = f.login(t, "alice", "wrong password")
	if _, err := f.login(t, "alice", alicePassword); !errors.Is(err, ErrRateLimited) {
		t.Errorf("after two failures: %v", err)
	}
}

func TestSessionLifetime(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	cookie, err := f.login(t, "alice", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	// Activity extends the idle deadline, up to the absolute lifetime.
	step := f.svc.cfg.IdleTimeout - time.Minute
	for elapsed := step; elapsed < f.svc.cfg.MaxLifetime-step; elapsed += step {
		f.clock = f.clock.Add(step)
		if _, err := f.svc.Authenticate(ctx, cookie); err != nil {
			t.Fatalf("active session expired after %v: %v", elapsed, err)
		}
	}
	f.clock = f.clock.Add(2 * step)
	if _, err := f.svc.Authenticate(ctx, cookie); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("session outlived its maximum lifetime: %v", err)
	}
	// Idle expiry.
	cookie, err = f.login(t, "alice", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(f.svc.cfg.IdleTimeout)
	if _, err := f.svc.Authenticate(ctx, cookie); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("idle session still valid: %v", err)
	}
}

func TestMinimumIdleTimeout(t *testing.T) {
	f := newFixture(t)
	f.svc.cfg.IdleTimeout = time.Minute
	cookie, err := f.login(t, "alice", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	// A request every 30 seconds keeps a 1-minute session alive.
	for i := range 10 {
		f.clock = f.clock.Add(30 * time.Second)
		if _, err := f.svc.Authenticate(t.Context(), cookie); err != nil {
			t.Fatalf("active session expired after request %d: %v", i, err)
		}
	}
	f.clock = f.clock.Add(time.Minute)
	if _, err := f.svc.Authenticate(t.Context(), cookie); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("idle session still valid: %v", err)
	}
}

// TestLoginRacingDisable covers a user disabled between the password check
// and the session insert: no session may be created, since re-enabling the
// user would otherwise revive it.
func TestLoginRacingDisable(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	_, cred, err := f.svc.lookup(ctx, "alice")
	if err != nil || cred == nil {
		t.Fatal(cred, err)
	}
	if _, err := f.iam.SetUserStatus(ctx, f.alice.ID, iam.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.openSession(ctx, f.alice, cred.changedAt, "", client, false, "local", nil, nil, "", nil); !errors.Is(err, errUserDisabled) {
		t.Fatalf("session opened for a disabled user: %v", err)
	}
	if _, err := f.iam.SetUserStatus(ctx, f.alice.ID, iam.StatusActive); err != nil {
		t.Fatal(err)
	}
	err = f.db.InSystem(ctx, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE user_id = $1", f.alice.ID).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("%d sessions exist", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRevocation(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	open := func() string {
		c, err := f.login(t, "alice", alicePassword)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// Password change revokes every session.
	c1, c2 := open(), open()
	if err := f.svc.SetPassword(ctx, f.alice, alicePassword); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{c1, c2} {
		if _, err := f.svc.Authenticate(ctx, c); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("session survived password change: %v", err)
		}
	}
	// Disabling revokes; re-enabling does not revive.
	c3 := open()
	if _, err := f.iam.SetUserStatus(ctx, f.alice.ID, iam.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if _, err := f.iam.SetUserStatus(ctx, f.alice.ID, iam.StatusActive); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authenticate(ctx, c3); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("session revived by re-enabling: %v", err)
	}
}

func TestRehashOnLogin(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	saved := current
	t.Cleanup(func() { current = saved })
	current = params{memory: 8 * 1024, time: 2, threads: 1}
	if _, err := f.login(t, "alice", alicePassword); err != nil {
		t.Fatal(err)
	}
	var stored string
	err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT password_hash FROM local_credentials WHERE user_id = $1", f.alice.ID).Scan(&stored)
	})
	if err != nil || !strings.Contains(stored, "t=2") {
		t.Errorf("hash not upgraded: %q %v", stored, err)
	}
	if _, err := f.login(t, "alice", alicePassword); err != nil {
		t.Errorf("login after upgrade: %v", err)
	}
}

func TestSetPasswordPolicy(t *testing.T) {
	f := newFixture(t)
	if err := f.svc.SetPassword(context.Background(), f.alice, "short"); !errors.Is(err, ErrPasswordTooShort) {
		t.Errorf("got %v", err)
	}
}

type testRefusal struct{ reason string }

func (r testRefusal) Error() string         { return "refused: " + r.reason }
func (r testRefusal) RefusalReason() string { return r.reason }

// A user a directory owns proves their password to it, never to a local
// hash; the others keep their local password.
func TestLoginThroughDirectory(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	bob, err := f.iam.CreateMember(ctx, store.SystemOrgID, iam.UserCreate{Username: "bob", DisplayName: "Bob"})
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	f.svc.External = func(_ context.Context, user uuid.UUID, password string) (bool, error) {
		if user != f.alice.ID {
			return false, nil
		}
		asked = append(asked, password)
		if password == "directory password" {
			return true, nil
		}
		return true, testRefusal{"wrong_password"}
	}
	// alice still has a local password: it no longer opens anything.
	if _, err := f.login(t, "alice", alicePassword); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("local password of a directory user: %v", err)
	}
	cookie, err := f.login(t, "alice", "directory password")
	if err != nil || cookie == "" {
		t.Fatalf("directory password: %v", err)
	}
	if len(asked) != 2 {
		t.Errorf("the directory was asked %d times", len(asked))
	}
	// A refusal is audited with its reason and method, and counts nothing
	// locally: the directory keeps its own lockout.
	var reason, method string
	var failed int
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT failed_attempts FROM local_credentials WHERE user_id = $1`, f.alice.ID).Scan(&failed); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT e->'data'->>'reason', e->'data'->>'method'
			FROM (SELECT convert_from(envelope, 'UTF8')::jsonb AS e, seq FROM audit_events WHERE org_id = $1 AND schema = $2) x
			ORDER BY seq DESC LIMIT 1`, store.SystemOrgID, audit.LoginFailed).Scan(&reason, &method)
	}); err != nil {
		t.Fatal(err)
	}
	if reason != "wrong_password" || method != "ldap" || failed != 0 {
		t.Errorf("refusal audited as %q/%q, local failures %d", reason, method, failed)
	}
	// A user no directory owns is unchanged.
	if err := f.svc.SetPassword(ctx, bob, "bob's long password"); err != nil {
		t.Fatal(err)
	}
	if _, p, err := f.svc.Login(ctx, "bob", "bob's long password", client); err != nil || p.User.ID != bob.ID {
		t.Errorf("local user: %v", err)
	}
	// The directory failing (not refusing) is the control plane's error.
	f.svc.External = func(context.Context, uuid.UUID, string) (bool, error) { return true, errors.New("database down") }
	if _, err := f.login(t, "alice", "directory password"); err == nil || errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("internal failure: %v", err)
	}
}

// A directory user has no local credential: wrong second-factor codes are
// counted in external_lockouts and slowed down, but never lock them out.
func TestDirectoryUserSecondFactorNoLockout(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	dan, err := f.iam.CreateMember(ctx, store.SystemOrgID, iam.UserCreate{Username: "dan", DisplayName: "Dan"})
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	f.svc.External = func(_ context.Context, user uuid.UUID, _ string) (bool, error) {
		if user != dan.ID {
			return false, nil
		}
		asked++
		return true, nil
	}
	_, p, err := f.svc.Login(ctx, "dan", "directory password", client)
	if err != nil {
		t.Fatal(err)
	}
	f.slept = nil
	for range 40 {
		if err := f.svc.SecondFactorFailed(ctx, p, client); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.slept) != 40 || f.slept[39] != f.svc.cfg.FailureDelayMax {
		t.Fatalf("code delays %v", f.slept)
	}
	var n int
	if err := f.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT failed_attempts FROM external_lockouts WHERE user_id = $1", dan.ID).Scan(&n)
	}); err != nil || n != 40 {
		t.Fatalf("counted %d, %v", n, err)
	}
	asked = 0
	if _, _, err := f.svc.Login(ctx, "dan", "directory password", client); err != nil || asked != 1 {
		t.Fatalf("after 40 wrong codes: %v (asked %d)", err, asked)
	}
}

// While RADIUS is the second factor, every password sign-in asks for a
// code, with or without an authenticator app (ADR-0102).
func TestRemoteFactorAsksForACode(t *testing.T) {
	f := newFixture(t)
	_, p, err := f.svc.Login(t.Context(), "alice", alicePassword, client)
	if err != nil || p.MFA != MFAComplete {
		t.Fatalf("without RADIUS: %q, %v", p.MFA, err)
	}
	on := true
	f.svc.RemoteFactor = func(context.Context) (bool, error) { return on, nil }
	if _, p, err = f.svc.Login(t.Context(), "alice", alicePassword, client); err != nil || p.MFA != MFAVerify {
		t.Fatalf("with RADIUS: %q, %v", p.MFA, err)
	}
	on = false
	if _, p, err = f.svc.Login(t.Context(), "alice", alicePassword, client); err != nil || p.MFA != MFAComplete {
		t.Fatalf("RADIUS closed: %q, %v", p.MFA, err)
	}
}

// A client that is being held back cannot have its own counter dropped by
// spraying other addresses: windows at the limit outlive the eviction, and
// the table stays bounded.
func TestLimiterEvictionKeepsLimitedClients(t *testing.T) {
	l := newLimiter(2, time.Minute)
	now := time.Unix(0, 0)
	for range 3 {
		l.allow("attacker", now)
	}
	if _, ok := l.allow("attacker", now); ok {
		t.Fatal("attacker not limited")
	}
	for i := range 150_000 {
		l.allow(fmt.Sprintf("spray-%d", i), now.Add(time.Second+time.Duration(i)*time.Microsecond))
		if len(l.counts) > maxKeys {
			t.Fatalf("%d keys", len(l.counts))
		}
	}
	if _, ok := l.allow("attacker", now.Add(30*time.Second)); ok {
		t.Error("a spray of addresses reset a limited client")
	}
	// The attacker's window ends with its period, as any other.
	if _, ok := l.allow("attacker", now.Add(time.Minute)); !ok {
		t.Error("limited past the window")
	}
}

// saturatedLimiter returns a limiter whose table is full of windows at the
// limit, charged at now: nothing can be evicted.
func saturatedLimiter(limit int, now time.Time) *limiter {
	l := newLimiter(limit, time.Minute)
	for i := range maxKeys {
		k := fmt.Sprintf("limited-%d", i)
		for range limit + 1 {
			l.allow(k, now)
		}
	}
	return l
}

// A table full of windows at the limit has no room, and no limited client
// is forgotten; a new address is still let in, counted with its network
// and never refunded, instead of every new client being locked out.
func TestLimiterSaturatedStillAllowsNewClients(t *testing.T) {
	now := time.Unix(0, 0)
	l := saturatedLimiter(1, now)
	later := now.Add(time.Second)
	for _, key := range []string{"203.0.113.7", "2001:db8:1:2::/64", "not an address"} {
		charged, ok := l.allow(key, later)
		if !ok || !charged.IsZero() || len(l.counts) != maxKeys || l.counts[key] != nil {
			t.Errorf("%s: ok=%v charged=%v keys=%d", key, ok, charged, len(l.counts))
		}
		l.refund(key, charged, 1, later)
	}
	if n := l.coarse["203.0.113.0/24"].n; n != 1 {
		t.Errorf("the refund of an attempt counted by network gave it back: %d", n)
	}
	if _, ok := l.allow("limited-0", now.Add(2*time.Second)); ok {
		t.Error("a limited client was forgotten")
	}
	if _, ok := l.allow("newcomer", now.Add(time.Minute)); !ok || len(l.counts) != 1 {
		t.Errorf("after the windows expired: ok=%v keys=%d", ok, len(l.counts))
	}
}

// While the table is saturated, addresses sprayed from one network share
// its limit; another network is not held back, and the limit ends with
// its window.
func TestLimiterSaturatedLimitsANetwork(t *testing.T) {
	now := time.Unix(0, 0)
	l := saturatedLimiter(2, now)
	later := now.Add(time.Second)
	for i := range 2 * coarseFactor {
		if _, ok := l.allow(fmt.Sprintf("198.51.100.%d", i), later); !ok {
			t.Fatalf("attempt %d of the network refused", i+1)
		}
	}
	if _, ok := l.allow("198.51.100.200", later); ok {
		t.Error("a sprayed network is not limited")
	}
	if _, ok := l.allow("198.51.101.1", later); !ok {
		t.Error("another network is held back")
	}
	for i := range 2 * coarseFactor {
		if _, ok := l.allow(fmt.Sprintf("2001:db8:1:%x::/64", i), later); !ok {
			t.Fatalf("attempt %d of the IPv6 network refused", i+1)
		}
	}
	if _, ok := l.allow("2001:db8:1:ffff::/64", later); ok {
		t.Error("a sprayed IPv6 /48 is not limited")
	}
	l.counts = map[string]*window{} // room again: the table decides
	if _, ok := l.allow("198.51.100.200", later); !ok {
		t.Error("a new address is refused although the table has room")
	}
}

// When the networks' table is full too, new clients share one generous
// limit: sign-ins proceed, guessing stays bounded, memory too.
func TestLimiterSaturatedGlobalLimit(t *testing.T) {
	now := time.Unix(0, 0)
	l := saturatedLimiter(1, now)
	later := now.Add(time.Second)
	for i := range maxCoarseKeys {
		l.allow(fmt.Sprintf("10.%d.%d.1", i/256, i%256), later)
	}
	for i := range globalFactor {
		if _, ok := l.allow(fmt.Sprintf("192.0.%d.1", i%256), later); !ok {
			t.Fatalf("attempt %d under the shared limit refused", i+1)
		}
	}
	if _, ok := l.allow("192.0.2.1", later); ok {
		t.Error("the shared limit does not hold")
	}
	if len(l.coarse) != maxCoarseKeys {
		t.Errorf("%d networks", len(l.coarse))
	}
	if _, ok := l.allow("10.0.0.9", later); !ok {
		t.Error("a network in the table is held by the shared limit")
	}
	// Every counter ends with its window.
	if _, ok := l.allow("192.0.2.1", later.Add(time.Minute)); !ok {
		t.Error("limited past the window")
	}
}

// From CodeBlockAfter wrong codes of a user on, whatever the addresses and the
// sessions, the next ones are refused for a while, checked neither one by
// one nor sent at once (2026-12-22).
func TestSecondFactorBlock(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	f.svc.RemoteFactor = func(context.Context) (bool, error) { return true, nil }
	partial := func(name string) Principal {
		t.Helper()
		_, p, err := f.svc.Login(ctx, "alice", alicePassword, client)
		if err != nil || p.MFA != MFAVerify {
			t.Fatalf("%s: %q, %v", name, p.MFA, err)
		}
		return p
	}
	from := func(i int) Client { return Client{Address: fmt.Sprintf("198.51.100.%d", i), UserAgent: "test"} }
	p, cfg := partial("first"), f.svc.cfg
	if cfg.CodeBlockAfter != 15 || cfg.CodeBlockFor != 10*time.Minute {
		t.Fatalf("defaults %d %v", cfg.CodeBlockAfter, cfg.CodeBlockFor)
	}
	// All at once: no more than CodeBlockAfter are checked.
	var release []func()
	for i := range 40 {
		if r, err := f.svc.BeginCode(p, from(i)); err == nil {
			release = append(release, r)
		} else if !errors.Is(err, ErrRateLimited) {
			t.Fatal(err)
		}
	}
	if len(release) != cfg.CodeBlockAfter {
		t.Fatalf("%d codes checked at once, want %d", len(release), cfg.CodeBlockAfter)
	}
	for i, r := range release {
		if err := f.svc.SecondFactorFailed(ctx, p, from(i)); err != nil {
			t.Fatal(err)
		}
		r()
	}
	// Another session, opened with the password, waits too; others do not.
	p = partial("second")
	_, err := f.svc.BeginCode(p, from(99))
	var w *WaitError
	if !errors.As(err, &w) || w.Wait != cfg.CodeBlockFor {
		t.Fatalf("after %d wrong codes: %v %+v", cfg.CodeBlockAfter, err, w)
	}
	other := p
	other.User.ID = uuid.New()
	if r, err := f.svc.BeginCode(other, client); err != nil {
		t.Fatalf("another user: %v", err)
	} else {
		r()
	}
	// Then one at a time, each wrong one starting the wait again.
	for range 3 {
		f.clock = f.clock.Add(w.Wait)
		r, err := f.svc.BeginCode(p, client)
		if err != nil {
			t.Fatalf("after the wait: %v", err)
		}
		if _, err := f.svc.BeginCode(p, client); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("two at once after the wait: %v", err)
		}
		if err := f.svc.SecondFactorFailed(ctx, p, client); err != nil {
			t.Fatal(err)
		}
		r()
		if _, err := f.svc.BeginCode(p, client); !errors.As(err, &w) || w.Wait != cfg.CodeBlockFor {
			t.Fatalf("wait %v (%v), want %v", w.Wait, err, cfg.CodeBlockFor)
		}
	}
	// The right code, once the wait is over, starts again.
	f.clock = f.clock.Add(w.Wait)
	p = partial("last")
	r, err := f.svc.BeginCode(p, client)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.CompleteMFA(ctx, p, client, FactorTOTP, func(context.Context, pgx.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	r()
	if len(f.svc.codes.m) != 0 {
		t.Fatalf("kept after the right code: %+v", f.svc.codes.m)
	}
	// Turned off.
	f.svc.cfg.CodeBlockAfter = 0
	for range 20 {
		r, err := f.svc.BeginCode(p, client)
		if err != nil {
			t.Fatalf("turned off: %v", err)
		}
		if err := f.svc.SecondFactorFailed(ctx, p, client); err != nil {
			t.Fatal(err)
		}
		r()
	}
}

// Wrong codes never lock the account (recette of 2026-12-10), but each
// one waits longer, and the count is kept by user (C2 of 2026-12-10): a
// new session opened with the password goes on where the last one was.
// The right code ends it.
func TestSecondFactorSlowdown(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	// A code is asked at every sign-in (RADIUS, ADR-0102).
	f.svc.RemoteFactor = func(context.Context) (bool, error) { return true, nil }
	_, p, err := f.svc.Login(ctx, "alice", alicePassword, client)
	if err != nil || p.MFA != MFAVerify {
		t.Fatalf("%q, %v", p.MFA, err)
	}
	f.slept = nil
	for range 3 {
		if err := f.svc.SecondFactorFailed(ctx, p, client); err != nil {
			t.Fatal(err)
		}
	}
	_, p, err = f.svc.Login(ctx, "alice", alicePassword, client)
	if err != nil || p.MFA != MFAVerify {
		t.Fatalf("after 3 wrong codes: %q, %v", p.MFA, err)
	}
	if err := f.svc.SecondFactorFailed(ctx, p, client); err != nil {
		t.Fatal(err)
	}
	if len(f.slept) != 4 || f.slept[3] != 4*f.svc.cfg.FailureDelay {
		t.Fatalf("code delays %v", f.slept)
	}
	// The password's own count is apart: the logins above were right.
	if f.svc.slow.fail(passwordKey("alice"), f.clock, time.Second, time.Hour) != time.Second {
		t.Fatal("a wrong code counted against the password")
	}
}
