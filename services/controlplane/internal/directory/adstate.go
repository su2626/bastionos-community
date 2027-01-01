// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"math"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
)

// What Active Directory says of an account beside "disabled": it expired,
// it is locked, its password has to be changed (ADR-0030, amended
// 2026-12-30).

// Bits of userAccountControl and of msDS-User-Account-Control-Computed.
const (
	uacDisabled        = 0x2
	uacLocked          = 0x10
	uacPasswordExpired = 0x800000
)

// Attributes read of an Active Directory user. The computed ones are asked
// for one user at a time: the server works them out for each entry.
var (
	adStateAttributes = []string{"userAccountControl", "accountExpires"}
	adLoginAttributes = []string{"userAccountControl", "accountExpires", "msDS-User-Account-Control-Computed", "badPwdCount", "badPasswordTime"}
)

// filetimeEpoch is the Windows epoch (1601-01-01) in 100 ns units before
// the Unix one.
const filetimeEpoch = 116444736000000000

// filetime reads a date Active Directory stores as 100 ns units since
// 1601. 0 and the largest value mean "never": it then reports false.
func filetime(s string) (time.Time, bool) {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 || v == math.MaxInt64 {
		return time.Time{}, false
	}
	v -= filetimeEpoch
	return time.Unix(v/1e7, v%1e7*100).UTC(), true
}

func integer(e *ldap.Entry, attr string) int64 {
	v, err := strconv.ParseInt(e.GetEqualFoldAttributeValue(attr), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// adState fills what Active Directory says of the account.
func adState(u *Entry, e *ldap.Entry, now time.Time) {
	if integer(e, "userAccountControl")&uacDisabled != 0 {
		u.Disabled, u.Refusal = true, RefusedAccount
	} else if at, ok := filetime(e.GetEqualFoldAttributeValue("accountExpires")); ok && !now.Before(at) {
		// The directory refuses the password of an expired account by
		// itself, but nothing else that stands for it (an SSH key, a
		// session, an API token): it is disabled here like there.
		u.Disabled, u.Refusal = true, RefusedExpired
	}
	computed := integer(e, "msDS-User-Account-Control-Computed")
	u.Locked = computed&uacLocked != 0
	u.PasswordExpired = computed&uacPasswordExpired != 0
	u.badPasswords = integer(e, "badPwdCount")
	u.badPasswordAt, _ = filetime(e.GetEqualFoldAttributeValue("badPasswordTime"))
}

// bindData is the reason Active Directory gives, in hexadecimal, in the
// message of a refused bind: "… AcceptSecurityContext error, data 775, …".
var bindData = regexp.MustCompile(`\bdata ([0-9a-fA-F]{1,8})\b`)

// bindRefusal is the reason of a bind refused with invalidCredentials.
func bindRefusal(flavor string, err error) string {
	if flavor != FlavorActiveDirectory {
		return RefusedPassword
	}
	m := bindData.FindStringSubmatch(err.Error())
	if m == nil {
		return RefusedPassword
	}
	switch m[1] {
	case "530", "531": // logon hours, workstations
		return RefusedRestricted
	case "532", "773": // expired, to change at next logon
		return RefusedPasswordExpired
	case "533":
		return RefusedAccount
	case "701":
		return RefusedExpired
	case "775":
		return RefusedLocked
	}
	return RefusedPassword
}

// lockout is the account lockout policy of the domain.
type lockout struct {
	threshold int64         // 0: accounts are never locked
	window    time.Duration // after which failures are forgotten
}

// near reports whether a password of u must not be sent to the directory
// for now. A wrong password sent through BastionOS counts in the
// domain: without this, anyone who can reach the sign-in page could lock
// somebody else's Windows account. The last attempts before the lock are
// therefore never used from here: two, or one when the domain allows fewer
// than five.
func (l lockout) near(u Entry, now time.Time) bool {
	reserve := int64(1)
	if l.threshold >= 5 {
		reserve = 2
	}
	if l.threshold <= reserve || u.badPasswords < l.threshold-reserve || u.badPasswordAt.IsZero() {
		return false
	}
	return now.Before(u.badPasswordAt.Add(l.window))
}

// lockoutPolicy reads the domain's lockout policy. A fine-grained policy
// (password settings object) is not readable by an ordinary account, so it
// is not seen.
func (s *ldapSource) lockoutPolicy(ctx context.Context) (lockout, error) {
	defer s.watch(ctx)()
	read := func(base string, attrs ...string) (*ldap.Entry, error) {
		res, err := s.conn.Search(ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1,
			int(loginTimeout.Seconds()), false, "(objectClass=*)", attrs, nil))
		if err != nil {
			return nil, describe("search", err)
		}
		if len(res.Entries) != 1 {
			return nil, errNotFound
		}
		return res.Entries[0], nil
	}
	root, err := read("", "defaultNamingContext")
	if err != nil {
		return lockout{}, err
	}
	domain, err := read(root.GetEqualFoldAttributeValue("defaultNamingContext"), "lockoutThreshold", "lockOutObservationWindow")
	if err != nil {
		return lockout{}, err
	}
	// The window is a negative number of 100 ns units.
	w := -integer(domain, "lockOutObservationWindow")
	if w < 0 || w > math.MaxInt64/100 {
		w = 0
	}
	return lockout{threshold: integer(domain, "lockoutThreshold"), window: time.Duration(w) * 100}, nil
}

// turns lets one password of a user at a time be checked: attempts sent
// together would all read the same failure count and pass it.
type turns struct {
	mu sync.Mutex
	m  map[uuid.UUID]*turn
}

type turn struct {
	free    chan struct{}
	waiting int
}

// take waits for user's turn, or for ctx to end. The returned function
// gives it back.
func (t *turns) take(ctx context.Context, user uuid.UUID) (func(), error) {
	t.mu.Lock()
	if t.m == nil {
		t.m = map[uuid.UUID]*turn{}
	}
	u := t.m[user]
	if u == nil {
		u = &turn{free: make(chan struct{}, 1)}
		t.m[user] = u
	}
	u.waiting++
	t.mu.Unlock()
	leave := func() {
		t.mu.Lock()
		if u.waiting--; u.waiting == 0 {
			delete(t.m, user)
		}
		t.mu.Unlock()
	}
	select {
	case u.free <- struct{}{}:
		return func() { <-u.free; leave() }, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}
