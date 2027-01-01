// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
)

func toFiletime(t time.Time) string {
	return strconv.FormatInt(t.UnixNano()/100+filetimeEpoch, 10)
}

func TestADState(t *testing.T) {
	at := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		attrs           map[string][]string
		refusal         string
		locked, expired bool
	}{
		"plain":            {attrs: map[string][]string{"userAccountControl": {"512"}, "accountExpires": {"9223372036854775807"}}},
		"never expires":    {attrs: map[string][]string{"userAccountControl": {"512"}, "accountExpires": {"0"}}},
		"disabled":         {attrs: map[string][]string{"userAccountControl": {"514"}}, refusal: RefusedAccount},
		"expired":          {attrs: map[string][]string{"userAccountControl": {"512"}, "accountExpires": {toFiletime(at.Add(-time.Second))}}, refusal: RefusedExpired},
		"expires now":      {attrs: map[string][]string{"accountExpires": {toFiletime(at)}}, refusal: RefusedExpired},
		"expires later":    {attrs: map[string][]string{"accountExpires": {toFiletime(at.Add(time.Second))}}},
		"disabled first":   {attrs: map[string][]string{"userAccountControl": {"514"}, "accountExpires": {toFiletime(at.Add(-time.Hour))}}, refusal: RefusedAccount},
		"locked":           {attrs: map[string][]string{"msDS-User-Account-Control-Computed": {"16"}}, locked: true},
		"password expired": {attrs: map[string][]string{"msDS-User-Account-Control-Computed": {"8388608"}}, expired: true},
		"other case":       {attrs: map[string][]string{"useraccountcontrol": {"514"}}, refusal: RefusedAccount},
		"garbage":          {attrs: map[string][]string{"userAccountControl": {"x"}, "accountExpires": {"y"}}},
	} {
		t.Run(name, func(t *testing.T) {
			var u Entry
			adState(&u, ldap.NewEntry("cn=u", c.attrs), at)
			if u.Disabled != (c.refusal != "") || u.Refusal != c.refusal || u.Locked != c.locked || u.PasswordExpired != c.expired {
				t.Errorf("state = %+v", u)
			}
		})
	}
}

func TestBindRefusal(t *testing.T) {
	msg := func(data string) error {
		return ldap.NewError(ldap.LDAPResultInvalidCredentials,
			fmt.Errorf("80090308: LdapErr: DSID-0C09050F, comment: AcceptSecurityContext error, data %s, v4f7c", data))
	}
	for data, want := range map[string]string{
		"52e": RefusedPassword, "530": RefusedRestricted, "531": RefusedRestricted, "532": RefusedPasswordExpired,
		"533": RefusedAccount, "701": RefusedExpired, "773": RefusedPasswordExpired, "775": RefusedLocked, "999": RefusedPassword,
	} {
		if got := bindRefusal(FlavorActiveDirectory, msg(data)); got != want {
			t.Errorf("data %s = %s, want %s", data, got, want)
		}
	}
	if got := bindRefusal(FlavorOpenLDAP, msg("775")); got != RefusedPassword {
		t.Errorf("another directory: %s", got)
	}
	if got := bindRefusal(FlavorActiveDirectory, errors.New("no reason")); got != RefusedPassword {
		t.Errorf("without a reason: %s", got)
	}
}

func TestLockoutNear(t *testing.T) {
	at := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		threshold, bad int64
		ago            time.Duration
		want           bool
	}{
		{5, 2, time.Minute, false}, {5, 3, time.Minute, true}, {5, 4, time.Minute, true},
		{5, 3, 15 * time.Minute, false}, // forgotten by the domain
		{3, 1, 0, false}, {3, 2, 0, true},
		{2, 1, 0, true}, {2, 0, 0, false},
		{1, 0, 0, false}, // nothing can be kept back
		{0, 50, 0, false},
	} {
		l := lockout{threshold: c.threshold, window: 15 * time.Minute}
		if got := l.near(Entry{badPasswords: c.bad, badPasswordAt: at.Add(-c.ago)}, at); got != c.want {
			t.Errorf("threshold %d, %d failures %s ago: %v", c.threshold, c.bad, c.ago, got)
		}
	}
}

func TestTurns(t *testing.T) {
	var turns turns
	user := uuid.New()
	done, err := turns.take(t.Context(), user)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := turns.take(ctx, user); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second attempt at once: %v", err)
	}
	other, err := turns.take(t.Context(), uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	other()
	done()
	if done, err = turns.take(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	done()
	if len(turns.m) != 0 {
		t.Errorf("%d turns kept", len(turns.m))
	}
}
