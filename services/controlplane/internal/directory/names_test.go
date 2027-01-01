// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// The names Windows takes sign in the same user, and only within the
// directory that holds them.
func TestWindowsNames(t *testing.T) {
	s, org, id := newFakeDirectory(t)
	ctx := t.Context()
	ids := iam.New(s.db)
	tag := uuid.NewString()[:6]
	domain, netbios := "corp"+tag+".test", "corp"+tag
	snap := Snapshot{DNSDomain: domain, NetBIOS: netbios, Users: []Entry{
		{ExternalID: "1", DN: "cn=1", Username: "Hélène" + tag, Principal: "Helene.Martin@" + domain},
		{ExternalID: "2", DN: "cn=2", Username: "bob" + tag}, // no userPrincipalName
	}}
	s.Dial = func(context.Context, Directory, string) (Source, error) {
		return funcSource(func(context.Context) (Snapshot, error) { return snap, nil }), nil
	}
	sync := func() Run {
		t.Helper()
		run, err := s.Sync(ctx, org, id, Options{})
		if err != nil || run.Status != RunOK {
			t.Fatalf("sync = %+v %v", run, err)
		}
		return run
	}
	if run := sync(); run.Counts.Created != 2 || len(run.Conflicts) != 0 {
		t.Fatalf("run = %+v", run)
	}
	// A local user of the same short name as nobody in the directory.
	if _, err := ids.CreateMember(ctx, org, iam.UserCreate{Username: "local" + tag, DisplayName: "Local"}); err != nil {
		t.Fatal(err)
	}
	check := func(want string, typed ...string) {
		t.Helper()
		for _, name := range typed {
			u, err := ids.GetUserByUsername(ctx, name)
			if got := u.Username; got != want || (want == "") != errors.Is(err, iam.ErrNotFound) {
				t.Errorf("%q signs in %q (%v), want %q", name, got, err, want)
			}
		}
	}
	check("helene"+tag, "hélène"+tag, "HELENE"+tag, "helene.martin@"+domain, "Hélène.Martin@"+strings.ToUpper(domain),
		"helene"+tag+"@"+domain, strings.ToUpper(netbios)+`\Hélène`+tag, domain+`\helene`+tag)
	check("bob"+tag, "bob"+tag+"@"+domain, netbios+`\bob`+tag)
	check("", "bob"+tag+"@other.test", `other\bob`+tag, "local"+tag+"@"+domain, netbios+`\local`+tag,
		`\bob`+tag, netbios+`\`, "@"+domain, "bob"+tag+"@", "helene.martin", `a\b\c`)

	// A username written that way here comes first.
	exact := "bob" + tag + "@" + domain
	if _, err := ids.CreateMember(ctx, org, iam.UserCreate{Username: exact, DisplayName: "Exact"}); err != nil {
		t.Fatal(err)
	}
	check(exact, exact)

	// A principal name two directories give is nobody's.
	s.testLink(t, org, id, "local"+tag, "helene.martin@"+domain)
	check("", "helene.martin@"+domain)
}

// testLink links a local user with a principal name.
func (s *Store) testLink(t *testing.T, org, dir uuid.UUID, username, principal string) {
	t.Helper()
	u, err := iam.New(s.db).GetUserByUsername(t.Context(), username)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.InOrg(t.Context(), org, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO directory_users (org_id, directory_id, external_id, user_id, dn, principal_name)
			VALUES ($1, $2, $3, $4, 'cn=x', $5)`, org, dir, uuid.NewString(), u.ID, principal)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSyncRenames(t *testing.T) {
	s, org, id := newFakeDirectory(t)
	ctx := t.Context()
	ids := iam.New(s.db)
	tag := uuid.NewString()[:6]
	users := []Entry{{ExternalID: "a", DN: "cn=a", Username: "anne" + tag}, {ExternalID: "b", DN: "cn=b", Username: "bea" + tag}}
	s.Dial = func(context.Context, Directory, string) (Source, error) {
		return funcSource(func(context.Context) (Snapshot, error) { return Snapshot{Users: users}, nil }), nil
	}
	sync := func() []string {
		t.Helper()
		run, err := s.Sync(ctx, org, id, Options{})
		if err != nil || run.Status != RunOK {
			t.Fatalf("sync = %+v %v", run, err)
		}
		var codes []string
		for _, c := range run.Conflicts {
			codes = append(codes, c.Code)
		}
		return codes
	}
	sync()
	anne, err := ids.GetUserByUsername(ctx, "anne"+tag)
	if err != nil {
		t.Fatal(err)
	}
	is := func(name string, want uuid.UUID) {
		t.Helper()
		if u, err := ids.GetUserByUsername(ctx, name+tag); u.ID != want {
			t.Errorf("%s is %s (%v), want %s", name, u.ID, err, want)
		}
	}
	users[0].Username = "anne.martin" + tag
	if c := sync(); c != nil {
		t.Errorf("conflicts %v", c)
	}
	is("anne.martin", anne.ID)
	is("anne", uuid.Nil)
	// To a name taken here: kept, and reported.
	users[0].Username = "bea" + tag
	users[1].Username = "beatrice" + tag
	if c := sync(); !slices.Equal(c, []string{ConflictUsernameChanged}) {
		t.Errorf("conflicts %v", c)
	}
	is("anne.martin", anne.ID)
	// The name is free since that run: taken now.
	if c := sync(); c != nil {
		t.Errorf("conflicts %v", c)
	}
	is("bea", anne.ID)
}

func TestBindAccountForms(t *testing.T) {
	base := Directory{Name: "d", URL: "ldaps://dc.corp.test", UserBaseDN: "dc=corp", GroupBaseDN: "dc=corp", UserFilter: "(a=b)", GroupFilter: "(a=b)",
		IDAttribute: "a", UsernameAttribute: "a", DisplayNameAttribute: "a", EmailAttribute: "a", GroupNameAttribute: "a", MemberAttribute: "a", Status: iam.StatusActive}
	for account, ad := range map[string]bool{
		"svc@corp.test": true, `CORP\svc`: true, `CORP\svc bastion`: true,
		"svc": false, `CORP\`: false, `\svc`: false, "svc@": false, "a@b@c": false, `A\B\c`: false,
	} {
		for flavor, want := range map[string]bool{FlavorActiveDirectory: ad, FlavorOpenLDAP: false} {
			d := base
			d.Flavor, d.BindDN = flavor, account
			if err := d.validate(); (err == nil) != want {
				t.Errorf("%s %q: %v", flavor, account, err)
			}
		}
	}
	d := base
	d.Flavor, d.BindDN = FlavorActiveDirectory, "cn=svc,dc=corp"
	if err := d.validate(); err != nil {
		t.Errorf("DN: %v", err)
	}
	d.UserBaseDN = "svc@corp.test"
	if d.validate() == nil {
		t.Error("a base DN that is none was accepted")
	}
}

func TestHosts(t *testing.T) {
	h, err := ParseHosts([]string{"DC1.corp.test=192.0.2.10", " dc2.corp.test = 2001:db8::1 "})
	if err != nil || h["dc1.corp.test"] != netip.MustParseAddr("192.0.2.10") {
		t.Fatalf("hosts = %v %v", h, err)
	}
	d := Directory{hosts: h}
	for in, want := range map[string]string{
		"ldaps://dc1.corp.test":     "ldaps://192.0.2.10",
		"ldaps://Dc1.Corp.Test:636": "ldaps://192.0.2.10:636",
		"ldap://dc2.corp.test":      "ldap://[2001:db8::1]",
		"ldap://dc2.corp.test:389":  "ldap://[2001:db8::1]:389",
		"ldaps://dc3.corp.test":     "ldaps://dc3.corp.test",
	} {
		if got := d.dialURL(in); got != want {
			t.Errorf("dialURL(%s) = %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"dc1", "=192.0.2.1", "dc1=host", "a b=192.0.2.1"} {
		if _, err := ParseHosts([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ParseHosts([]string{"a=192.0.2.1", "A=192.0.2.2"}); err == nil {
		t.Error("a name given twice was accepted")
	}
}

// The certificate is checked against the name, not against the address the
// name was given.
func TestIntegrationHosts(t *testing.T) {
	e := ldapTestEnv(t)
	d := Directory{Flavor: FlavorOpenLDAP, URL: e.url, CAPEM: readFile(t, e.ca), BindDN: e.adminDN,
		hosts: Hosts{"localhost": netip.MustParseAddr("127.0.0.1"), "dc.invalid": netip.MustParseAddr("127.0.0.1")}}
	src, err := DialLDAP(t.Context(), d, e.adminPW)
	if err != nil {
		t.Fatal(err)
	}
	_ = src.Close()
	d.URL = strings.Replace(e.url, "localhost", "dc.invalid", 1)
	if _, err := DialLDAP(t.Context(), d, e.adminPW); err == nil || !strings.HasPrefix(err.Error(), "TLS_FAILED") {
		t.Errorf("a name the certificate does not carry: %v", err)
	}
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A name@domain or DOMAIN\name is resolved across organizations, so a
// directory in one organization must never shadow another's sign-in. Either
// side of the name can be forged (the attacker controls its own
// dns_domain/netbios and userPrincipalName): a name claimed by two
// organizations is nobody's, in both directions. A principal in a domain that
// no other organization owns still resolves, so an alternative UPN suffix
// keeps working (ADR-0030).
func TestCrossOrgShadowing(t *testing.T) {
	s, orgA, dirA := newFakeDirectory(t)
	ctx := t.Context()
	ids := iam.New(s.db)
	tag := strings.ReplaceAll(uuid.NewString()[:6], "-", "")
	corp := "corp" + tag + ".test"
	shared := "shared" + tag + ".test" // A uses it for mail/UPN; the attacker declares it

	// The attacker's organization, whose directory DECLARES the victim's mail
	// and UPN domain (shared) and registers the victim's UPN (in corp).
	attackerOrg, err := ids.CreateOrganization(ctx, "evil-"+tag, "Evil "+tag)
	if err != nil {
		t.Fatal(err)
	}
	dirB, err := s.Create(ctx, attackerOrg.ID, FlavorOpenLDAP, Config{
		Name: ptr("Evil"), URL: ptr("ldaps://evil.invalid"), BindDN: ptr("cn=a"), UserBaseDN: ptr("dc=x"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetBindSecret(ctx, attackerOrg.ID, dirB.ID, "pw"); err != nil {
		t.Fatal(err)
	}
	orgB := attackerOrg.ID

	snapA := Snapshot{DNSDomain: corp, NetBIOS: "corp" + tag, Users: []Entry{
		{ExternalID: "a1", DN: "cn=a1", Username: "alice" + tag},                                                      // short name only
		{ExternalID: "a2", DN: "cn=a2", Username: "davereal" + tag, Principal: "dave" + tag + "@" + shared},           // UPN with an alt suffix (shared)
		{ExternalID: "a3", DN: "cn=a3", Username: "mail" + tag + "@" + shared},                                        // username_attribute = mail (shared)
		{ExternalID: "a4", DN: "cn=a4", Username: "frank" + tag, Principal: "frank" + tag + "@quiet" + tag + ".test"}, // alt suffix nobody else owns
		{ExternalID: "a5", DN: "cn=a5", Username: "dup" + tag + "@" + corp},                                           // a literal username equal to another user's UPN
		{ExternalID: "a6", DN: "cn=a6", Username: "dupy" + tag, Principal: "dup" + tag + "@" + corp},                  // same string as a UPN, in the same org
	}}
	snapB := Snapshot{DNSDomain: shared, NetBIOS: "shared" + tag, Users: []Entry{
		{ExternalID: "b1", DN: "cn=b1", Username: "attacker" + tag, Principal: "alice" + tag + "@" + corp}, // claims A's alice's UPN in A's domain
		{ExternalID: "b2", DN: "cn=b2", Username: "dave" + tag},                                            // short name = A's UPN user-part
		{ExternalID: "b3", DN: "cn=b3", Username: "mail" + tag},                                            // short name = A's mail user-part
		{ExternalID: "b4", DN: "cn=b4", Username: "zoe" + tag},                                             // the attacker's own, uncontested
	}}
	s.Dial = func(_ context.Context, d Directory, _ string) (Source, error) {
		snap := snapA
		if d.ID == dirB.ID {
			snap = snapB
		}
		return funcSource(func(context.Context) (Snapshot, error) { return snap, nil }), nil
	}
	for _, d := range []struct {
		org, id uuid.UUID
	}{{orgA, dirA}, {orgB, dirB.ID}} {
		run, err := s.Sync(ctx, d.org, d.id, Options{})
		if err != nil || run.Status != RunOK {
			t.Fatalf("sync = %+v %v", run, err)
		}
	}

	check := func(typed, want string) {
		t.Helper()
		u, err := ids.GetUserByUsername(ctx, typed)
		if u.Username != want || (want == "") != errors.Is(err, iam.ErrNotFound) {
			t.Errorf("%q signs in %q (%v), want %q", typed, u.Username, err, want)
		}
	}
	// Forward: the attacker registers the victim's UPN in the victim's own
	// domain. The victim's short name in that domain and the attacker's
	// principal both claim it, in two organizations: nobody's.
	check("alice"+tag+"@"+corp, "")
	// Reverse, principal path: the attacker declares the victim's UPN domain
	// (shared) and adds a short user whose name is the UPN's user-part. The
	// victim's UPN and the attacker's short name both claim it: nobody's.
	check("dave"+tag+"@"+shared, "")
	// Reverse, literal path: the same, where the victim's name@domain is a
	// username (username_attribute = mail) rather than a userPrincipalName.
	check("mail"+tag+"@"+shared, "")
	// The victim still signs in by short name.
	check("alice"+tag, "alice"+tag)
	check("davereal"+tag, "davereal"+tag)
	// An alternative UPN suffix no other organization owns still resolves.
	check("frank"+tag+"@quiet"+tag+".test", "frank"+tag)
	// The attacker's own uncontested user in its own domain still works.
	check("zoe"+tag+"@"+shared, "zoe"+tag)
	// Within one organization, a username written exactly comes before a
	// userPrincipalName that names a different account (ADR-0030).
	check("dup"+tag+"@"+corp, "dup"+tag+"@"+corp)
}
