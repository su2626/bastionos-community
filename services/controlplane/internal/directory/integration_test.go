// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// The integration tests run against a real OpenLDAP over TLS with a
// private CA (scripts in CI: the controlplane job starts one) and a real
// PostgreSQL. They are skipped when BASTION_TEST_LDAP_URL is not set.
//
//	BASTION_TEST_LDAP_URL           ldaps://localhost:6636
//	BASTION_TEST_LDAP_STARTTLS_URL  ldap://localhost:6389
//	BASTION_TEST_LDAP_CA            path of the CA certificate (PEM)
//	BASTION_TEST_LDAP_BASE          dc=example,dc=org
//	BASTION_TEST_LDAP_ADMIN_DN      cn=admin,dc=example,dc=org
//	BASTION_TEST_LDAP_ADMIN_PASSWORD

type memVault struct {
	mu   sync.Mutex
	data map[string][]map[string]any
}

func (v *memVault) Write(_ context.Context, path string, data map[string]any) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.data == nil {
		v.data = map[string][]map[string]any{}
	}
	v.data[path] = append(v.data[path], data)
	return len(v.data[path]), nil
}

func (v *memVault) Read(_ context.Context, path string, version int) (map[string]any, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if version < 1 || version > len(v.data[path]) || v.data[path][version-1] == nil {
		return nil, errors.New("no such version")
	}
	return v.data[path][version-1], nil
}

func (v *memVault) DestroyBefore(_ context.Context, path string, keep int) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := 0; i < keep-1 && i < len(v.data[path]); i++ {
		v.data[path][i] = nil
	}
	return nil
}

func (v *memVault) DestroyAll(_ context.Context, path string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.data, path)
	return nil
}

type ldapEnv struct {
	url, startTLS, ca, base, adminDN, adminPW string
}

func ldapTestEnv(t *testing.T) ldapEnv {
	t.Helper()
	e := ldapEnv{
		url: os.Getenv("BASTION_TEST_LDAP_URL"), startTLS: os.Getenv("BASTION_TEST_LDAP_STARTTLS_URL"),
		ca: os.Getenv("BASTION_TEST_LDAP_CA"), base: os.Getenv("BASTION_TEST_LDAP_BASE"),
		adminDN: os.Getenv("BASTION_TEST_LDAP_ADMIN_DN"), adminPW: os.Getenv("BASTION_TEST_LDAP_ADMIN_PASSWORD"),
	}
	if e.url == "" {
		t.Skip("BASTION_TEST_LDAP_URL not set: no LDAP server for the directory integration tests")
	}
	return e
}

// seeder writes the test tree with the administrator's bind.
type seeder struct {
	t    *testing.T
	conn *ldap.Conn
	ou   string
}

func newSeeder(t *testing.T, e ldapEnv, ca string) *seeder {
	t.Helper()
	cfg, err := tlsConfig(Directory{URL: e.url, CAPEM: ca}, e.url)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ldap.DialURL(e.url, ldap.DialWithTLSConfig(cfg))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.Bind(e.adminDN, e.adminPW); err != nil {
		t.Fatalf("admin bind: %v", err)
	}
	s := &seeder{t: t, conn: conn, ou: fmt.Sprintf("ou=it-%s,%s", strings.ReplaceAll(uuid.NewString()[:8], "-", ""), e.base)}
	s.add(s.ou, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {strings.TrimPrefix(strings.Split(s.ou, ",")[0], "ou=")}})
	s.add("ou=people,"+s.ou, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {"people"}})
	s.add("ou=groups,"+s.ou, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {"groups"}})
	return s
}

func (s *seeder) add(dn string, attrs map[string][]string) {
	s.t.Helper()
	req := ldap.NewAddRequest(dn, nil)
	for k, v := range attrs {
		req.Attribute(k, v)
	}
	if err := s.conn.Add(req); err != nil {
		s.t.Fatalf("add %s: %v", dn, err)
	}
}

func (s *seeder) user(uid, name, mail string) string {
	dn := "uid=" + uid + ",ou=people," + s.ou
	attrs := map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {uid}, "cn": {name}, "sn": {name}}
	if mail != "" {
		attrs["mail"] = []string{mail}
	}
	s.add(dn, attrs)
	return dn
}

func (s *seeder) group(cn string, members ...string) string {
	dn := "cn=" + cn + ",ou=groups," + s.ou
	s.add(dn, map[string][]string{"objectClass": {"groupOfNames"}, "cn": {cn}, "member": members})
	return dn
}

func (s *seeder) del(dn string) {
	s.t.Helper()
	if err := s.conn.Del(ldap.NewDelRequest(dn, nil)); err != nil {
		s.t.Fatalf("delete %s: %v", dn, err)
	}
}

func (s *seeder) setMembers(dn string, members ...string) {
	s.t.Helper()
	req := ldap.NewModifyRequest(dn, nil)
	req.Replace("member", members)
	if err := s.conn.Modify(req); err != nil {
		s.t.Fatalf("modify %s: %v", dn, err)
	}
}

func TestIntegrationSync(t *testing.T) {
	e := ldapTestEnv(t)
	caPEM, err := os.ReadFile(e.ca)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	db := storetest.Migrated(t)
	ids := iam.New(db)
	tag := strings.ReplaceAll(uuid.NewString()[:6], "-", "")
	org, err := ids.CreateOrganization(ctx, "dir-"+tag, "Directory "+tag)
	if err != nil {
		t.Fatal(err)
	}
	seed := newSeeder(t, e, string(caPEM))
	alice := seed.user("alice"+tag, "Alice "+tag, "alice"+tag+"@example.org")
	bob := seed.user("bob"+tag, "Bob", "")
	carol := seed.user("carol"+tag, "Carol", "")
	// A local user who already has the name a directory user would take.
	if _, err := ids.CreateMember(ctx, org.ID, iam.UserCreate{Username: "dave" + tag, DisplayName: "Local Dave"}); err != nil {
		t.Fatal(err)
	}
	dave := seed.user("dave"+tag, "Dave", "")
	ops := seed.group("ops"+tag, alice, "cn=placeholder")
	dba := seed.group("dba"+tag, bob, ops) // nested, and a cycle below
	seed.setMembers(ops, alice, dba)
	seed.group("admins"+tag, carol, dave)

	s := New(db)
	s.Vault = &memVault{}
	d, err := s.Create(ctx, org.ID, FlavorOpenLDAP, Config{
		Name: ptr("Test LDAP"), URL: &e.url, CAPEM: ptr(string(caPEM)), BindDN: &e.adminDN,
		UserBaseDN: ptr("ou=people," + seed.ou), GroupBaseDN: ptr("ou=groups," + seed.ou),
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.Test(ctx, org.ID, d.ID); !errors.Is(err, ErrNoBindSecret) {
		t.Fatalf("test without a password: %v", err)
	}
	if err := s.SetBindSecret(ctx, org.ID, d.ID, "wrong"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Test(ctx, org.ID, d.ID); failCode(err) != "BIND_FAILED" {
		t.Fatalf("wrong password: %v", err)
	}
	if err := s.SetBindSecret(ctx, org.ID, d.ID, e.adminPW); err != nil {
		t.Fatal(err)
	}
	c, err := s.Test(ctx, org.ID, d.ID)
	if err != nil || c.UsersSeen != 4 || c.GroupsSeen != 3 {
		t.Fatalf("test = %+v %v", c, err)
	}

	// A dry run changes nothing.
	run, err := s.Sync(ctx, org.ID, d.ID, Options{DryRun: true})
	if err != nil || run.Status != RunOK || run.Counts.Created != 3 || run.Counts.GroupsCreated != 3 {
		t.Fatalf("dry run = %+v %v", run, err)
	}
	if _, err := ids.GetUserByUsername(ctx, "alice"+tag); !errors.Is(err, iam.ErrNotFound) {
		t.Fatalf("a dry run created a user: %v", err)
	}

	run, err = s.Sync(ctx, org.ID, d.ID, Options{})
	if err != nil || run.Status != RunOK {
		t.Fatalf("sync = %+v %v", run, err)
	}
	if run.Counts.Created != 3 || run.Counts.GroupsCreated != 3 || len(run.Conflicts) != 1 || run.Conflicts[0].Code != ConflictUsernameTaken {
		t.Fatalf("sync counts = %+v conflicts = %+v", run.Counts, run.Conflicts)
	}
	a, err := ids.GetUserByUsername(ctx, "alice"+tag)
	if err != nil || a.DisplayName != "Alice "+tag || a.Email != "alice"+tag+"@example.org" {
		t.Fatalf("alice = %+v %v", a, err)
	}
	members := func(group string) []string {
		t.Helper()
		gs, _, err := s.ListGroups(ctx, org.ID, d.ID, GroupFilter{Q: group}, Page{})
		if err != nil || len(gs) != 1 || gs[0].GroupID == nil {
			t.Fatalf("directory group %s = %+v %v", group, gs, err)
		}
		ms, err := ids.ListGroupMembers(ctx, org.ID, *gs[0].GroupID)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, m := range ms {
			u, err := ids.GetUser(ctx, m.UserID)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, strings.TrimSuffix(u.Username, tag)+":"+m.Source)
		}
		slices.Sort(out)
		return out
	}
	if got := members("ops" + tag); !slices.Equal(got, []string{"alice:directory", "bob:directory"}) {
		t.Errorf("ops = %v (alice directly, bob through nested dba)", got)
	}
	if got := members("dba" + tag); !slices.Equal(got, []string{"alice:directory", "bob:directory"}) {
		t.Errorf("dba = %v (bob directly, alice through the ops cycle)", got)
	}
	if got := members("admins" + tag); !slices.Equal(got, []string{"carol:directory"}) {
		t.Errorf("admins = %v (the local dave is never linked)", got)
	}

	// An administrator adds carol to ops by hand; then carol leaves the
	// directory and bob leaves dba.
	gs, _, _ := s.ListGroups(ctx, org.ID, d.ID, GroupFilter{Q: "ops" + tag}, Page{})
	c1, _ := ids.GetUserByUsername(ctx, "carol"+tag)
	if err := ids.AddGroupMember(ctx, org.ID, *gs[0].GroupID, c1.ID, iam.MembershipManual); err != nil {
		t.Fatal(err)
	}
	seed.setMembers("cn=admins"+tag+",ou=groups,"+seed.ou, dave)
	seed.del(carol)
	seed.setMembers(dba, ops)
	run, err = s.Sync(ctx, org.ID, d.ID, Options{})
	if err != nil || run.Status != RunOK || run.Counts.Disabled != 1 {
		t.Fatalf("second sync = %+v %v", run, err)
	}
	c2, err := ids.GetUser(ctx, c1.ID)
	if err != nil || c2.Status != iam.StatusDisabled {
		t.Fatalf("carol after leaving = %+v %v (kept for the audit trail, disabled)", c2, err)
	}
	if got := members("ops" + tag); !slices.Equal(got, []string{"alice:directory", "carol:manual"}) {
		t.Errorf("ops after = %v: bob left through dba, carol's manual grant stays", got)
	}
	if got := members("admins" + tag); len(got) != 0 {
		t.Errorf("admins after = %v", got)
	}

	// StartTLS on ldap://, and a CA that does not match.
	if e.startTLS != "" {
		if _, err := s.Update(ctx, org.ID, d.ID, Config{URL: &e.startTLS, StartTLS: ptr(true)}); err != nil {
			t.Fatal(err)
		}
		if err := s.SetBindSecret(ctx, org.ID, d.ID, e.adminPW); err != nil {
			t.Fatal(err)
		}
		if c, err := s.Test(ctx, org.ID, d.ID); err != nil || c.UsersSeen != 3 {
			t.Errorf("StartTLS test = %+v %v", c, err)
		}
	}
	other := selfSignedPEM(t)
	if _, err := s.Update(ctx, org.ID, d.ID, Config{CAPEM: &other}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Test(ctx, org.ID, d.ID); failCode(err) != "TLS_FAILED" {
		t.Errorf("untrusted certificate: %v", err)
	}
	run, err = s.Sync(ctx, org.ID, d.ID, Options{})
	if err != nil || run.Status != RunFailed || !strings.HasPrefix(run.Error, "TLS_FAILED") {
		t.Errorf("sync with an untrusted certificate = %+v %v", run, err)
	}
	got, _ := s.Get(ctx, org.ID, d.ID)
	if got.LastError == "" || got.LastSuccessAt == nil || !got.LastRunAt.After(*got.LastSuccessAt) {
		t.Errorf("directory state after a failure = %+v", got)
	}
	runs, _, err := s.ListRuns(ctx, org.ID, d.ID, Page{})
	if err != nil || len(runs) != 4 || runs[0].Status != RunFailed || !runs[3].DryRun {
		t.Errorf("runs = %+v %v", runs, err)
	}

	// Deleting a directory that has run retires it (ADR-0115): it leaves
	// the listings, its users are disabled and released, its groups stay.
	if _, err := s.Update(ctx, org.ID, d.ID, Config{CAPEM: ptr(string(caPEM))}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(ctx, org.ID, d.ID); !got.Synchronized || got.ActiveUsers != 2 {
		t.Errorf("before deletion: synchronized %v, active users %d (alice and bob)", got.Synchronized, got.ActiveUsers)
	}
	opsGroup := *gs[0].GroupID
	del, err := s.Delete(ctx, org.ID, d.ID)
	if err != nil || !del.Retired || del.UsersDisabled != 2 {
		t.Fatalf("delete after runs = %+v %v", del, err)
	}
	if _, err := s.Get(ctx, org.ID, d.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("a retired directory is still found: %v", err)
	}
	if ds, err := s.List(ctx, org.ID); err != nil || len(ds) != 0 {
		t.Errorf("listing after deletion = %+v %v", ds, err)
	}
	if _, err := s.Sync(ctx, org.ID, d.ID, Options{}); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("a retired directory still runs: %v", err)
	}
	if a2, err := ids.GetUser(ctx, a.ID); err != nil || a2.Status != iam.StatusDisabled {
		t.Errorf("alice after deletion = %+v %v", a2, err)
	}
	if owned, err := s.Verify(ctx, a.ID, "anything"); owned || err != nil {
		t.Errorf("a released user still signs in through the directory: %v %v", owned, err)
	}
	if ms, err := ids.ListGroupMembers(ctx, org.ID, opsGroup); err != nil || len(ms) != 1 || ms[0].Source != iam.MembershipManual {
		t.Errorf("ops after deletion = %+v %v: the directory memberships go, carol's manual one stays", ms, err)
	}

	// The same directory added again takes its users and groups back by
	// their immutable identifier, under the freed name.
	d2, err := s.Create(ctx, org.ID, FlavorOpenLDAP, Config{
		Name: ptr("Test LDAP"), URL: &e.url, CAPEM: ptr(string(caPEM)), BindDN: &e.adminDN,
		UserBaseDN: ptr("ou=people," + seed.ou), GroupBaseDN: ptr("ou=groups," + seed.ou),
	})
	if err != nil {
		t.Fatalf("create again under the same name: %v", err)
	}
	if err := s.SetBindSecret(ctx, org.ID, d2.ID, e.adminPW); err != nil {
		t.Fatal(err)
	}
	run, err = s.Sync(ctx, org.ID, d2.ID, Options{})
	if err != nil || run.Status != RunOK || run.Counts.Created != 0 || run.Counts.Enabled != 2 || run.Counts.GroupsCreated != 0 {
		t.Fatalf("sync of the new directory = %+v %v conflicts %+v", run.Counts, err, run.Conflicts)
	}
	if a3, err := ids.GetUser(ctx, a.ID); err != nil || a3.Status != iam.StatusActive {
		t.Errorf("alice taken back = %+v %v", a3, err)
	}
	gs2, _, err := s.ListGroups(ctx, org.ID, d2.ID, GroupFilter{Q: "ops" + tag}, Page{})
	if err != nil || len(gs2) != 1 || gs2[0].GroupID == nil || *gs2[0].GroupID != opsGroup {
		t.Fatalf("ops of the new directory = %+v %v (the same BastionOS group)", gs2, err)
	}
	d = d2
	if got := members("ops" + tag); !slices.Equal(got, []string{"alice:directory", "carol:manual"}) {
		t.Errorf("ops taken back = %v", got)
	}

	// A directory that never ran is removed outright.
	d3, err := s.Create(ctx, org.ID, FlavorOpenLDAP, Config{
		Name: ptr("Unused"), URL: &e.url, CAPEM: ptr(string(caPEM)), BindDN: &e.adminDN, UserBaseDN: ptr("ou=people," + seed.ou),
	})
	if err != nil {
		t.Fatal(err)
	}
	if del, err := s.Delete(ctx, org.ID, d3.ID); err != nil || del.Retired {
		t.Errorf("delete of an unused directory = %+v %v", del, err)
	}
}

func failCode(err error) string {
	var fe *FailureError
	if errors.As(err, &fe) {
		return fe.Code
	}
	return fmt.Sprint(err)
}

func ptr[T any](v T) *T { return &v }

// selfSignedPEM returns a CA certificate nobody signed the server's with.
func selfSignedPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
