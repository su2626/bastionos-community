// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestGUIDRoundTrip(t *testing.T) {
	raw := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	s := formatGUID(raw)
	if s != "04030201-0605-0807-090a-0b0c0d0e0f10" {
		t.Fatalf("formatGUID = %s", s)
	}
	b, ok := parseGUID(s)
	if !ok || !bytes.Equal(b, raw) {
		t.Fatalf("parseGUID = %x %v", b, ok)
	}
	if f := idFilter("objectGUID", s); f != `(objectGUID=\01\02\03\04\05\06\07\08\09\0a\0b\0c\0d\0e\0f\10)` {
		t.Errorf("objectGUID filter = %s", f)
	}
	if f := idFilter("entryUUID", "a*)(uid=x"); f != `(entryUUID=a\2a\29\28uid=x)` {
		t.Errorf("text filter is not escaped: %s", f)
	}
	if _, ok := parseGUID("not-a-guid"); ok {
		t.Error("parseGUID accepted garbage")
	}
}

func TestIntegrationLogin(t *testing.T) {
	e := ldapTestEnv(t)
	caPEM, err := os.ReadFile(e.ca)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	db := storetest.Migrated(t)
	ids := iam.New(db)
	tag := strings.ReplaceAll(uuid.NewString()[:6], "-", "")
	org, err := ids.CreateOrganization(ctx, "login-"+tag, "Login "+tag)
	if err != nil {
		t.Fatal(err)
	}
	seed := newSeeder(t, e, string(caPEM))
	erin := "uid=erin" + tag + ",ou=people," + seed.ou
	seed.add(erin, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"erin" + tag}, "cn": {"Erin"}, "sn": {"Erin"},
		"userPassword": {"Erin's directory password"}})
	frank := "uid=frank" + tag + ",ou=people," + seed.ou
	seed.add(frank, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"frank" + tag}, "cn": {"Frank"}, "sn": {"Frank"},
		"userPassword": {"Frank's password"}})
	local, err := ids.CreateMember(ctx, org.ID, iam.UserCreate{Username: "local" + tag, DisplayName: "Local"})
	if err != nil {
		t.Fatal(err)
	}

	s := New(db)
	s.Vault = &memVault{}
	d, err := s.Create(ctx, org.ID, FlavorOpenLDAP, Config{
		Name: ptr("Login LDAP"), URL: &e.url, CAPEM: ptr(string(caPEM)), BindDN: &e.adminDN,
		UserBaseDN: ptr("ou=people," + seed.ou), GroupBaseDN: ptr("ou=groups," + seed.ou),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetBindSecret(ctx, org.ID, d.ID, e.adminPW); err != nil {
		t.Fatal(err)
	}
	if run, err := s.Sync(ctx, org.ID, d.ID, Options{}); err != nil || run.Status != RunOK || run.Counts.Created != 2 {
		t.Fatalf("sync = %+v %v", run, err)
	}
	user := func(name string) uuid.UUID {
		u, err := ids.GetUserByUsername(ctx, name+tag)
		if err != nil {
			t.Fatal(err)
		}
		return u.ID
	}
	refused := func(err error) string {
		var r *Refusal
		if errors.As(err, &r) {
			return r.Reason
		}
		return "accepted"
	}

	// A local user is not the directory's.
	if linked, err := s.Verify(ctx, local.ID, "x"); linked || err != nil {
		t.Errorf("local user: %v %v", linked, err)
	}
	if linked, err := s.Verify(ctx, user("erin"), "Erin's directory password"); !linked || err != nil {
		t.Errorf("right password: %v %v", linked, err)
	}
	for pw, want := range map[string]string{"wrong": RefusedPassword, "": RefusedEmptyPassword} {
		if _, err := s.Verify(ctx, user("erin"), pw); refused(err) != want {
			t.Errorf("password %q: %v, want %s", pw, err, want)
		}
	}

	// Moved in the directory: found again by entryUUID, before any run.
	moved := "uid=erin" + tag + ",ou=groups," + seed.ou
	if err := seed.conn.ModifyDN(ldap.NewModifyDNRequest(erin, "uid=erin"+tag, true, "ou=groups,"+seed.ou)); err != nil {
		t.Fatal(err)
	}
	// Out of the user base: no longer in scope.
	if _, err := s.Verify(ctx, user("erin"), "Erin's directory password"); refused(err) != RefusedNotFound {
		t.Errorf("out of scope: %v", err)
	}
	if err := seed.conn.ModifyDN(ldap.NewModifyDNRequest(moved, "uid=erin2"+tag, true, "ou=people,"+seed.ou)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Verify(ctx, user("erin"), "Erin's directory password"); err != nil {
		t.Errorf("renamed in scope: %v", err)
	}

	// Removed from the directory: refused before the next run disables.
	seed.del(frank)
	if _, err := s.Verify(ctx, user("frank"), "Frank's password"); refused(err) != RefusedNotFound {
		t.Errorf("removed: %v", err)
	}

	// A disabled directory lets no one in; one that cannot be reached
	// neither.
	if _, err := s.Update(ctx, org.ID, d.ID, Config{Status: ptr(iam.StatusDisabled)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Verify(ctx, user("erin"), "Erin's directory password"); refused(err) != RefusedDisabled {
		t.Errorf("disabled directory: %v", err)
	}
	if _, err := s.Update(ctx, org.ID, d.ID, Config{Status: ptr(iam.StatusActive), CAPEM: ptr(selfSignedPEM(t))}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Verify(ctx, user("erin"), "Erin's directory password"); refused(err) != RefusedUnavailable {
		t.Errorf("untrusted directory: %v", err)
	}
}
