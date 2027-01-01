// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/directory"
)

// fakeDirectory answers runs with a fixed snapshot, after checking the
// password the control plane read from the vault.
type fakeDirectory struct {
	password string
	snap     directory.Snapshot
}

type fakeSource struct{ snap directory.Snapshot }

func (f fakeSource) Fetch(context.Context) (directory.Snapshot, error) { return f.snap, nil }
func (fakeSource) Close() error                                        { return nil }

// fakeChecker finds the snapshot's users and accepts one password each.
type fakeChecker struct {
	snap      directory.Snapshot
	passwords map[string]string
}

func (f fakeChecker) Lookup(_ context.Context, id string) (directory.Entry, string, error) {
	for _, u := range f.snap.Users {
		if u.ExternalID == id {
			return u, u.DN, nil
		}
	}
	return directory.Entry{}, "", errors.New("no such entry")
}

func (f fakeChecker) CheckPassword(_ context.Context, dn, password string) error {
	if f.passwords[dn] != password {
		return errors.New("wrong password")
	}
	return nil
}

func (fakeChecker) Close() error                                      { return nil }
func (fakeChecker) NearLockout(context.Context, directory.Entry) bool { return false }

func (f *fakeDirectory) dial(_ context.Context, _ directory.Directory, password string) (directory.Source, error) {
	if password != f.password {
		return nil, &directory.FailureError{Code: "BIND_FAILED", Message: "the bind DN or password was refused"}
	}
	return fakeSource{f.snap}, nil
}

func TestDirectoryEndpoints(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := a.iam.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "audrey", authz.RoleOrgAuditor)
	a.user(beta.ID, "bea", authz.RoleOrgAdmin)
	alice, audrey, bea := a.login("alice"), a.login("audrey"), a.login("bea")
	dirs := directory.New(a.db)
	v := &recordingVault{data: map[string]map[string]any{}, n: map[string]int{}}
	dirs.Vault = v
	fake := &fakeDirectory{password: "bind password", snap: directory.Snapshot{
		Users: []directory.Entry{
			{ExternalID: "e-1", DN: "uid=jdoe,ou=people,dc=corp", Username: "JDoe", DisplayName: "John Doe", Email: "jdoe@corp.example"},
			{ExternalID: "e-2", DN: "uid=alice,ou=people,dc=corp", Username: "alice"}, // a local user has the name
		},
		Groups: []directory.GroupEntry{{ExternalID: "g-1", DN: "cn=linux-admins,ou=groups,dc=corp", Name: "linux-admins",
			Members: []string{"uid=jdoe,ou=people,dc=corp"}}},
	}}
	dirs.Dial = fake.dial
	a.srv.Directories = dirs
	base := "/api/v1/orgs/" + acme.ID.String() + "/directories"

	// TLS is required, and the configuration is checked.
	expect(t, alice.do(http.MethodPost, base, `{"name":"Corp","flavor":"active_directory","url":"ldap://dc1.corp.example","bind_dn":"cn=sync,dc=corp","user_base_dn":"dc=corp"}`),
		http.StatusBadRequest, "")
	expect(t, alice.do(http.MethodPost, base, `{"name":"Corp","flavor":"active_directory","url":"ldaps://dc1.corp.example","bind_dn":"cn=sync,dc=corp","user_base_dn":"dc=corp","user_filter":"(broken"}`),
		http.StatusBadRequest, "")
	rec := alice.do(http.MethodPost, base, `{"name":"Corp","flavor":"active_directory","url":"ldaps://dc1.corp.example","bind_dn":"cn=sync,dc=corp","user_base_dn":"dc=corp"}`)
	expect(t, rec, http.StatusCreated, "")
	id := decodeID(t, rec.Body.String())
	if !strings.Contains(rec.Body.String(), `"username_attribute":"sAMAccountName"`) || !strings.Contains(rec.Body.String(), `"has_bind_secret":false`) {
		t.Errorf("defaults of the flavor: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodPost, base, `{"name":"corp","flavor":"openldap","url":"ldaps://x.example","bind_dn":"cn=a","user_base_dn":"dc=x"}`),
		http.StatusConflict, "DIRECTORY_NAME_TAKEN")
	dir := base + "/" + id.String()

	// Without a password, a test says so; the password is write-only.
	rec = alice.do(http.MethodPost, dir+"/test", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"error":"NO_BIND_SECRET"`) {
		t.Errorf("test without a password: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodPut, dir+"/bind-secret", `{"password":"wrong"}`), http.StatusNoContent, "")
	rec = alice.do(http.MethodPost, dir+"/test", "")
	if !strings.Contains(rec.Body.String(), `"ok":false`) || !strings.Contains(rec.Body.String(), `"error":"BIND_FAILED"`) {
		t.Errorf("test with a wrong password: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodPut, dir+"/bind-secret", `{"password":"bind password"}`), http.StatusNoContent, "")
	rec = alice.do(http.MethodPost, dir+"/test", "")
	if !strings.Contains(rec.Body.String(), `"ok":true`) || !strings.Contains(rec.Body.String(), `"users":2`) {
		t.Errorf("test: %s", rec.Body)
	}
	rec = alice.do(http.MethodGet, dir, "")
	if strings.Contains(rec.Body.String(), "bind password") || !strings.Contains(rec.Body.String(), `"has_bind_secret":true`) {
		t.Errorf("get leaks or misses the password state: %s", rec.Body)
	}

	// An auditor reads, never writes or runs; another organization sees
	// nothing.
	expect(t, audrey.do(http.MethodGet, dir, ""), http.StatusOK, "")
	expect(t, audrey.do(http.MethodPost, dir+"/syncs", `{"dry_run":true}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, audrey.do(http.MethodPut, dir+"/bind-secret", `{"password":"x"}`), http.StatusForbidden, "FORBIDDEN")
	expect(t, bea.do(http.MethodGet, dir, ""), http.StatusNotFound, "")

	// Preview, then run.
	rec = alice.do(http.MethodPost, dir+"/syncs", `{"dry_run":true}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"created":1`) || !strings.Contains(rec.Body.String(), `"code":"USERNAME_TAKEN"`) {
		t.Errorf("dry run: %s", rec.Body)
	}
	if _, err := a.iam.GetUserByUsername(ctx, "jdoe"); err == nil {
		t.Fatal("a dry run created a user")
	}
	rec = alice.do(http.MethodPost, dir+"/syncs", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"status":"ok"`) || !strings.Contains(rec.Body.String(), `"groups_created":1`) {
		t.Errorf("run: %s", rec.Body)
	}
	if u, err := a.iam.GetUserByUsername(ctx, "jdoe"); err != nil || u.DisplayName != "John Doe" {
		t.Errorf("jdoe = %+v %v", u, err)
	}
	rec = alice.do(http.MethodGet, dir+"/syncs", "")
	expect(t, rec, http.StatusOK, "")
	var runs struct {
		Items []struct {
			DryRun bool `json:"dry_run"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &runs); err != nil || len(runs.Items) != 2 || runs.Items[0].DryRun || !runs.Items[1].DryRun {
		t.Errorf("runs, newest first: %s", rec.Body)
	}

	// Directory groups: searched, and mapped by hand.
	rec = alice.do(http.MethodGet, dir+"/groups?q=LINUX", "")
	expect(t, rec, http.StatusOK, "")
	var groups struct {
		Items []struct {
			ID        string `json:"id"`
			GroupName string `json:"group_name"`
			Members   int    `json:"members"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &groups); err != nil || len(groups.Items) != 1 || groups.Items[0].GroupName != "linux-admins" || groups.Items[0].Members != 1 {
		t.Fatalf("directory groups: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodGet, dir+"/groups?unmapped=true", ""), http.StatusOK, "")
	rec = alice.do(http.MethodPost, "/api/v1/orgs/"+acme.ID.String()+"/groups", `{"name":"ops"}`)
	expect(t, rec, http.StatusCreated, "")
	ops := decodeID(t, rec.Body.String())
	rec = alice.do(http.MethodPut, dir+"/groups/"+groups.Items[0].ID, `{"group_id":"`+ops.String()+`"}`)
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"group_name":"ops"`) {
		t.Errorf("mapping: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodPut, dir+"/groups/"+groups.Items[0].ID, `{}`), http.StatusOK, "")

	// jdoe, created by the run, logs in with the directory's password;
	// the directory is asked through the same login endpoint.
	a.auth.External = dirs.Verify
	dirs.DialChecker = func(_ context.Context, _ directory.Directory, password string) (directory.Checker, error) {
		if password != fake.password {
			return nil, errors.New("bind refused")
		}
		return fakeChecker{snap: fake.snap, passwords: map[string]string{"uid=jdoe,ou=people,dc=corp": "jdoe's directory password"}}, nil
	}
	expect(t, a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"jdoe","password":"jdoe's directory password"}`, nil), http.StatusOK, "")
	expect(t, a.do(nil, http.MethodPost, "/api/v1/auth/login", `{"username":"jdoe","password":"guess"}`, nil), http.StatusUnauthorized, "")
	// Both logins are in acme's trail too, for its administrators; beta's
	// trail has none of them.
	var in, out, other int
	for _, it := range a.auditEvents(alice, acme.ID).Items {
		e := it.Envelope
		if e.Actor.Display == "jdoe" && e.Data["method"] == "ldap" {
			switch e.Schema {
			case audit.LoginSucceeded:
				in++
			case audit.LoginFailed:
				out++
			}
		}
	}
	for _, it := range a.auditEvents(bea, beta.ID).Items {
		if it.Envelope.Actor.Display == "jdoe" {
			other++
		}
	}
	if in != 1 || out != 1 || other != 0 {
		t.Errorf("jdoe's logins in acme: %d succeeded, %d failed; in beta: %d", in, out, other)
	}

	// With an SSH key, the directory is asked whether it still holds them,
	// without a password (ADR-0161).
	a.auth.Present = dirs.Present
	jdoe, err := a.iam.GetUserByUsername(t.Context(), "jdoe")
	if err != nil {
		t.Fatal(err)
	}
	from := auth.Client{Address: "192.0.2.10", SSH: true}
	if _, _, err := a.auth.LoginKey(t.Context(), jdoe, nil, from); err != nil {
		t.Errorf("jdoe with a key: %v", err)
	}
	dirs.DialChecker = func(context.Context, directory.Directory, string) (directory.Checker, error) {
		return fakeChecker{}, nil // jdoe left the directory
	}
	if _, _, err := a.auth.LoginKey(t.Context(), jdoe, nil, from); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("jdoe with a key, gone from the directory: %v", err)
	}

	// A disabled directory does not run.
	expect(t, alice.do(http.MethodPatch, dir, `{"status":"disabled"}`), http.StatusOK, "")
	expect(t, alice.do(http.MethodPost, dir+"/syncs", ""), http.StatusConflict, "DIRECTORY_DISABLED")

	// A directory that ran is retired when deleted (ADR-0115): its user is
	// disabled, it is no longer found.
	res := alice.do(http.MethodDelete, dir, "")
	expect(t, res, http.StatusOK, "")
	if !strings.Contains(res.Body.String(), `"retired":true`) || !strings.Contains(res.Body.String(), `"users_disabled":1`) {
		t.Errorf("deletion of a directory that ran = %s", res.Body.String())
	}
	expect(t, alice.do(http.MethodGet, dir, ""), http.StatusNotFound, "")
}
