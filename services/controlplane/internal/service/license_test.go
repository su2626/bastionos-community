// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	storepkg "github.com/su2626/bastionos/services/controlplane/internal/store"
)

func TestLicenseCommand(t *testing.T) {
	// The control center's vectors, as copied into the verifier library.
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "libs", "go", "license", "testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		RootPublicKey string          `json:"root_public_key"`
		Registry      json.RawMessage `json:"registry"`
		Cases         []struct {
			Name    string          `json:"name"`
			License json.RawMessage `json:"license"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	reg := write("registry.json", v.Registry)
	lic := map[string]string{}
	for _, c := range v.Cases {
		lic[c.Name] = write(c.Name+".json", c.License)
	}
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := runLicense(&out, &errb, args, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
		return code, out.String(), errb.String()
	}

	code, out, stderr := run("inspect", "--registry", reg, "--root", v.RootPublicKey, lic["pro-active"])
	if code != 0 {
		t.Fatalf("valid license: %d %s", code, stderr)
	}
	var got struct {
		Status    string `json:"status"`
		LicenseID string `json:"license_id"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Status != "active" || got.LicenseID != "lic-0001" {
		t.Fatalf("output %q: %v", out, err)
	}
	if code, out, _ := run("inspect", "--registry", reg, "--root", v.RootPublicKey, "--at", "2027-12-01T00:00:00Z", lic["pro-active"]); code != 0 || !strings.Contains(out, `"expired"`) {
		t.Fatalf("--at: %d %s", code, out)
	}

	// The file from the customer portal carries its registry (control
	// center ADR-0011): no --registry needed.
	bundle, err := json.Marshal(map[string]string{"license": readFile(t, lic["pro-active"]), "registry": string(v.Registry)})
	if err != nil {
		t.Fatal(err)
	}
	if code, out, stderr := run("inspect", "--root", v.RootPublicKey, write("bundle.json", bundle)); code != 0 || !strings.Contains(out, `"lic-0001"`) {
		t.Fatalf("bundle: %d %s %s", code, out, stderr)
	}

	for name, args := range map[string][]string{
		"revoked":       {"inspect", "--registry", reg, "--root", v.RootPublicKey, lic["revoked"]},
		"compiled root": {"inspect", "--registry", reg, lic["pro-active"]},
		"rollback":      {"inspect", "--registry", reg, "--root", v.RootPublicKey, "--min-version", "4", lic["pro-active"]},
		"no file":       {"inspect", "--registry", reg, "--root", v.RootPublicKey, filepath.Join(dir, "missing")},
		"no registry":   {"inspect", "--registry", filepath.Join(dir, "missing"), lic["pro-active"]},
	} {
		if code, out, stderr := run(args...); code != 1 || out != "" || !strings.HasPrefix(stderr, "license inspect: ") {
			t.Errorf("%s: code %d, out %q, err %q", name, code, out, stderr)
		}
	}
	for name, args := range map[string][]string{
		"no subcommand": {},
		"other":         {"sign"},
		"no registry":   {"inspect", lic["pro-active"]},
		"no license":    {"inspect", "--registry", reg},
		"bad root":      {"inspect", "--registry", reg, "--root", "AAAA", lic["pro-active"]},
		"bad time":      {"inspect", "--registry", reg, "--at", "tomorrow", lic["pro-active"]},
	} {
		if code, _, _ := run(args...); code != 2 {
			t.Errorf("%s: code %d, want 2", name, code)
		}
	}
}

func TestLicenseEndpoints(t *testing.T) {
	a := newTestAPI(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "libs", "go", "license", "testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		RootPublicKey string          `json:"root_public_key"`
		Registry      json.RawMessage `json:"registry"`
		Cases         []struct {
			Name    string          `json:"name"`
			License json.RawMessage `json:"license"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	lic := map[string]string{}
	for _, c := range v.Cases {
		lic[c.Name] = string(c.License)
	}
	root, err := license.ParsePublicKey(v.RootPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	store := licensing.New(a.db)
	store.Root = root // the vectors' test root, not a compiled one
	a.srv.License = store

	a.user(storepkg.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(storepkg.SystemOrgID, "watcher", authz.RoleOrgAuditor)
	acme, err := a.iam.CreateOrganization(t.Context(), "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	rs, watcher, alice := a.login("root"), a.login("watcher"), a.login("alice")

	body := func(license, registry string) string {
		m := map[string]string{"license": license}
		if registry != "" {
			m["registry"] = registry
		}
		b, _ := json.Marshal(m)
		return string(b)
	}
	var st struct {
		Status   string   `json:"status"`
		Edition  string   `json:"edition"`
		Limited  string   `json:"limited"`
		Modules  []string `json:"modules"`
		Registry int      `json:"registry_version"`
		License  *struct {
			LicenseID string `json:"license_id"`
		} `json:"license"`
		Seats struct{ Entitled, Used int } `json:"seats"`
	}
	read := func(rec *httptest.ResponseRecorder) {
		t.Helper()
		st.License = nil
		st.Limited = ""
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatalf("%s: %v", rec.Body, err)
		}
	}

	rec := watcher.do(http.MethodGet, "/api/v1/system/license", "")
	expect(t, rec, http.StatusOK, "")
	read(rec)
	if st.Status != "none" || st.Edition != "community" || st.Limited != "no_license" || len(st.Modules) != 0 {
		t.Fatalf("no license: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodGet, "/api/v1/system/license", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, watcher.do(http.MethodPut, "/api/v1/system/license", body(lic["pro-active"], string(v.Registry))), http.StatusForbidden, "FORBIDDEN")
	expect(t, alice.do(http.MethodDelete, "/api/v1/system/license", ""), http.StatusForbidden, "FORBIDDEN")
	expect(t, rs.do(http.MethodDelete, "/api/v1/system/license", ""), http.StatusNotFound, "NOT_FOUND")
	expect(t, rs.do(http.MethodPut, "/api/v1/system/license", `{"license":"x"}`), http.StatusBadRequest, "VALIDATION_FAILED")
	expect(t, rs.do(http.MethodPut, "/api/v1/system/license", `{"license":"{}","extra":1}`), http.StatusBadRequest, "VALIDATION_FAILED")

	rec = rs.do(http.MethodPut, "/api/v1/system/license", body(lic["pro-active"], ""))
	expect(t, rec, http.StatusUnprocessableEntity, "LICENSE_REFUSED")
	if !strings.Contains(rec.Body.String(), `"reason":"no_registry"`) {
		t.Fatalf("refusal: %s", rec.Body)
	}
	rec = rs.do(http.MethodPut, "/api/v1/system/license", body(lic["revoked"], string(v.Registry)))
	expect(t, rec, http.StatusUnprocessableEntity, "LICENSE_REFUSED")
	if !strings.Contains(rec.Body.String(), `"reason":"revoked"`) {
		t.Fatalf("refusal: %s", rec.Body)
	}

	rec = rs.do(http.MethodPut, "/api/v1/system/license", body(lic["pro-active"], string(v.Registry)))
	expect(t, rec, http.StatusOK, "")
	read(rec)
	if st.Status != "active" || st.Edition != "pro" || st.Limited != "" || len(st.Modules) != 2 || st.Registry != 3 ||
		st.License == nil || st.License.LicenseID != "lic-0001" || st.Seats.Entitled != 20 || st.Seats.Used != 0 {
		t.Fatalf("imported: %s", rec.Body)
	}
	read(watcher.do(http.MethodGet, "/api/v1/system/license", ""))
	if st.Status != "active" {
		t.Fatalf("read after import: %+v", st)
	}
	page := a.auditEvents(rs, storepkg.SystemOrgID)
	if page.find(audit.AdminChange, "license", "import") == nil {
		t.Fatal("import not audited")
	}

	rec = rs.do(http.MethodDelete, "/api/v1/system/license", "")
	expect(t, rec, http.StatusOK, "")
	read(rec)
	if st.Status != "none" || st.Registry != 3 || st.License != nil {
		t.Fatalf("removed: %s", rec.Body)
	}
	if a.auditEvents(rs, storepkg.SystemOrgID).find(audit.AdminChange, "license", "remove") == nil {
		t.Fatal("removal not audited")
	}
}

// "license dev" signs only in a development build (ADR-0081); a release
// build refuses, and CI runs the tests both ways.
func TestDevLicenseCommand(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var out, errb bytes.Buffer
	code := runLicense(&out, &errb, []string{"dev", "--installation", "6f1c2e8a-4b7d-4f3e-9a51-0c2d7e9b1a44"}, now)
	if !license.DevRootTrusted {
		if code != 1 || !strings.Contains(errb.String(), "does not trust the development root") || out.Len() != 0 {
			t.Fatalf("release build: %d %q %q", code, out.String(), errb.String())
		}
		return
	}
	if code != 0 {
		t.Fatalf("development build: %d %s", code, errb.String())
	}
	var body struct {
		License  string `json:"license"`
		Registry string `json:"registry"`
	}
	if err := json.Unmarshal(out.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	reg, err := license.VerifyTrustedRegistry([]byte(body.Registry), 0)
	if err != nil {
		t.Fatal(err)
	}
	v, err := license.VerifyLicense([]byte(body.License), reg, now)
	if err != nil || v.Payload.Edition != license.EditionEnterprise || v.Payload.InstanceBinding != "6f1c2e8a-4b7d-4f3e-9a51-0c2d7e9b1a44" {
		t.Fatalf("development license: %+v %v", v, err)
	}
	out.Reset()
	if code := runLicense(&out, &errb, []string{"dev", "--edition", "standard", "--installation", "6f1c2e8a-4b7d-4f3e-9a51-0c2d7e9b1a44"}, now); code != 0 {
		t.Fatalf("--edition standard: %d %s", code, errb.String())
	}
	if err := json.Unmarshal(out.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if reg, err = license.VerifyTrustedRegistry([]byte(body.Registry), 0); err != nil {
		t.Fatal(err)
	}
	if v, err = license.VerifyLicense([]byte(body.License), reg, now); err != nil || v.Payload.Edition != license.EditionStandard || v.Payload.AssetCap() != 500 {
		t.Fatalf("standard development license: %+v %v", v, err)
	}
	if code := runLicense(&out, &errb, []string{"dev", "--edition", "basic"}, now); code != 1 {
		t.Fatalf("--edition without --installation: %d", code)
	}
	if code := runLicense(&out, &errb, []string{"dev", "extra"}, now); code != 2 {
		t.Fatalf("usage: %d", code)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- a test file
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
