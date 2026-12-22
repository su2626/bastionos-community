// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/config"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// adminCommandDB is a migrated database and the configuration a command
// such as "license show" opens it with.
func adminCommandDB(t *testing.T) (*pgx.Conn, map[string]string) {
	t.Helper()
	_, owner := storetest.MigratedOwner(t)
	u, _ := url.Parse(owner.Config().ConnString())
	pw, _ := u.User.Password()
	u.User = url.User(u.User.Username())
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	vars := map[string]string{"BASTION_DATABASE_URL": u.String(), "BASTION_DATABASE_ALLOW_PLAINTEXT": "true"}
	if pw != "" {
		f := filepath.Join(t.TempDir(), "pw")
		if err := os.WriteFile(f, []byte(pw), 0o600); err != nil {
			t.Fatal(err)
		}
		vars["BASTION_DATABASE_PASSWORD_FILE"] = f
	}
	return owner, vars
}

// TestLicenseShow: "license show" prints the installation ID, the tier and
// the stored document byte for byte, which bastionos upgrade --edition
// sends to the Control Center (ADR-0098 §6).
func TestLicenseShow(t *testing.T) {
	owner, vars := adminCommandDB(t)
	show := func(args ...string) (int, licenseShown) {
		t.Helper()
		var out, errOut bytes.Buffer
		env := app.CommandEnv{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Stdout: &out, Stderr: &errOut,
			Config: config.NewWith(func(k string) (string, bool) { v, ok := vars[k]; return v, ok })}
		code := LicenseCommand.Run(t.Context(), env, append([]string{"show"}, args...))
		var got licenseShown
		if code == 0 {
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatalf("%v: %s", err, out.String())
			}
		}
		return code, got
	}

	code, got := show()
	if code != 0 || got.Tier != "community" || got.Status != "none" || got.License != "" || got.Modules == nil || len(got.Modules) != 0 {
		t.Fatalf("no license: %d %+v", code, got)
	}
	if _, err := uuid.Parse(got.InstallationID); err != nil {
		t.Fatalf("installation ID %q", got.InstallationID)
	}

	// A stored document comes back as stored, even one this build does
	// not trust: the Control Center is the judge of it.
	doc := `{"payload":"x",  "signature":"y"}` + "\n"
	if _, err := owner.Exec(t.Context(), `UPDATE installation_license SET license = $1, registry = $1, imported_at = now() WHERE id = 1`, []byte(doc)); err != nil {
		t.Fatal(err)
	}
	code, again := show()
	if code != 0 || again.License != doc || again.InstallationID != got.InstallationID || again.Tier != "community" {
		t.Fatalf("stored license: %d %+v", code, again)
	}
	if code, _ := show("extra"); code != 2 {
		t.Fatalf("extra argument: %d", code)
	}

	// "license import": the same verification as the console's import.
	imp := func(stdin string, args ...string) (int, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		env := app.CommandEnv{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Stdout: &out, Stderr: &errOut,
			Config: config.NewWith(func(k string) (string, bool) { v, ok := vars[k]; return v, ok })}
		return runLicenseImport(t.Context(), env, strings.NewReader(stdin), args), errOut.String()
	}
	if code, _ := imp("", "a", "b"); code != 2 {
		t.Fatalf("two arguments: %d", code)
	}
	if code, _ := imp("  \n"); code != 2 {
		t.Fatalf("empty: %d", code)
	}
	// Anything else is a license, bare or in a bundle, that the
	// verification refuses.
	if code, msg := imp("not json"); code != 1 || !strings.Contains(msg, "refused") {
		t.Fatalf("not JSON: %d %q", code, msg)
	}
	if code, msg := imp(`{"registry":"x"}`); code != 1 || !strings.Contains(msg, "refused") {
		t.Fatalf("no license: %d %q", code, msg)
	}
	if code, msg := imp(`{"license":"{\"payload\":\"x\",\"signature\":\"y\"}"}`); code != 1 || !strings.Contains(msg, "refused") {
		t.Fatalf("an unsigned license: %d %q", code, msg)
	}
	// A refused import changes nothing.
	if code, after := show(); code != 0 || after.License != doc {
		t.Fatalf("after a refused import: %d %+v", code, after)
	}
}

// TestShownModules: the modules of the stored license, sorted and once
// each, an expired one's included (its modules stay up, read only); none
// without a license that verifies. bastionos apply starts these (ADR-0117).
func TestShownModules(t *testing.T) {
	if got := shownModules(licensing.State{}); got == nil || len(got) != 0 {
		t.Fatalf("no license: %#v", got)
	}
	st := licensing.State{Modules: []string{}, Limited: licensing.LimitExpired,
		License: &license.Inspection{Status: license.StatusExpired, Modules: []string{"security-intelligence", "access-workflow", "access-workflow"}}}
	if got := shownModules(st); strings.Join(got, ",") != "access-workflow,security-intelligence" {
		t.Fatalf("expired license: %#v", got)
	}
	var out bytes.Buffer
	if writeJSON(&out, licenseShown{Modules: shownModules(st), License: `{"modules":["compliance-center"]}`}) != 0 ||
		!strings.Contains(out.String(), `"modules":["access-workflow","security-intelligence"],"license":`) {
		t.Fatalf("output: %s", out.String())
	}
}
