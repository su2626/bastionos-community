// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/version"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
)

// LicenseCommand is "license inspect" (ADR-0013): it verifies a license file
// offline against a trust registry file and prints what it grants. It needs
// no server, no database and no configuration, so it also runs on an
// air-gapped host before the license is imported.
var LicenseCommand = app.Command{
	Name:    "license",
	Summary: "license: \"license inspect\" (offline verification), \"license show\", \"license usage export\" (usage report of an installation without Internet access) and \"license release fetch|verify\" (bastionos upgrade --edition), \"license dev\" in development builds",
	Run: func(ctx context.Context, env app.CommandEnv, args []string) int {
		if len(args) > 0 && args[0] == "show" {
			return runLicenseShow(ctx, env, args[1:])
		}
		if len(args) > 0 && args[0] == "import" {
			return runLicenseImport(ctx, env, os.Stdin, args[1:])
		}
		if len(args) > 0 && args[0] == "usage" {
			return runLicenseUsage(ctx, env, args[1:])
		}
		if len(args) > 0 && args[0] == "release" {
			return runRelease(ctx, env, args[1:])
		}
		return runLicense(env.Stdout, env.Stderr, args, time.Now())
	},
}

const licenseUsage = "usage: controlplane license inspect [--registry FILE] [--root BASE64URL] [--min-version N] [--at RFC3339] LICENSE_FILE"

func runLicense(stdout, stderr io.Writer, args []string, now time.Time) int {
	if len(args) > 0 && args[0] == "dev" {
		return runDevLicense(stdout, stderr, args[1:], now)
	}
	if len(args) == 0 || args[0] != "inspect" {
		fmt.Fprintln(stderr, licenseUsage)
		return 2
	}
	fs := flag.NewFlagSet("license inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	regPath := fs.String("registry", "", "trust registry file; by default the one in the license file")
	rootFlag := fs.String("root", "", "root public key (base64url); by default the roots compiled into this release")
	minVersion := fs.Uint64("min-version", 0, "lowest registry version accepted")
	at := fs.String("at", "", "time of the check (RFC 3339); by default now")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, licenseUsage)
		return 2
	}
	if *at != "" {
		t, err := time.Parse(time.RFC3339, *at)
		if err != nil {
			fmt.Fprintln(stderr, "license inspect: --at is not an RFC 3339 time")
			return 2
		}
		now = t
	}
	var root ed25519.PublicKey
	if *rootFlag != "" {
		k, err := license.ParsePublicKey(*rootFlag)
		if err != nil {
			fmt.Fprintf(stderr, "license inspect: --root: %v\n", err)
			return 2
		}
		root = k
	}
	lic, err := license.ReadLicenseFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "license inspect: license: %v\n", err)
		return 1
	}
	// The file from the customer portal carries its registry (control
	// center ADR-0011); --registry, when given, is checked instead.
	var reg []byte
	if l, r, ok := license.SplitBundle(lic); ok {
		lic, reg = l, r
	}
	if *regPath != "" {
		if reg, err = license.ReadDocument(*regPath); err != nil {
			fmt.Fprintf(stderr, "license inspect: registry: %v\n", err)
			return 1
		}
	}
	if reg == nil {
		fmt.Fprintln(stderr, "license inspect: no registry: give --registry, or the file from the customer portal")
		return 2
	}
	out, err := license.Inspect(reg, lic, root, *minVersion, now)
	if err != nil {
		fmt.Fprintf(stderr, "license inspect: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return 1
	}
	return 0
}

const devLicenseUsage = "usage: controlplane license dev [--edition basic|standard|ultimate --installation ID]"

// runDevLicense prints a development license and its registry, as the body
// of PUT /system/license (ADR-0081). Only a build with the devlicense tag
// can sign them, and only such a build accepts them.
func runDevLicense(stdout, stderr io.Writer, args []string, now time.Time) int {
	fs := flag.NewFlagSet("license dev", flag.ContinueOnError)
	fs.SetOutput(stderr)
	installation := fs.String("installation", "", "bind the license to this installation ID (required with --edition)")
	edition := fs.String("edition", "", "basic, standard or ultimate, with that edition's asset cap; by default the legacy edition enterprise (opens what Ultimate opens)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, devLicenseUsage)
		return 2
	}
	doc, reg, err := license.DevDocuments(now, *installation, license.Edition(*edition))
	if err != nil {
		fmt.Fprintf(stderr, "license dev: %v\n", err)
		return 1
	}
	fmt.Fprintln(stderr, "license dev: a development license, signed with a publicly known key; never use it in production")
	if err := json.NewEncoder(stdout).Encode(struct {
		License  string `json:"license"`
		Registry string `json:"registry"`
	}{string(doc), string(reg)}); err != nil {
		return 1
	}
	return 0
}

// licenseShown is what "license show" prints.
type licenseShown struct {
	InstallationID string `json:"installation_id"`
	Status         string `json:"status"`
	// Tier is the edition the license gives now: community without a
	// valid one.
	Tier string `json:"tier"`
	// Modules are the premium modules the stored license names, sorted,
	// whatever it entitles now (an expired license keeps its modules, read
	// only): `bastionos apply` runs those of the Enterprise archive
	// (ADR-0117). Empty without a license that verifies.
	Modules []string `json:"modules"`
	// License is the stored document as imported, "" when none is.
	License string `json:"license"`
}

// shownModules are the modules of st's license, for licenseShown.
func shownModules(st licensing.State) []string {
	out := []string{}
	if st.License != nil {
		out = append(out, st.License.Modules...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// runLicenseShow prints the installation ID, the edition the stored license
// gives now and the document itself: `bastionos upgrade --edition` sends
// the document and the ID to the Control Center for the Enterprise archive
// (ADR-0098). It needs the database only.
func runLicenseShow(ctx context.Context, env app.CommandEnv, args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(env.Stderr, "usage: controlplane license show")
		return 2
	}
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	ls := licensing.New(db)
	st, err := ls.State(ctx)
	if err != nil {
		env.Logger.Error("license state", "error", err.Error())
		return 1
	}
	doc, err := ls.Document(ctx)
	if err != nil {
		env.Logger.Error("license", "error", err.Error())
		return 1
	}
	return writeJSON(env.Stdout, licenseShown{InstallationID: st.InstallationID.String(), Status: st.Status, Tier: string(st.Tier),
		Modules: shownModules(st), License: string(doc)})
}

// runLicenseUsage prints the usage report the installation would send the
// Control Center (ADR-0133), for an installation without Internet access:
// `bastionos usage export` writes it to a file that the customer uploads
// in the portal. It needs the database only.
func runLicenseUsage(ctx context.Context, env app.CommandEnv, args []string) int {
	if len(args) != 1 || args[0] != "export" {
		fmt.Fprintln(env.Stderr, "usage: controlplane license usage export")
		return 2
	}
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	rep, err := licensing.New(db).UsageReport(ctx, version.Get(Name).Version)
	if err != nil {
		env.Logger.Error("usage report", "error", err.Error())
		return 1
	}
	if rep == nil {
		fmt.Fprintln(env.Stderr, "license usage: no Enterprise license is imported: there is nothing to report")
		return 1
	}
	return writeJSON(env.Stdout, rep)
}

const licenseImportUsage = "usage: controlplane license import [FILE]"

// runLicenseImport imports a license from FILE, or standard input, holding
// the file the customer portal delivers, {"license": ..., "registry": ...}
// (control center ADR-0011, the registry optional), or a bare license. It is the console's import for an operator who has a
// shell on the control plane and no session (an air-gapped installation, a
// test cluster): the same verification, the same refusals, the same audit
// event, with no user behind it. It needs the database only.
func runLicenseImport(ctx context.Context, env app.CommandEnv, stdin io.Reader, args []string) int {
	if len(args) > 1 {
		fmt.Fprintln(env.Stderr, licenseImportUsage)
		return 2
	}
	in := stdin
	if len(args) == 1 && args[0] != "-" {
		f, err := os.Open(args[0]) // #nosec G304 -- command-line argument of the operator (bastionos license import)
		if err != nil {
			fmt.Fprintf(env.Stderr, "license import: %v\n", err)
			return 1
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	// A bundle {"license": ..., "registry": ...} (the customer portal's
	// file, "license dev") or a bare license with the stored registry.
	raw, err := io.ReadAll(io.LimitReader(in, license.MaxBundleSize+1))
	raw = bytes.TrimSpace(raw)
	if err != nil || len(raw) > license.MaxBundleSize || len(raw) == 0 {
		fmt.Fprintln(env.Stderr, "license import: expected the license file from the customer portal, or {\"license\": ..., \"registry\": ...} as from \"license dev\"")
		return 2
	}
	shown := string(raw)
	if lic, _, ok := license.SplitBundle(raw); ok {
		shown = string(lic)
	}
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	st, err := licensing.New(db).Import(ctx, uuid.Nil, raw, nil)
	var refused *licensing.RefusedError
	if errors.As(err, &refused) {
		fmt.Fprintf(env.Stderr, "license import: refused: %s\n", refused.Reason)
		return 1
	}
	if err != nil {
		env.Logger.Error("license import", "error", err.Error())
		return 1
	}
	if license.IsExtension([]byte(shown)) {
		// A grace extension (ADR-0162): show the license it extends.
		doc, err := licensing.New(db).Document(ctx)
		if err != nil {
			env.Logger.Error("license", "error", err.Error())
			return 1
		}
		shown = string(doc)
	}
	return writeJSON(env.Stdout, licenseShown{InstallationID: st.InstallationID.String(), Status: st.Status, Tier: string(st.Tier),
		Modules: shownModules(st), License: shown})
}
