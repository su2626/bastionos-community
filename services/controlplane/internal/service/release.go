// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	"github.com/su2626/bastionos/services/controlplane/internal/release"
)

const releaseUsage = `usage:
  controlplane license release fetch --control-center URL --version VERSION --out DIR
  controlplane license release verify --version VERSION DIR`

// runRelease fetches (through the Control Center, with the stored license)
// or verifies (a directory downloaded from the portal) the Enterprise
// archive of a version, for bastionos upgrade --edition (ADR-0098 §6). It
// prints the version and the archive's file name on the first line, then
// one line per image: its name and its Docker image ID (the config
// digest), then one line "store NAME ID" per other ID a containerd image
// store gives that image once loaded, read from the checked archive
// (ADR-0158). A CLI before 1.6.3 ignores those lines: their first word is
// not an image name.
func runRelease(ctx context.Context, env app.CommandEnv, args []string) int {
	if len(args) == 0 || (args[0] != "fetch" && args[0] != "verify") {
		fmt.Fprintln(env.Stderr, releaseUsage)
		return 2
	}
	fs := flag.NewFlagSet("license release "+args[0], flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	cc := fs.String("control-center", "", "the Control Center's address")
	version := fs.String("version", "", "the installation's version (a release, or main)")
	out := fs.String("out", "", "directory the files are written to")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	v, err := release.Channel(*version)
	if err != nil {
		fmt.Fprintf(env.Stderr, "license release: %v\n", err)
		return 2
	}
	var m release.Manifest
	dir := *out
	if args[0] == "verify" {
		if fs.NArg() != 1 {
			fmt.Fprintln(env.Stderr, releaseUsage)
			return 2
		}
		dir = fs.Arg(0)
		m, err = release.VerifyDir(dir, v)
	} else {
		if *cc == "" || *out == "" || fs.NArg() != 0 {
			fmt.Fprintln(env.Stderr, releaseUsage)
			return 2
		}
		t := outboundTransport(env.Config)
		if err := env.Config.Err(); err != nil {
			fmt.Fprintf(env.Stderr, "license release: %v\n", err)
			return 1
		}
		m, err = fetchRelease(ctx, env, release.Fetcher{ControlCenter: *cc, Client: &http.Client{Timeout: 30 * time.Minute, Transport: t}}, v, *out)
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "license release: %v\n", err)
		return 1
	}
	stores, err := release.StoreDigests(filepath.Join(dir, m.Archive), m)
	if err != nil {
		fmt.Fprintf(env.Stderr, "license release: %v\n", err)
		return 1
	}
	printRelease(env.Stdout, m, stores)
	return 0
}

func fetchRelease(ctx context.Context, env app.CommandEnv, f release.Fetcher, v, dir string) (release.Manifest, error) {
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return release.Manifest{}, errors.New("database unavailable")
	}
	defer db.Close()
	ls := licensing.New(db)
	st, err := ls.State(ctx)
	if err != nil {
		return release.Manifest{}, err
	}
	doc, err := ls.Document(ctx)
	if err != nil {
		return release.Manifest{}, err
	}
	return f.Fetch(ctx, doc, st.InstallationID.String(), v, dir)
}

func printRelease(w io.Writer, m release.Manifest, stores map[string][]string) {
	fmt.Fprintf(w, "%s %s\n", m.Version, m.Archive)
	for _, im := range m.Images {
		fmt.Fprintf(w, "%s %s\n", im.Name, im.ID)
	}
	for _, im := range m.Images {
		for _, id := range stores[im.Name] {
			fmt.Fprintf(w, "store %s %s\n", im.Name, id)
		}
	}
}
