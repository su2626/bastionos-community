// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The stack is backed up, its data is lost, and it is restored into a stack
// with empty volumes (ADR-0055): scripts/compose-backup.sh, its secrets
// encrypted with a passphrase, then every
// container and volume of the stack removed (as on a new machine that only
// has the backup), then scripts/compose-restore.sh. With nothing else done, the
// stack must come back with what it held: the console's accounts
// (PostgreSQL), the account's password (OpenBao's KV), the recording of an
// earlier session (object storage, and its key in OpenBao's Transit).
func (d *drill) restoredFromBackup(t *testing.T) {
	d.t, d.c.t = t, t
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}

	// Before: a session, recorded, its recording stored.
	s := d.shell(d.e.gateway)
	before := d.newest("active")
	if _, ok := s.echo("before-the-backup"); !ok {
		t.Fatalf("no answer before the backup: %q", s.shown.String())
	}
	_, _ = s.in.Write([]byte("exit\r"))
	select {
	case <-s.closed:
	case <-time.After(20 * time.Second):
		t.Fatal("the shell did not end")
	}
	deadline := time.Now().Add(2 * time.Minute)
	for got := d.recordingsOf(before); len(got) != 1 || got[0] != "stored"; got = d.recordingsOf(before) {
		if time.Now().After(deadline) {
			t.Fatalf("recording before the backup: %v", got)
		}
		time.Sleep(2 * time.Second)
	}

	// The backup, while the stack runs, its secrets encrypted with a
	// passphrase kept apart.
	keep := t.TempDir()
	passphrase := filepath.Join(keep, "passphrase")
	if err := os.WriteFile(passphrase, []byte("drill passphrase, kept in a vault\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "backup")
	started := time.Now()
	d.script(root, "compose-backup.sh", passphrase, dir)
	d.measured("backup taken in %s while the stack ran", time.Since(started).Round(time.Second))
	if _, err := os.Stat(filepath.Join(dir, "secrets.tar")); err == nil {
		t.Fatal("the backup holds its secrets in clear")
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "secrets.tar.gpg")); err != nil || strings.Contains(string(raw), "postgres_password") {
		t.Fatalf("secrets of the backup not encrypted: %v", err)
	}
	// The manifest the restore trusts: encrypted with the passphrase.
	if raw, err := os.ReadFile(filepath.Join(dir, "MANIFEST.gpg")); err != nil || strings.Contains(string(raw), "postgres.dump") {
		t.Fatalf("the backup holds no authenticated manifest: %v", err)
	}

	// Everything lost but the backup: every container of BastionOS and its
	// dependencies, and every volume. The test targets stay (a new host key
	// would rightly be refused).
	project := strings.TrimSpace(d.output(`ps -q postgres | head -1 | xargs docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}'`))
	var stack []string
	for _, svc := range strings.Fields(d.output("config --services")) {
		if !strings.HasSuffix(svc, "-target") && svc != "jump-host" {
			stack = append(stack, svc)
		}
	}
	d.run("rm -sfv " + strings.Join(stack, " "))
	volumes := strings.Fields(d.dockerOutput("volume", "ls", "-q", "--filter", "label=com.docker.compose.project="+project))
	if len(volumes) < 4 {
		t.Fatalf("volumes of %s: %v", project, volumes)
	}
	d.docker(append([]string{"volume", "rm"}, volumes...)...)
	lost := time.Now()
	d.measured("%d containers and %d volumes removed (%s)", len(stack), len(volumes), strings.Join(volumes, ", "))
	// With a wrong passphrase, the restore stops before writing anything.
	wrong := filepath.Join(keep, "wrong")
	if err := os.WriteFile(wrong, []byte("not the passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := d.scriptErr(root, "compose-restore.sh", wrong, dir); err == nil || !strings.Contains(out, "wrong passphrase") {
		t.Fatalf("restore with a wrong passphrase: %v\n%s", err, out)
	}
	d.measured("restore with a wrong passphrase: refused before anything was written")
	started = time.Now()
	d.script(root, "compose-restore.sh", passphrase, dir)
	d.measured("every container and volume removed, then restored from the backup in %s", time.Since(started).Round(time.Second))

	if took, ok := d.ready(d.e.api+"/readyz", 5*time.Minute); !ok {
		t.Fatalf("control plane not ready %s after the restore", took.Round(time.Second))
	}
	r := d.waitReady(5 * time.Minute)
	d.measured("control plane ready with every check ok (%v) %s after the data was lost", r.Checks, time.Since(lost).Round(time.Second))

	// Sign-ins: the account's password came back with OpenBao's snapshot.
	deadline = time.Now().Add(3 * time.Minute)
	for {
		_, err := d.timedDial(d.e.gateway)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no SSH sign-in after the restore: %v", err)
		}
		time.Sleep(2 * time.Second)
	}
	if _, err := d.timedDial(d.gw2); err != nil {
		t.Fatalf("no SSH sign-in through the second gateway after the restore: %v", err)
	}
	d.measured("SSH sign-in with the account's stored password through both gateways after the restore")

	// The console: the drill's administrator came back with PostgreSQL.
	if !d.consoleWorks() {
		admin, _, _ := strings.Cut(d.login, "#")
		d.c.login(admin, d.password)
		var verified sessionInfo
		d.c.call(http.MethodPost, "/auth/mfa/verify", map[string]string{"code": d.app.code(t)}, http.StatusOK, &verified)
		d.c.csrf = verified.CSRF
		d.measured("console: signed in again with the restored password and second factor")
	}

	// The earlier recording replays: its row, its object and its key are back.
	cast := d.c.raw(http.MethodGet, d.base+"/connections/"+before+"/recordings/1", http.StatusOK)
	if !strings.Contains(cast, "before-the-backup") {
		t.Fatalf("recording made before the backup: %q", cast)
	}
	d.measured("recording made before the backup: replayed after the restore")

	// A new session is recorded and stored.
	s = d.shell(d.e.gateway)
	after := d.newest("active")
	if _, ok := s.echo("after-the-restore"); !ok {
		t.Fatalf("no answer after the restore: %q", s.shown.String())
	}
	_, _ = s.in.Write([]byte("exit\r"))
	<-s.closed
	deadline = time.Now().Add(2 * time.Minute)
	for got := d.recordingsOf(after); len(got) != 1 || got[0] != "stored"; got = d.recordingsOf(after) {
		if time.Now().After(deadline) {
			t.Fatalf("recording after the restore: %v", got)
		}
		time.Sleep(2 * time.Second)
	}
	d.measured("new session after the restore: recorded and stored")
}

func (d *drill) dockerOutput(args ...string) string {
	d.t.Helper()
	out, err := exec.Command("docker", args...).Output() // #nosec G204 -- test of a local stack
	if err != nil {
		d.t.Fatalf("docker %s: %v", args[0], err)
	}
	return string(out)
}

// script runs one of the repository's backup scripts against the drill's
// stack, with the backup passphrase in the file passphrase.
func (d *drill) script(root, name, passphrase string, args ...string) {
	d.t.Helper()
	if out, err := d.scriptErr(root, name, passphrase, args...); err != nil {
		d.t.Fatalf("%s: %v\n%s", name, err, out)
	}
}

func (d *drill) scriptErr(root, name, passphrase string, args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(root, "scripts", name), args...) // #nosec G204 -- test of a local stack
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "BASTION_COMPOSE="+d.compose, "BASTION_BACKUP_PASSPHRASE_FILE="+passphrase)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
