// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The machine restarts (ADR-0051). Every running container of the stack is
// killed at once, as when the power goes, then all are started again
// together, in no order, as Docker does at boot with its restart policies:
// the one-shot jobs (migrations, OpenBao's bootstrap) do not run again.
// With nothing done by hand, the stack must come back with what it held:
// the account's password (OpenBao's KV), the recording of an earlier
// session (object storage, and its key in OpenBao's Transit), sign-ins.
func (d *drill) stackRestarted(t *testing.T) {
	d.t, d.c.t = t, t

	// Before: a session, recorded, its recording stored.
	s := d.shell(d.e.gateway)
	before := d.newest("active")
	if _, ok := s.echo("before-the-restart"); !ok {
		t.Fatalf("no answer before the restart: %q", s.shown.String())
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
			t.Fatalf("recording before the restart: %v", got)
		}
		time.Sleep(2 * time.Second)
	}

	// The power goes, then comes back.
	ids := strings.Fields(d.output("ps -q"))
	if len(ids) < 5 {
		t.Fatalf("running containers: %v", ids)
	}
	d.docker(append([]string{"kill"}, ids...)...)
	killed := time.Now()
	// guacd lives in its gateway's network namespace (network_mode:
	// service:...): started before the gateway, it is refused. Docker
	// starts it again on its own after a reboot (restart policy); here
	// the ones refused are started again once the others run.
	if out, err := exec.Command("docker", append([]string{"start"}, ids...)...).CombinedOutput(); err != nil { // #nosec G204 -- test of a local stack
		d.measured("first start: %s", strings.TrimSpace(lastLine(string(out))))
		time.Sleep(3 * time.Second)
		d.docker(append([]string{"start"}, ids...)...)
	}
	d.measured("%d containers killed at once, then started together in no order", len(ids))

	// Everything back, with every check ok (OpenBao unsealed on its own).
	if took, ok := d.ready(d.e.api+"/readyz", 5*time.Minute); !ok {
		t.Fatalf("control plane not ready %s after the restart", took.Round(time.Second))
	}
	r := d.waitReady(5 * time.Minute)
	d.measured("control plane ready with every check ok (%v) %s after the restart", r.Checks, time.Since(killed).Round(time.Second))

	// Sign-ins work again: the account's password is still in OpenBao.
	deadline = time.Now().Add(3 * time.Minute)
	for {
		took, err := d.timedDial(d.e.gateway)
		if err == nil {
			d.measured("SSH sign-in with the stored password: succeeded %s after the restart (took %s)",
				time.Since(killed).Round(time.Second), took.Round(time.Millisecond))
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no SSH sign-in after the restart: %v", err)
		}
		time.Sleep(2 * time.Second)
	}
	if _, err := d.timedDial(d.gw2); err != nil {
		t.Fatalf("no SSH sign-in through the second gateway after the restart: %v", err)
	}

	// The console: its session survives if it is kept; otherwise sign in again.
	if !d.consoleWorks() {
		admin, _, _ := strings.Cut(d.login, "#")
		d.c.login(admin, d.password)
		var verified sessionInfo
		d.c.call(http.MethodPost, "/auth/mfa/verify", map[string]string{"code": d.app.code(t)}, http.StatusOK, &verified)
		d.c.csrf = verified.CSRF
		d.measured("console session lost with the restart: signed in again")
	} else {
		d.measured("console session kept over the restart")
	}

	// The earlier recording still replays: its object and its key are kept.
	cast := d.c.raw(http.MethodGet, d.base+"/connections/"+before+"/recordings/1", http.StatusOK)
	if !strings.Contains(cast, "before-the-restart") {
		t.Fatalf("recording made before the restart: %q", cast)
	}
	d.measured("recording made before the restart: replayed")

	// A new session is recorded and stored.
	s = d.shell(d.e.gateway)
	after := d.newest("active")
	if _, ok := s.echo("after-the-restart"); !ok {
		t.Fatalf("no answer after the restart: %q", s.shown.String())
	}
	_, _ = s.in.Write([]byte("exit\r"))
	<-s.closed
	deadline = time.Now().Add(2 * time.Minute)
	for got := d.recordingsOf(after); len(got) != 1 || got[0] != "stored"; got = d.recordingsOf(after) {
		if time.Now().After(deadline) {
			t.Fatalf("recording after the restart: %v", got)
		}
		time.Sleep(2 * time.Second)
	}
	d.measured("new session after the restart: recorded and stored")
}

// output runs a Compose command of the stack and returns what it prints.
func (d *drill) output(args string) string {
	d.t.Helper()
	out, err := exec.Command("sh", "-c", d.compose+" "+args).Output() // #nosec G204 -- test of a local stack
	if err != nil {
		d.t.Fatalf("%s: %v", args, err)
	}
	return string(out)
}

// lastLine is the last non-empty line of s.
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

func (d *drill) docker(args ...string) {
	d.t.Helper()
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil { // #nosec G204 -- test of a local stack
		d.t.Fatalf("docker %s: %v\n%s", args[0], err, out)
	}
}

// consoleWorks reports whether the console's session still answers.
func (d *drill) consoleWorks() bool {
	req, err := http.NewRequestWithContext(d.t.Context(), http.MethodGet, d.c.base+"/api/v1"+d.base+"/connections?limit=1", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Cookie", d.c.cookie)
	resp, err := d.c.http().Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
