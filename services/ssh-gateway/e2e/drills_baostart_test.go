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

// A control plane replica and an SSH gateway replica restart while OpenBao
// does not answer (ADR-0057). They start anyway, degraded, instead of
// failing their start in a loop: ready, sign-ins refused (fail closed),
// the console answering. Once OpenBao answers again, they log in, pass
// their preflight check, and sign-ins through the restarted gateway work.
func (d *drill) openBaoLostAtStart(t *testing.T) {
	d.t, d.c.t = t, t
	d.run("pause openbao")
	t.Cleanup(func() { _ = exec.Command("sh", "-c", d.compose+" unpause openbao").Run() }) // #nosec G204 -- test of a local stack; already unpaused when the drill went through
	paused := time.Now()
	replicas := []string{"controlplane-2", "ssh-gateway-2"}
	restarts := map[string]string{}
	for _, r := range replicas {
		restarts[r] = d.restartCount(r)
	}
	d.run("restart " + strings.Join(replicas, " "))
	restarted := time.Now()
	for _, r := range replicas {
		took := d.healthy(r, 2*time.Minute)
		d.measured("%s restarted without OpenBao: ready (degraded) %s after its restart", r, took.Round(time.Second))
	}
	// A start that failed would be restarted by Docker (restart: unless-stopped).
	time.Sleep(20 * time.Second)
	for _, r := range replicas {
		if got := d.restartCount(r); got != restarts[r] {
			t.Fatalf("%s restarted by Docker (%s, was %s): its start failed", r, got, restarts[r])
		}
	}
	d.measured("no start failed, no restart loop, %s after the restart", time.Since(restarted).Round(time.Second))
	if took, err := d.timedDial(d.gw2); err == nil {
		t.Fatal("a sign-in succeeded through the restarted gateway without OpenBao")
	} else {
		d.measured("new SSH sign-in through the restarted gateway: refused in %s (%v)", took.Round(time.Millisecond), err)
	}
	start := time.Now()
	d.c.call(http.MethodGet, d.base+"/connections?limit=1", nil, http.StatusOK, nil)
	d.measured("console request: answered in %s", time.Since(start).Round(time.Millisecond))
	d.run("unpause openbao")
	unpaused := time.Now()
	d.measured("OpenBao unreachable for %s", unpaused.Sub(paused).Round(time.Second))
	deadline := time.Now().Add(2 * time.Minute)
	for {
		took, err := d.timedDial(d.gw2)
		if err == nil {
			d.measured("new SSH sign-in through the restarted gateway succeeded %s after OpenBao answered again (sign-in took %s)",
				time.Since(unpaused).Round(time.Second), took.Round(time.Millisecond))
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no sign-in through the restarted gateway after OpenBao came back: %v", err)
		}
		time.Sleep(2 * time.Second)
	}
	for _, r := range replicas {
		logs := d.output("logs --since " + paused.UTC().Format(time.RFC3339) + " " + r)
		if !strings.Contains(logs, "starting degraded") || !strings.Contains(logs, "openbao preflight passed") {
			t.Fatalf("%s: no degraded start followed by a preflight check in its logs:\n%s", r, tail(logs, 20))
		}
		if got := d.restartCount(r); got != restarts[r] {
			t.Fatalf("%s restarted by Docker after OpenBao came back (%s, was %s)", r, got, restarts[r])
		}
	}
	d.measured("both restarted replicas: logged in and passed their preflight check once OpenBao answered")
	d.waitReady(time.Minute)
}

// restartCount is how many times Docker restarted the service's container.
func (d *drill) restartCount(service string) string {
	d.t.Helper()
	id := strings.TrimSpace(d.output("ps -q " + service))
	return strings.TrimSpace(d.dockerOutput("inspect", "-f", "{{.RestartCount}}", id))
}

// healthy waits until the service's container reports healthy, and
// returns how long it took.
func (d *drill) healthy(service string, within time.Duration) time.Duration {
	d.t.Helper()
	start := time.Now()
	for {
		id := strings.TrimSpace(d.output("ps -q " + service))
		if id != "" && strings.TrimSpace(d.dockerOutput("inspect", "-f", "{{.State.Health.Status}}", id)) == "healthy" {
			return time.Since(start)
		}
		if time.Since(start) > within {
			d.t.Fatalf("%s not healthy within %s", service, within)
		}
		time.Sleep(time.Second)
	}
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
