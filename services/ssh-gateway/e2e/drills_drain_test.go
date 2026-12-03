// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The second SSH gateway is stopped as an update or a node drain stops it
// (SIGTERM, ADR-0059). It leaves the load balancer and, after the drain
// delay, takes no new sign-in, while the session open on it goes on. Once
// that session ends, the gateway stops at once. Started again, it is
// stopped a second time with a session left open: the session is ended
// at the shutdown timeout (gateway_shutdown) and its recording stored,
// before the container's stop grace period runs out.
func (d *drill) gatewayDrained(t *testing.T) {
	d.t, d.c.t = t, t
	s := d.shell(d.gw2)
	stop, stopped := d.stopAsync("ssh-gateway-2")
	t.Cleanup(func() { d.run("start ssh-gateway-2") })
	deadline := time.Now().Add(30 * time.Second)
	for exec.Command("sh", "-c", d.compose+" exec -T ssh-gateway-2 service healthcheck").Run() == nil { // #nosec G204 -- test of a local stack
		if time.Now().After(deadline) {
			t.Fatal("ssh-gateway-2 stays ready while it stops")
		}
		time.Sleep(200 * time.Millisecond)
	}
	d.measured("ssh-gateway-2 asked to stop: not ready %s later, it leaves the load balancer", time.Since(stop).Round(time.Millisecond))
	deadline = time.Now().Add(30 * time.Second)
	for sshAnswers(d.gw2) {
		if time.Now().After(deadline) {
			t.Fatal("the stopping gateway still takes new connections")
		}
		time.Sleep(200 * time.Millisecond)
	}
	d.measured("new SSH connection to the stopping gateway: refused %s after the stop (drain delay 5 s)", time.Since(stop).Round(time.Millisecond))
	if took, ok := s.echo("drained-1"); !ok {
		t.Fatalf("the session open on the stopping gateway stopped answering: %q", s.shown.String())
	} else {
		d.measured("session open on the stopping gateway: still answers (%s), %s after the stop", took.Round(time.Millisecond), time.Since(stop).Round(time.Second))
	}
	select {
	case <-stopped:
		t.Fatal("the gateway stopped with a session open, before its shutdown timeout")
	default:
	}
	// The user ends the session, and the client its connection, as
	// OpenSSH does: the gateway counts connections, since a connection
	// without a session can still open one (multiplexing).
	_, _ = s.in.Write([]byte("exit\r"))
	select {
	case <-s.closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not end on exit")
	}
	_ = s.cl.Close()
	ended := time.Now()
	select {
	case <-stopped:
		d.measured("session and connection ended by the user %s after the stop: the gateway stopped %s later, exit code %s",
			ended.Sub(stop).Round(time.Second), time.Since(ended).Round(time.Millisecond), d.exitCode("ssh-gateway-2"))
	case <-time.After(20 * time.Second):
		t.Fatal("the gateway did not stop once its last session ended")
	}
	if code := d.exitCode("ssh-gateway-2"); code != "0" {
		t.Fatalf("the gateway exited with %s, want 0", code)
	}
	if took, err := d.timedDial(d.e.gateway); err != nil {
		t.Fatalf("sign-in through the other gateway: %v", err)
	} else {
		d.measured("new SSH sign-in through the other gateway: succeeded in %s", took.Round(time.Millisecond))
	}

	d.run("start ssh-gateway-2")
	took := d.healthy("ssh-gateway-2", time.Minute)
	d.measured("ssh-gateway-2 started again, healthy in %s", took.Round(time.Second))
	left := d.shell(d.gw2)
	id := d.newest("active")
	stop, stopped = d.stopAsync("ssh-gateway-2")
	select {
	case <-left.closed:
		d.measured("session left open: ended by the gateway %s after the stop", left.at.Sub(stop).Round(time.Second))
	case <-time.After(2 * time.Minute):
		t.Fatal("the session left open was not ended")
	}
	select {
	case <-stopped:
		d.measured("gateway stopped %s after the stop, exit code %s (the stop grace period was not reached)",
			time.Since(stop).Round(time.Second), d.exitCode("ssh-gateway-2"))
	case <-time.After(time.Minute):
		t.Fatal("the gateway did not stop after ending its session")
	}
	if code := d.exitCode("ssh-gateway-2"); code != "0" {
		t.Fatalf("the gateway exited with %s, want 0 (killed at the end of the grace period?)", code)
	}
	deadline = time.Now().Add(time.Minute)
	for {
		var got connectionInfo
		for _, c := range d.connections() {
			if c.ID == id {
				got = c
			}
		}
		if got.Reason == "gateway_shutdown" {
			d.measured("connection recorded as ended by the gateway's shutdown (%s, gateway_shutdown)", got.Status)
			break
		}
		if got.Status != "active" || time.Now().After(deadline) {
			t.Fatalf("connection %s %s, want gateway_shutdown", got.Status, got.Reason)
		}
		time.Sleep(2 * time.Second)
	}
	d.run("start ssh-gateway-2")
	started := time.Now()
	deadline = time.Now().Add(2 * time.Minute)
	for {
		got := d.recordingsOf(id)
		if len(got) == 1 && got[0] == "stored" {
			d.measured("recording of the session ended by the shutdown: stored (reported %s after the gateway started again)",
				time.Since(started).Round(time.Second))
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recording of the session ended by the shutdown: %v", got)
		}
		time.Sleep(2 * time.Second)
	}
	d.healthy("ssh-gateway-2", time.Minute)
}

// stopAsync stops a service as Compose does (SIGTERM, then SIGKILL at its
// stop grace period) and reports when the stop was asked and when it
// returned.
func (d *drill) stopAsync(service string) (time.Time, <-chan struct{}) {
	d.t.Helper()
	cmd := exec.Command("sh", "-c", d.compose+" stop "+service) // #nosec G204 -- test of a local stack
	if err := cmd.Start(); err != nil {
		d.t.Fatalf("stop %s: %v", service, err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	return time.Now(), done
}

// sshAnswers reports whether an SSH server answers at addr with its
// banner. A published port whose listener is closed accepts the
// connection, then closes it.
func sshAnswers(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 8)
	n, _ := io.ReadFull(conn, buf)
	return n == len(buf) && string(buf) == "SSH-2.0-"
}

// exitCode is the exit code of a stopped service's container.
func (d *drill) exitCode(service string) string {
	id := strings.TrimSpace(d.output("ps -aq " + service))
	return strings.TrimSpace(d.dockerOutput("inspect", "-f", "{{.State.ExitCode}}", id))
}
