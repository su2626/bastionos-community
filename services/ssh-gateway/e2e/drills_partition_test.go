// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The second SSH gateway is cut off from both control planes for longer
// than its control-plane loss limit (ADR-0039; 1 minute here, 15 by
// default), while users, the target and object storage still reach it.
// The cut is made in the gateway's own network namespace: a blackhole
// route to each control plane, so the rest of the stack, and the other
// gateway, see nothing.
//
// The gateway leaves the load balancer and refuses sign-ins. An open
// session that types a command line is ended at once: the command cannot
// be recorded (ADR-0025, kept by the product owner on 2026-11-19). An idle
// one stays open until the limit, then is ended (it could no longer be
// terminated by an administrator); the control plane ends the connection
// it no longer hears about (gateway_lost). Once the network is back, the
// gateway is ready again, its late report of the end changes nothing, and
// the recording of the cut session is reported stored.
func (d *drill) gatewayCutOffFromControlPlanes(t *testing.T) {
	d.t, d.c.t = t, t
	limit := lossLimit(t)
	s := d.shell(d.gw2) // stays idle
	id := d.newest("active")
	busy := d.shell(d.gw2)
	gw := strings.TrimSpace(d.output("ps -q ssh-gateway-2"))
	var ips []string
	for _, cp := range []string{"controlplane", "controlplane-2"} {
		cid := strings.TrimSpace(d.output("ps -q " + cp))
		ips = append(ips, strings.Fields(d.dockerOutput("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", cid))...)
	}
	route := func(op string) error {
		script := ""
		for _, ip := range ips {
			script += "ip route " + op + " blackhole " + ip + "/32; "
		}
		return exec.Command("docker", "run", "--rm", "--net", "container:"+gw, "--cap-add", "NET_ADMIN", // #nosec G204 -- test of a local stack
			"alpine:3", "sh", "-c", script).Run()
	}
	if err := route("add"); err != nil {
		t.Fatalf("cutting the gateway off: %v", err)
	}
	t.Cleanup(func() { _ = route("del") })
	cut := time.Now()
	d.measured("ssh-gateway-2 cut off from both control planes (%d addresses), loss limit %s", len(ips), limit)
	deadline := time.Now().Add(time.Minute)
	for {
		if exec.Command("sh", "-c", d.compose+" exec -T ssh-gateway-2 service healthcheck").Run() != nil { // #nosec G204 -- test of a local stack
			d.measured("ssh-gateway-2 not ready %s after the cut: it leaves the load balancer", time.Since(cut).Round(time.Second))
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ssh-gateway-2 stays ready without a control plane")
		}
		time.Sleep(time.Second)
	}
	start := time.Now()
	if _, ok := busy.echo("cut-off-1"); ok {
		t.Fatal("a command line ran unrecorded through a gateway without a control plane")
	}
	select {
	case <-busy.closed:
		d.measured("open session that types a command line: its channel ended in %s, output not shown (the command cannot be recorded)",
			busy.at.Sub(start).Round(time.Millisecond))
	case <-time.After(30 * time.Second):
		t.Fatal("the session that typed a command line is still open")
	}
	if took, err := d.timedDial(d.gw2); err == nil {
		t.Fatal("a sign-in succeeded through a gateway without a control plane")
	} else {
		d.measured("new SSH sign-in through the cut-off gateway: refused in %s", took.Round(time.Millisecond))
	}
	if took, err := d.timedDial(d.e.gateway); err != nil {
		t.Fatalf("sign-in through the other gateway: %v", err)
	} else {
		d.measured("new SSH sign-in through the other gateway: succeeded in %s", took.Round(time.Millisecond))
	}
	select {
	case <-s.closed:
		ended := s.at.Sub(cut)
		// The gateway counts from its last answered heartbeat, up to one
		// heartbeat interval (5 s) before the cut, and the cut itself
		// takes a moment to set up.
		if ended < limit-10*time.Second {
			t.Fatalf("the session ended %s after the cut, before the loss limit", ended.Round(time.Second))
		}
		d.measured("idle open session ended by the gateway %s after the cut (limit %s)", ended.Round(time.Second), limit)
	case <-time.After(limit + time.Minute):
		t.Fatalf("the session is still open %s after the cut", time.Since(cut).Round(time.Second))
	}
	deadline = time.Now().Add(4 * time.Minute)
	for {
		var got connectionInfo
		for _, c := range d.connections() {
			if c.ID == id {
				got = c
			}
		}
		if got.Status == "failed" && got.Reason == "gateway_lost" {
			d.measured("connection ended by the control plane (gateway_lost) %s after the cut", time.Since(cut).Round(time.Second))
			break
		}
		if got.Status != "active" && got.Status != "authorized" {
			t.Fatalf("connection %s %s, want failed gateway_lost", got.Status, got.Reason)
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection still %s %s after the cut", got.Status, got.Reason)
		}
		time.Sleep(5 * time.Second)
	}
	if err := route("del"); err != nil {
		t.Fatalf("restoring the network: %v", err)
	}
	healed := time.Now()
	d.measured("network back after %s", healed.Sub(cut).Round(time.Second))
	took := d.healthy("ssh-gateway-2", time.Minute)
	d.measured("ssh-gateway-2 healthy again %s after the network came back", took.Round(time.Second))
	deadline = time.Now().Add(2 * time.Minute)
	for {
		took, err := d.timedDial(d.gw2)
		if err == nil {
			d.measured("new SSH sign-in through ssh-gateway-2 succeeded %s after the network came back (sign-in took %s)",
				time.Since(healed).Round(time.Second), took.Round(time.Millisecond))
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no sign-in through ssh-gateway-2 after the network came back: %v", err)
		}
		time.Sleep(2 * time.Second)
	}
	deadline = time.Now().Add(3 * time.Minute)
	for {
		got := d.recordingsOf(id)
		if len(got) == 1 {
			if got[0] != "stored" {
				t.Fatalf("recording of the cut session: %s", got[0])
			}
			d.measured("recording of the cut session reported stored %s after the network came back", time.Since(healed).Round(time.Second))
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("recording of the cut session not reported after the network came back")
		}
		time.Sleep(2 * time.Second)
	}
	for _, c := range d.connections() {
		if c.ID == id && (c.Status != "failed" || c.Reason != "gateway_lost") {
			t.Fatalf("the gateway's late report changed the connection: %s %s", c.Status, c.Reason)
		}
	}
	d.measured("the gateway's late report of the end changed nothing: still failed, gateway_lost")
}

// lossLimit is the gateways' loss limit set by scripts/ha-drills.sh.
func lossLimit(t *testing.T) time.Duration {
	t.Helper()
	v := strings.TrimSpace(os.Getenv("BASTION_SSH_CONTROLPLANE_LOSS_LIMIT"))
	if v == "" {
		t.Skip("BASTION_SSH_CONTROLPLANE_LOSS_LIMIT not shortened: run scripts/ha-drills.sh")
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 || d > 5*time.Minute {
		t.Skipf("BASTION_SSH_CONTROLPLANE_LOSS_LIMIT=%q: too long for a drill", v)
	}
	return d
}
