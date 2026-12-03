// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"slices"
	"testing"
	"time"
)

// An SSH gateway is killed while a recording waits for object storage and
// while a session is open (ADR-0052). When it starts again, it uploads the
// waiting recording and reports it stored, and reports the cut one failed
// (its end is missing), instead of losing both.
func (d *drill) gatewayRestartedWithRecordings(t *testing.T) {
	d.t, d.c.t = t, t

	// A recording waiting for object storage.
	waiting := d.shell(d.e.gateway)
	first := d.newest("active")
	d.run("stop seaweedfs")
	t.Cleanup(func() { d.run("start seaweedfs") })
	if _, ok := waiting.echo("waiting-for-storage"); !ok {
		t.Fatalf("no answer: %q", waiting.shown.String())
	}
	_, _ = waiting.in.Write([]byte("exit\r"))
	select {
	case <-waiting.closed:
	case <-time.After(20 * time.Second):
		t.Fatal("the shell did not end")
	}
	time.Sleep(10 * time.Second) // past the quick upload attempts
	if got := d.recordingsOf(first); len(got) != 0 {
		t.Fatalf("recording reported while object storage is down: %v", got)
	}

	// A session open when the gateway is killed.
	open := d.shell(d.e.gateway)
	second := d.newest("active")
	if _, ok := open.echo("cut-by-the-kill"); !ok {
		t.Fatalf("no answer: %q", open.shown.String())
	}
	d.run("kill ssh-gateway")
	t.Cleanup(func() { d.run("start ssh-gateway") })
	killed := time.Now()
	d.run("start seaweedfs")
	d.run("start ssh-gateway")
	d.measured("SSH gateway killed with one recording waiting for object storage and one session open; started again with object storage")

	deadline := time.Now().Add(3 * time.Minute)
	var a, b []string
	for {
		a, b = d.recordingsOf(first), d.recordingsOf(second)
		if len(a) == 1 && len(b) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the restart: waiting recording %v, cut recording %v", a, b)
		}
		time.Sleep(2 * time.Second)
	}
	if a[0] != "stored" {
		t.Fatalf("the recording that waited for object storage: %s", a[0])
	}
	if !slices.Equal(b, []string{"failed"}) {
		t.Fatalf("the recording cut by the kill: %v", b)
	}
	d.measured("recording that waited for object storage: stored, reported %s after the kill", time.Since(killed).Round(time.Second))
	d.measured("recording cut by the kill: reported failed (its end is missing), encrypted file kept on the gateway")
	d.waitReady(time.Minute)
}
