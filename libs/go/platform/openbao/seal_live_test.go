// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestLiveSeal seals and opens real OpenBao containers. Run by
// scripts/openbao-seal-test.sh, which makes them:
//
//	BASTION_TEST_SEAL_CONTAINERS  their names, one per node
//	BASTION_TEST_SEAL_KEYS        a file of unseal keys; empty for the
//	                              bundled OpenBao, which a restart opens
//	BASTION_OPENBAO_*             the control plane's configuration
func TestLiveSeal(t *testing.T) {
	containers := strings.Fields(os.Getenv("BASTION_TEST_SEAL_CONTAINERS"))
	if len(containers) == 0 {
		t.Skip("BASTION_TEST_SEAL_CONTAINERS not set")
	}
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "BASTION_OPENBAO_") {
			env[k] = v
		}
	}
	cfg, err := load(env)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(cfg, "controlplane", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	docker := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput(); err != nil { // #nosec G204 -- a test's own containers
			t.Fatalf("docker %s: %v %s", strings.Join(args, " "), err, out)
		}
	}
	const secret = "orgs/live-seal/test"
	reads := func() error {
		s, err := c.KV().Get(ctx, secret)
		if err == nil && s.Data["value"] != "kept" {
			err = errors.New("another value")
		}
		return err
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(90 * time.Second); !ok(); time.Sleep(time.Second) {
			if time.Now().After(end) {
				st, err := c.SealStatus(ctx)
				t.Fatalf("%s: %+v %v", what, st, err)
			}
		}
	}
	seal := func() error {
		sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		return c.Seal(sctx)
	}
	whole := func() bool {
		st, err := c.SealStatus(ctx)
		return err == nil && st.Sealed && !st.Partial
	}
	open := func() bool {
		st, err := c.SealStatus(ctx)
		return err == nil && !st.Sealed
	}

	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	if can, err := c.CanSeal(ctx); err != nil || !can {
		t.Fatalf("the control plane may not seal: %v %v", can, err)
	}
	if _, err := c.KV().Put(ctx, secret, map[string]any{"value": "kept"}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := seal(); err != nil || !whole() || reads() == nil {
		t.Fatalf("seal: %v", err)
	}
	t.Logf("%d node(s) sealed in %s", len(containers), time.Since(start).Round(100*time.Millisecond))

	keys := os.Getenv("BASTION_TEST_SEAL_KEYS")
	last := containers[len(containers)-1]
	if keys == "" {
		// The host of one node restarts while the freeze lasts: it opens,
		// and is sealed again.
		docker("restart", last)
		until("a restarted node does not open", func() bool { return !whole() && seal() == nil })
		if !whole() {
			t.Fatal("not sealed again")
		}
		t.Log("a node restarted during the freeze: sealed again")
		if len(containers) > 1 {
			for _, n := range containers {
				docker("restart", n)
			}
			until("no secret after the restart", func() bool { return open() && c.Login(ctx) == nil && reads() == nil })
			// A node out of reach when the freeze is asked. It must hold the
			// token first: back alone, it checks it against its own copy.
			caughtUp(ctx, t, c)
			docker("stop", last)
			var n *NodesOpenError
			if err := seal(); !errors.As(err, &n) || n.Open != 0 || n.Unchecked != 1 || whole() {
				t.Fatalf("a node out of reach: %v", err)
			}
			docker("start", last)
			until("the node that came back is not sealed", func() bool { return seal() == nil && whole() })
			t.Log("a node out of reach during the freeze: said so, sealed once back")
		}
		for _, n := range containers {
			docker("restart", n)
		}
	} else {
		raw, err := os.ReadFile(keys) // #nosec G304 -- the test's own file
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range strings.Fields(string(raw)) {
			if _, err := c.Unseal(ctx, k); err != nil {
				t.Fatal(err)
			}
		}
	}
	until("no secret after opening again", func() bool { return open() && c.Login(ctx) == nil && reads() == nil })
	t.Log("open again, the secret reads as before")
}

// caughtUp waits until every node has applied all that the cluster has
// committed.
func caughtUp(ctx context.Context, t *testing.T, c *Client) {
	t.Helper()
	index := func(addr string) (committed, applied uint64) {
		nc, err := c.at(addr, false)
		if err != nil {
			t.Fatal(err)
		}
		l, err := nc.Sys().LeaderWithContext(ctx)
		if err != nil {
			return 0, 0
		}
		return l.RaftCommittedIndex, l.RaftAppliedIndex
	}
	var want uint64
	for _, a := range c.cfg.Nodes {
		committed, _ := index(a)
		want = max(want, committed)
	}
	if want == 0 {
		t.Fatal("no node says what the cluster has committed")
	}
	for _, a := range c.cfg.Nodes {
		for end := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			_, applied := index(a)
			if applied >= want {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("%s is behind: %d of %d", a, applied, want)
			}
		}
	}
}
