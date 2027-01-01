// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// sealCluster is a cluster of nodes, each with its own address, and the
// address BastionOS is given.
type sealCluster struct {
	fakeBao
	mu     sync.Mutex
	nodes  []*sealNode
	typ    string
	denied bool // no right to seal
	hidden bool // no right to list the nodes
	// balanced sends the shared address to the first open node, and answers
	// 503 once none is, as a load balancer does; otherwise it is always the
	// first node.
	balanced   bool
	configured []string // BASTION_OPENBAO_NODES
}

type sealNode struct {
	addr     string
	sealed   bool
	seals    int
	progress int
	key      string // last unseal key
}

func newSealCluster(t *testing.T, n int) *sealCluster {
	s := &sealCluster{typ: "shamir"}
	for range n {
		node := &sealNode{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Vault-Token") != "" && r.URL.Path != "/v1/sys/seal" {
				t.Errorf("a node got the token for %s", r.URL.Path)
			}
			s.serve(node, w, r)
		}))
		t.Cleanup(srv.Close)
		node.addr = srv.URL
		s.nodes = append(s.nodes, node)
	}
	return s
}

func (s *sealCluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	node := s.nodes[0]
	if s.balanced {
		i := slices.IndexFunc(s.nodes, func(n *sealNode) bool { return !n.sealed })
		if i < 0 {
			s.mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		node = s.nodes[i]
	}
	s.mu.Unlock()
	s.serve(node, w, r)
}

func (s *sealCluster) serve(n *sealNode, w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := func() {
		_ = json.NewEncoder(w).Encode(map[string]any{"type": s.typ, "sealed": n.sealed, "t": 2, "n": 3, "progress": n.progress, "storage_type": "raft"})
	}
	switch r.URL.Path {
	case "/v1/sys/seal":
		if s.denied {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied for token s.secret"]}`))
			return
		}
		// Accepted on a sealed node too, as OpenBao does.
		n.sealed = true
		n.seals++
		w.WriteHeader(http.StatusNoContent)
	case "/v1/sys/ha-status":
		switch {
		case n.sealed:
			w.WriteHeader(http.StatusServiceUnavailable)
		case s.hidden:
			w.WriteHeader(http.StatusForbidden)
		default:
			var nodes []map[string]any
			for _, n := range s.nodes {
				nodes = append(nodes, map[string]any{"api_address": n.addr})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"nodes": nodes})
		}
	case "/v1/sys/seal-status":
		status()
	case "/v1/sys/unseal":
		var in struct {
			Key string `json:"key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Key == "wrong" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["invalid key wrong"]}`))
			return
		}
		// A key given twice counts once: a node may have two addresses.
		if n.sealed && in.Key != n.key {
			n.key = in.Key
			if n.progress++; n.progress >= 2 {
				n.progress, n.key, n.sealed = 0, "", false
			}
		}
		status()
	default:
		s.mu.Unlock()
		s.fakeBao.ServeHTTP(w, r)
		s.mu.Lock()
	}
}

func (s *sealCluster) client(t *testing.T) *Client {
	t.Helper()
	c := testClientOn(t, s, &s.fakeBao, "controlplane")
	c.cfg.Nodes = s.configured
	if err := c.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	return c
}

func fastSeal(t *testing.T) {
	oldSettle, oldPause := sealSettle, sealPause
	sealSettle, sealPause = 60*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { sealSettle, sealPause = oldSettle, oldPause })
}

func (s *sealCluster) allSealed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !slices.ContainsFunc(s.nodes, func(n *sealNode) bool { return !n.sealed })
}

func TestSealAndUnseal(t *testing.T) {
	fastSeal(t)
	ctx := t.Context()
	for name, tc := range map[string]struct {
		nodes      int
		balanced   bool
		typ        string
		hidden     bool
		configured bool
	}{
		"one node":                         {nodes: 1, typ: "shamir"},
		"three nodes, the address of one":  {nodes: 3, typ: "shamir"},
		"three nodes, a load balancer":     {nodes: 3, typ: "shamir", balanced: true},
		"bundled, one host":                {nodes: 1, typ: "static", hidden: true, configured: true},
		"bundled, three hosts":             {nodes: 3, typ: "static"},
		"three nodes the deployment lists": {nodes: 3, typ: "shamir", hidden: true, configured: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSealCluster(t, tc.nodes)
			s.balanced, s.typ, s.hidden = tc.balanced, tc.typ, tc.hidden
			if tc.configured {
				for _, n := range s.nodes {
					s.configured = append(s.configured, n.addr)
				}
			}
			c := s.client(t)
			if st, err := c.SealStatus(ctx); err != nil || st.Sealed || st.Partial || st.SelfUnsealing != (tc.typ == "static") || st.Threshold != 2 {
				t.Fatalf("status: %+v %v", st, err)
			}
			if err := c.Seal(ctx); err != nil {
				t.Fatal(err)
			}
			if !s.allSealed() {
				t.Fatal("a node is still open")
			}
			if st, err := c.SealStatus(ctx); err != nil || !st.Sealed || st.Partial {
				t.Fatalf("status after: %+v %v", st, err)
			}

			// A node opened again (its host restarted): no longer sealed
			// whole, and sealed again on demand.
			last := s.nodes[len(s.nodes)-1]
			s.mu.Lock()
			last.sealed = false
			s.mu.Unlock()
			if st, err := c.SealStatus(ctx); err != nil || st.Sealed != (tc.nodes > 1) || st.Partial != (tc.nodes > 1) {
				t.Fatalf("status with an open node: %+v %v", st, err)
			}
			if err := c.Seal(ctx); err != nil || !s.allSealed() {
				t.Fatalf("sealed again: %v", err)
			}

			// A wrong key is refused without OpenBao's text, which quotes
			// it; two keys open every node.
			if _, err := c.Unseal(ctx, "wrong"); err == nil || strings.Contains(err.Error(), "wrong") {
				t.Fatalf("wrong key: %v", err)
			}
			if st, err := c.Unseal(ctx, "k1"); err != nil || !st.Sealed || st.Partial || st.Progress != 1 {
				t.Fatalf("first key: %+v %v", st, err)
			}
			if st, err := c.Unseal(ctx, "k2"); err != nil || st.Sealed || st.Partial {
				t.Fatalf("second key: %+v %v", st, err)
			}
		})
	}

	// A token without sys/seal: the refusal comes back at once, without the
	// server's text.
	s := newSealCluster(t, 1)
	s.denied = true
	err := s.client(t).Seal(ctx)
	if err == nil || err.Error() != "HTTP 403: Forbidden" {
		t.Fatalf("denied seal: %v", err)
	}
	if s.nodes[0].sealed {
		t.Fatal("sealed without the right")
	}
}

// OpenBao is never said sealed while a node may be open.
func TestSealNotWhole(t *testing.T) {
	fastSeal(t)
	seal := func(s *sealCluster) *NodesOpenError {
		t.Helper()
		c := s.client(t)
		var n *NodesOpenError
		if err := c.Seal(t.Context()); !errors.As(err, &n) {
			t.Fatalf("seal: %v", err)
		}
		if st, err := c.SealStatus(t.Context()); err != nil || !st.Sealed || !st.Partial {
			t.Fatalf("status: %+v %v", st, err)
		}
		return n
	}
	// The nodes cannot be listed: only the one asked is sealed.
	s := newSealCluster(t, 3)
	s.hidden = true
	if n := seal(s); *n != (NodesOpenError{}) || !s.nodes[0].sealed || s.nodes[1].sealed {
		t.Fatalf("hidden nodes: %+v", n)
	}
	// One node is out of reach, another gives an address of
	// another scheme, which is not used: the others are sealed.
	s = newSealCluster(t, 2)
	s.nodes = append(s.nodes, &sealNode{addr: "http://127.0.0.1:1"}, &sealNode{addr: "https://127.0.0.1:1"})
	if n := seal(s); n.Open != 0 || n.Unchecked != 2 || !s.nodes[0].sealed || !s.nodes[1].sealed {
		t.Fatalf("unreachable nodes: %+v", n)
	}
}

func TestNodeURLs(t *testing.T) {
	env := map[string]string{"BASTION_OPENBAO_ADDR": "https://10.0.0.1:8200",
		"BASTION_OPENBAO_NODES": "10.0.0.1, 10.0.0.2,bao-3,bao-4:8300,https://bao-5,fd00::6"}
	cfg, err := load(env)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"https://10.0.0.1:8200", "https://10.0.0.2:8200", "https://bao-3:8200", "https://bao-4:8300", "https://bao-5", "https://[fd00::6]:8200"}
	if !slices.Equal(cfg.Nodes, want) {
		t.Fatalf("nodes: %q", cfg.Nodes)
	}
	for _, bad := range []string{"http://10.0.0.2:8200", "https://u:p@bao", "https://bao/x"} {
		env["BASTION_OPENBAO_NODES"] = bad
		if _, err := load(env); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

func TestCanSeal(t *testing.T) {
	for _, tc := range []struct {
		caps []string
		want bool
	}{
		{nil, false},
		{[]string{"update"}, false},
		{[]string{"sudo", "update"}, true},
		{[]string{"root"}, true},
		{[]string{"deny"}, false},
	} {
		f := &fakeBao{caps: map[string][]string{SealPath: tc.caps}}
		c := testClient(t, f, "controlplane")
		if err := c.Login(t.Context()); err != nil {
			t.Fatal(err)
		}
		got, err := c.CanSeal(t.Context())
		if err != nil || got != tc.want {
			t.Fatalf("%v: %v %v", tc.caps, got, err)
		}
	}
}

// sys/seal is in the control plane's policy only when asked for.
func TestPolicyAllowSeal(t *testing.T) {
	cfg := &Config{KVMount: "bastionos-kv", TransitMount: "bastionos-transit"}
	hcl, err := RenderPolicy("controlplane", cfg)
	if err != nil || strings.Contains(hcl, "sys/seal") {
		t.Fatalf("default policy mentions sys/seal: %v", err)
	}
	cfg.AllowSeal = true
	hcl, err = RenderPolicy("controlplane", cfg)
	if err != nil || !strings.Contains(hcl, `path "sys/seal" {`+"\n"+`  capabilities = ["update", "sudo"]`) || !strings.Contains(hcl, "--allow-seal") ||
		!strings.Contains(hcl, `path "sys/ha-status" {`+"\n"+`  capabilities = ["read"]`) {
		t.Fatalf("policy with --allow-seal:\n%s", hcl)
	}
	// Never for a gateway.
	hcl, _ = RenderPolicy("ssh-gateway", cfg)
	if strings.Contains(hcl, "sys/seal") {
		t.Fatal("a gateway may seal")
	}
}
