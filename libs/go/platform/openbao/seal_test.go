// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// sealBao is a cluster of nodes behind one address: sealing the active
// node lets the next one take over.
type sealBao struct {
	fakeBao
	mu       sync.Mutex
	nodes    int // unsealed nodes left
	seals    int
	denied   bool
	progress int
	gotKeys  []string
}

func (s *sealBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.URL.Path {
	case "/v1/sys/seal":
		switch {
		case s.denied:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied for token s.secret"]}`))
		case s.nodes == 0:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"errors":["Vault is sealed"]}`))
		default:
			s.nodes--
			s.seals++
			w.WriteHeader(http.StatusNoContent)
		}
	case "/v1/sys/seal-status":
		_ = json.NewEncoder(w).Encode(map[string]any{"sealed": s.nodes == 0, "t": 2, "n": 3, "progress": s.progress})
	case "/v1/sys/unseal":
		var in struct {
			Key string `json:"key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		s.gotKeys = append(s.gotKeys, in.Key)
		if in.Key == "wrong" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["invalid key wrong"]}`))
			return
		}
		if s.progress++; s.progress >= 2 {
			s.progress, s.nodes = 0, 1
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sealed": s.nodes == 0, "t": 2, "n": 3, "progress": s.progress})
	default:
		s.mu.Unlock()
		s.fakeBao.ServeHTTP(w, r)
		s.mu.Lock()
	}
}

func TestSealAndUnseal(t *testing.T) {
	oldSettle, oldPause := sealSettle, sealPause
	sealSettle, sealPause = 60*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { sealSettle, sealPause = oldSettle, oldPause })
	ctx := t.Context()

	// A cluster of three: every node that takes over is sealed in turn.
	b := &sealBao{nodes: 3}
	c := testClientOn(t, b, &b.fakeBao, "controlplane")
	if st, err := c.SealStatus(ctx); err != nil || st.Sealed || st.Threshold != 2 {
		t.Fatalf("status: %+v %v", st, err)
	}
	if err := c.Seal(ctx); err != nil {
		t.Fatal(err)
	}
	if b.seals != 3 || b.nodes != 0 {
		t.Fatalf("%d seals, %d nodes left", b.seals, b.nodes)
	}
	if st, err := c.SealStatus(ctx); err != nil || !st.Sealed {
		t.Fatalf("status after: %+v %v", st, err)
	}

	// Unsealing: a wrong key is refused without OpenBao's text, which
	// quotes it; two keys unseal.
	if _, err := c.Unseal(ctx, "wrong"); err == nil || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("wrong key: %v", err)
	}
	if st, err := c.Unseal(ctx, "k1"); err != nil || !st.Sealed || st.Progress != 1 {
		t.Fatalf("first key: %+v %v", st, err)
	}
	if st, err := c.Unseal(ctx, "k2"); err != nil || st.Sealed {
		t.Fatalf("second key: %+v %v", st, err)
	}

	// A token without sys/seal: the refusal comes back, without the
	// server's text.
	b = &sealBao{nodes: 1, denied: true}
	c = testClientOn(t, b, &b.fakeBao, "controlplane")
	err := c.Seal(ctx)
	if err == nil || err.Error() != "HTTP 403: Forbidden" {
		t.Fatalf("denied seal: %v", err)
	}
	if b.nodes != 1 {
		t.Fatal("sealed without the right")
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
	if err != nil || !strings.Contains(hcl, `path "sys/seal" {`+"\n"+`  capabilities = ["update", "sudo"]`) || !strings.Contains(hcl, "--allow-seal") {
		t.Fatalf("policy with --allow-seal:\n%s", hcl)
	}
	// Never for a gateway.
	hcl, _ = RenderPolicy("ssh-gateway", cfg)
	if strings.Contains(hcl, "sys/seal") {
		t.Fatal("a gateway may seal")
	}
}
