// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// wrapBao is a fake OpenBao that wraps KV v2 reads and keeps each wrapping
// token for one unwrap, like the real cubbyhole.
type wrapBao struct {
	fakeBao
	mu       sync.Mutex
	unwrap   bool                    // answer reads unwrapped (a misbehaving server)
	tokens   map[string]wrappedEntry // live wrapping tokens
	unwraps  int
	wrapTTLs []string
	versions []string
	// issue answers an issue of the PKI role (pki_test.go).
	issue func(commonName, serialNumber string) map[string]any
	// issuers are the PKI mount's issuers by name, when not nil
	// (pki_test.go).
	issuers map[string]string
	keys    map[string]bool
	root    *x509.Certificate
}

var issueRE = regexp.MustCompile(`^/v1/bastionos-pki/issuer/asset-[0-9a-f-]{36}/issue/db-client$`)

type wrappedEntry struct {
	path    string
	ttl     int
	version int
	data    map[string]any
	raw     bool // an issue: its data is the answer itself, not a KV version
}

func (f *wrapBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	write := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.URL.Path == "/v1/auth/approle/login" || r.Header.Get("X-Vault-Token") != "s.test" {
		f.fakeBao.ServeHTTP(w, r)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-Vault-Namespace") != "security/pam" {
		write(http.StatusForbidden, map[string]any{"errors": []string{"wrong namespace"}})
		return
	}
	var body struct {
		Token string
		raw   []byte
	}
	if r.Method != http.MethodGet {
		body.raw, _ = io.ReadAll(r.Body)
		_ = json.Unmarshal(body.raw, &body)
	}
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/pam/kv/data/"):
		f.wrapTTLs = append(f.wrapTTLs, r.Header.Get("X-Vault-Wrap-TTL"))
		f.versions = append(f.versions, r.URL.Query().Get("version"))
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		data := map[string]any{"password": "hunter2"}
		var v int
		_, _ = fmt.Sscan(r.URL.Query().Get("version"), &v)
		if f.unwrap {
			write(http.StatusOK, map[string]any{"data": map[string]any{"data": data, "metadata": map[string]any{"version": v}}})
			return
		}
		tok := fmt.Sprintf("s.wrap%d", len(f.tokens))
		f.tokens[tok] = wrappedEntry{path: path, ttl: 60, version: v, data: data}
		write(http.StatusOK, map[string]any{"wrap_info": map[string]any{"token": tok, "ttl": 60,
			"creation_time": "2026-11-17T22:00:00Z", "creation_path": path}})
	case r.Method == http.MethodPost && issueRE.MatchString(r.URL.Path) && f.issue != nil:
		f.wrapTTLs = append(f.wrapTTLs, r.Header.Get("X-Vault-Wrap-TTL"))
		var req struct {
			CommonName   string `json:"common_name"`
			SerialNumber string `json:"serial_number"`
		}
		_ = json.Unmarshal(body.raw, &req)
		data := f.issue(req.CommonName, req.SerialNumber)
		if f.unwrap {
			write(http.StatusOK, map[string]any{"data": data})
			return
		}
		tok := fmt.Sprintf("s.wrap%d", len(f.tokens))
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		f.tokens[tok] = wrappedEntry{path: path, ttl: 60, data: data, raw: true}
		write(http.StatusOK, map[string]any{"wrap_info": map[string]any{"token": tok, "ttl": 60,
			"creation_time": "2026-11-17T22:00:00Z", "creation_path": path}})
	case f.issuers != nil && strings.HasPrefix(r.URL.Path, "/v1/bastionos-pki/"):
		f.pki(w, r, body.raw, write)
	case r.URL.Path == "/v1/sys/wrapping/lookup":
		t, ok := f.tokens[body.Token]
		if !ok {
			write(http.StatusBadRequest, map[string]any{"errors": []string{"wrapping token is not valid or does not exist"}})
			return
		}
		write(http.StatusOK, map[string]any{"data": map[string]any{"creation_path": t.path, "creation_ttl": t.ttl,
			"creation_time": "2026-11-17T22:00:00Z"}})
	case r.URL.Path == "/v1/sys/wrapping/unwrap":
		t, ok := f.tokens[body.Token]
		if !ok {
			write(http.StatusBadRequest, map[string]any{"errors": []string{"wrapping token is not valid or does not exist"}})
			return
		}
		delete(f.tokens, body.Token)
		f.unwraps++
		if t.raw {
			write(http.StatusOK, map[string]any{"data": t.data})
			return
		}
		write(http.StatusOK, map[string]any{"data": map[string]any{"data": t.data, "metadata": map[string]any{"version": t.version}}})
	default:
		write(http.StatusNotFound, map[string]any{"errors": []string{}})
	}
}

func wrapClient(t *testing.T) (*wrapBao, *Client) {
	t.Helper()
	f := &wrapBao{tokens: map[string]wrappedEntry{}}
	c := testClientOn(t, f, &f.fakeBao, "controlplane")
	if err := c.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	return f, c
}

const accountPath = "orgs/0b0e/accounts/5a1d"

func TestWrapAndUnwrapKV(t *testing.T) {
	f, c := wrapClient(t)
	ctx := t.Context()

	w, err := c.WrapKV(ctx, accountPath, 3, MaxWrapTTL)
	if err != nil {
		t.Fatal(err)
	}
	if f.wrapTTLs[0] != "60s" || f.versions[0] != "3" {
		t.Fatalf("read sent wrap TTL %q, version %q", f.wrapTTLs[0], f.versions[0])
	}
	if w.Path != accountPath || w.Version != 3 || !w.Expires.Equal(time.Date(2026, 11, 17, 22, 1, 0, 0, time.UTC)) {
		t.Fatalf("wrapped: %v", w)
	}
	// The token never appears in logs or formatted values.
	var logged strings.Builder
	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "credential", w)
	for _, s := range []string{fmt.Sprint(w), fmt.Sprintf("%v %+v %#v %s", w, w, w, w), logged.String()} {
		if strings.Contains(s, w.Token) {
			t.Fatalf("token leaked: %s", s)
		}
	}

	got, err := c.UnwrapKV(ctx, w)
	if err != nil || got["password"] != "hunter2" || len(got) != 1 {
		t.Fatalf("unwrap: %v %v", got, err)
	}
	// Single use.
	if _, err := c.UnwrapKV(ctx, w); !errors.Is(err, ErrWrapInvalid) {
		t.Fatalf("second unwrap: %v", err)
	}
	if _, err := c.UnwrapKV(ctx, WrappedSecret{Token: "s.unknown", Path: accountPath, Version: 1}); !errors.Is(err, ErrWrapInvalid) {
		t.Fatalf("unknown token: %v", err)
	}
}

func TestUnwrapKVRefusesAnotherSecret(t *testing.T) {
	f, c := wrapClient(t)
	ctx := t.Context()
	w, err := c.WrapKV(ctx, accountPath, 2, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Presented as the secret of another account: refused before the
	// unwrap, so the token is not spent by a wrong receiver.
	other := w
	other.Path = "orgs/0b0e/accounts/ffff"
	if _, err := c.UnwrapKV(ctx, other); !errors.Is(err, ErrWrapMismatch) {
		t.Fatalf("other path: %v", err)
	}
	// A token living longer than MaxWrapTTL is refused too.
	f.mu.Lock()
	long := f.tokens[w.Token]
	long.ttl = 3600
	f.tokens["s.long"] = long
	f.mu.Unlock()
	if _, err := c.UnwrapKV(ctx, WrappedSecret{Token: "s.long", Path: accountPath, Version: 2}); !errors.Is(err, ErrWrapMismatch) {
		t.Fatalf("long-lived token: %v", err)
	}
	if f.unwraps != 0 {
		t.Fatalf("%d unwraps after refused checks", f.unwraps)
	}
	// Another version than the one expected: refused after the unwrap.
	stale := w
	stale.Version = 1
	if _, err := c.UnwrapKV(ctx, stale); !errors.Is(err, ErrWrapMismatch) {
		t.Fatalf("other version: %v", err)
	}
}

func TestWrapKVFailsClosed(t *testing.T) {
	f, c := wrapClient(t)
	ctx := t.Context()
	for _, bad := range []struct {
		path    string
		version int
		ttl     time.Duration
	}{
		{accountPath, 0, MaxWrapTTL},
		{accountPath, 1, MaxWrapTTL + time.Second},
		{accountPath, 1, 0},
		{"orgs/../sys", 1, MaxWrapTTL},
		{"", 1, MaxWrapTTL},
	} {
		if _, err := c.WrapKV(ctx, bad.path, bad.version, bad.ttl); err == nil {
			t.Errorf("WrapKV(%q, %d, %s) accepted", bad.path, bad.version, bad.ttl)
		}
	}
	// A server that ignores the wrapping request returns the secret itself:
	// it is dropped and nothing is returned.
	f.unwrap = true
	w, err := c.WrapKV(ctx, accountPath, 1, MaxWrapTTL)
	if err == nil || w.Token != "" || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("unwrapped answer accepted: %v %v", w, err)
	}
}
