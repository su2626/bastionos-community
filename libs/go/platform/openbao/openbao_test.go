// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/config"
)

func load(env map[string]string) (*Config, error) {
	l := config.NewWith(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	c := Load(l)
	return c, l.Err()
}

func TestUnsetMeansNotConfigured(t *testing.T) {
	if c, err := load(nil); c != nil || err != nil {
		t.Fatalf("got %+v, %v", c, err)
	}
}

func TestDefaults(t *testing.T) {
	c, err := load(map[string]string{"BASTION_OPENBAO_ADDR": "https://bao.example:8200/", "BASTION_OPENBAO_AUTH_METHOD": "kubernetes", "BASTION_OPENBAO_AUTH_ROLE": "bastionos-controlplane"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != "https://bao.example:8200" || c.KVMount != "bastionos-kv" || c.TransitMount != "bastionos-transit" || c.AuthMount != "kubernetes" || c.Namespace != "" || c.JWTFile != DefaultKubernetesTokenFile || c.StartupTimeout != time.Minute {
		t.Fatalf("defaults: %+v", c)
	}
}

// An empty PKI mount turns database client certificates off; an absent one
// keeps the default.
func TestEmptyPKIMountDisables(t *testing.T) {
	base := map[string]string{"BASTION_OPENBAO_ADDR": "https://bao.example:8200", "BASTION_OPENBAO_AUTH_METHOD": "kubernetes", "BASTION_OPENBAO_AUTH_ROLE": "r"}
	c, err := load(base)
	if err != nil || c.PKIMount != DefaultPKIMount || c.PKIRole != DefaultPKIRole {
		t.Fatalf("absent: %+v, %v", c, err)
	}
	base["BASTION_OPENBAO_PKI_MOUNT"] = ""
	c, err = load(base)
	if err != nil || c.PKIMount != "" {
		t.Fatalf("empty: %+v, %v", c, err)
	}
}

func TestCustomerLayout(t *testing.T) {
	c, err := load(map[string]string{
		"BASTION_OPENBAO_ADDR":                   "https://vault.corp.example",
		"BASTION_OPENBAO_NAMESPACE":              "/security/pam/",
		"BASTION_OPENBAO_AUTH_METHOD":            "approle",
		"BASTION_OPENBAO_AUTH_MOUNT":             "approle-bastion",
		"BASTION_OPENBAO_AUTH_ROLE":              "bastionos-controlplane",
		"BASTION_OPENBAO_APPROLE_ROLE_ID_FILE":   "/run/secrets/role_id",
		"BASTION_OPENBAO_APPROLE_SECRET_ID_FILE": "/run/secrets/secret_id",
		"BASTION_OPENBAO_KV_MOUNT":               "pam/kv",
		"BASTION_OPENBAO_TRANSIT_MOUNT":          "pam/transit",
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Namespace != "security/pam" || c.AuthMount != "approle-bastion" || c.KVMount != "pam/kv" {
		t.Fatalf("got %+v", c)
	}
}

func TestRejectedSettings(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"plain http":     {"BASTION_OPENBAO_ADDR": "http://bao:8200"},
		"no role":        {"BASTION_OPENBAO_ADDR": "https://bao:8200", "BASTION_OPENBAO_AUTH_METHOD": "jwt", "BASTION_OPENBAO_JWT_FILE": "/t"},
		"approle files":  {"BASTION_OPENBAO_ADDR": "https://bao:8200", "BASTION_OPENBAO_AUTH_METHOD": "approle", "BASTION_OPENBAO_AUTH_ROLE": "r"},
		"cert files":     {"BASTION_OPENBAO_ADDR": "https://bao:8200", "BASTION_OPENBAO_AUTH_METHOD": "cert", "BASTION_OPENBAO_AUTH_ROLE": "r"},
		"no scheme":      {"BASTION_OPENBAO_ADDR": "bao:8200"},
		"path":           {"BASTION_OPENBAO_ADDR": "https://bao:8200/v1"},
		"userinfo":       {"BASTION_OPENBAO_ADDR": "https://u:p@bao:8200"},
		"query":          {"BASTION_OPENBAO_ADDR": "https://bao:8200?x=1"},
		"auth method":    {"BASTION_OPENBAO_ADDR": "https://bao", "BASTION_OPENBAO_AUTH_METHOD": "token"},
		"mount":          {"BASTION_OPENBAO_ADDR": "https://bao", "BASTION_OPENBAO_KV_MOUNT": "kv/../sys"},
		"namespace":      {"BASTION_OPENBAO_ADDR": "https://bao", "BASTION_OPENBAO_NAMESPACE": "a b"},
		"missing CA":     {"BASTION_OPENBAO_ADDR": "https://bao", "BASTION_OPENBAO_CA_FILE": "/nonexistent/ca.pem"},
		"CA without PEM": {"BASTION_OPENBAO_ADDR": "https://bao", "BASTION_OPENBAO_CA_FILE": writeFile(t, "not a certificate")},
	} {
		if _, err := load(env); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "u:p") {
			t.Errorf("%s: error leaks credentials: %v", name, err)
		}
	}
	if _, err := load(map[string]string{"BASTION_OPENBAO_ADDR": "http://openbao:8200", "BASTION_OPENBAO_ALLOW_HTTP": "true"}); err != nil {
		t.Fatalf("dev http with explicit opt-in: %v", err)
	}
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A customer OpenBao behind a private CA is reachable only when that CA is
// configured; the server certificate is always verified.
func TestPrivateCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))

	get := func(c *Config, path string) (*http.Response, error) {
		client, err := c.HTTPClient(2 * time.Second)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, c.Addr+path, nil)
		return client.Do(req)
	}

	untrusted, err := load(map[string]string{"BASTION_OPENBAO_ADDR": srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := get(untrusted, "/"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("unknown CA accepted")
	}

	trusted, err := load(map[string]string{"BASTION_OPENBAO_ADDR": srv.URL, "BASTION_OPENBAO_CA_FILE": writeFile(t, caPEM)})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := get(trusted, "/")
	if err != nil {
		t.Fatalf("private CA: %v", err)
	}
	_ = resp.Body.Close()

	resp, err = get(trusted, "/redirect")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("redirect followed: %d", resp.StatusCode)
	}
}
