// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/config"
)

func TestOutboundTransport(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(env map[string]string) (*http.Transport, error) {
		c := config.NewWith(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
		return outboundTransport(c), c.Err()
	}
	tr, err := load(map[string]string{"BASTION_OUTBOUND_PROXY": "http://proxy.example:3128"})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://control.example/usage/v1/reports", nil)
	if u, err := tr.Proxy(req); err != nil || u == nil || u.Host != "proxy.example:3128" {
		t.Fatalf("proxy: %v %v", u, err)
	}
	if tr, err = load(nil); err != nil || tr == nil {
		t.Fatalf("unset: %v", err)
	}
	for name, env := range map[string]map[string]string{
		"BASTION_OUTBOUND_PROXY": {"BASTION_OUTBOUND_PROXY": "proxy.example"},
		"is empty":               {"BASTION_OUTBOUND_CA_FILE": empty},
		"no such file":           {"BASTION_OUTBOUND_CA_FILE": empty + "x"},
	} {
		if _, err := load(env); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
