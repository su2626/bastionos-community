// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/config"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
)

func mfaApp(env map[string]string) *app.App {
	cfg := config.NewWith(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	return app.New(Name, cfg, config.LoadBase(cfg), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestMFASealer(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("key", strings.Repeat("0f", mfa.LocalKeyBytes)+"\n")
	short := write("short", "0f0f")

	// The default is a local key; it is required while administrators
	// must enrol.
	s, err := mfaSealer(mfaApp(map[string]string{"BASTION_MFA_SEED_KEY_FILE": good}), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if ss, ok := s.(*mfa.Sealers); !ok || ss.Primary != mfa.Sealer(ss.Local) || ss.Local == nil || ss.Transit != nil {
		t.Fatalf("sealer = %#v", s)
	}
	if _, err := mfaSealer(mfaApp(nil), nil, true); err == nil || !strings.Contains(err.Error(), "BASTION_MFA_SEED_KEY_FILE is required") {
		t.Fatalf("no key, required: err = %v", err)
	}
	if s, err := mfaSealer(mfaApp(nil), nil, false); err != nil || s != nil {
		t.Fatalf("no key, not required: %v, %v", s, err)
	}

	for name, env := range map[string]map[string]string{
		"short key":          {"BASTION_MFA_SEED_KEY_FILE": short},
		"missing file":       {"BASTION_MFA_SEED_KEY_FILE": filepath.Join(dir, "none")},
		"inline key":         {"BASTION_MFA_SEED_KEY": strings.Repeat("0f", mfa.LocalKeyBytes)},
		"openbao without it": {"BASTION_MFA_SEAL": "openbao", "BASTION_MFA_SEED_KEY_FILE": good},
		"unknown sealer":     {"BASTION_MFA_SEAL": "plain", "BASTION_MFA_SEED_KEY_FILE": good},
	} {
		if s, err := mfaSealer(mfaApp(env), nil, false); err == nil {
			t.Errorf("%s: accepted (%v)", name, s)
		}
	}
}
