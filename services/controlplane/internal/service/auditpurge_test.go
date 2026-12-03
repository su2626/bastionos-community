// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/config"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

type testAnchors map[uuid.UUID]*audit.Anchor

func (m testAnchors) Get(_ context.Context, org uuid.UUID) (int64, []byte, bool, error) {
	if a := m[org]; a != nil && a.Seq > 0 {
		return a.Seq, a.Hash, true, nil
	}
	return 0, nil, false, nil
}

func (m testAnchors) at(org uuid.UUID) *audit.Anchor {
	if m[org] == nil {
		m[org] = &audit.Anchor{}
	}
	return m[org]
}

func (m testAnchors) Put(_ context.Context, org uuid.UUID, seq int64, hash []byte) error {
	a := m.at(org)
	a.Seq, a.Hash = seq, hash
	return nil
}

func (m testAnchors) Retained(_ context.Context, org uuid.UUID) (int64, error) {
	if a := m[org]; a != nil {
		return a.Retained, nil
	}
	return 0, nil
}

func (m testAnchors) Retain(_ context.Context, org uuid.UUID, first int64) error {
	a := m.at(org)
	a.Retained = max(a.Retained, first)
	return nil
}

func TestParseRetention(t *testing.T) {
	for in, want := range map[string]time.Duration{"400d": 400 * 24 * time.Hour, "1d": 24 * time.Hour, "48h": 48 * time.Hour} {
		if got, err := parseRetention(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0d", "-3d", "12h", "30m", "d", "1y", "400"} {
		if _, err := parseRetention(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// TestAuditPurge covers the command and the console of ADR-0063: a dry
// run purges nothing, --apply purges up to the latest checkpoint, and the
// integrity check then starts from the first event kept.
func TestAuditPurge(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	alice := a.login("alice")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, anchors := localSigner{priv: priv}, testAnchors{}
	a.srv.AuditKeys, a.srv.AuditAnchors = signer, anchors
	if _, err := audit.NewCheckpointer(a.db, signer, anchors).Pass(ctx); err != nil {
		t.Fatal(err)
	}
	r := audit.NewRetention(a.db, signer, anchors)
	future := time.Now().Add(time.Hour) // every event is due

	out, failed, err := purgeAudit(ctx, a.db, r, "acme", future, false)
	if err != nil || failed || len(out) != 1 || out[0].Applied || out[0].Purged == 0 || out[0].Cut != out[0].Head {
		t.Fatalf("dry run: %+v %v %v", out, failed, err)
	}
	cut := out[0].Cut
	out, failed, err = purgeAudit(ctx, a.db, r, "acme", future, true)
	if err != nil || failed || !out[0].Applied || out[0].Cut != cut {
		t.Fatalf("apply: %+v %v %v", out, failed, err)
	}

	rec := alice.do(http.MethodGet, "/api/v1/orgs/"+acme.ID.String()+"/audit-integrity", "")
	expect(t, rec, http.StatusOK, "")
	var got struct {
		Status   string `json:"status"`
		FirstSeq int64  `json:"first_seq"`
		Events   int64  `json:"events"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Status != "ok" || got.FirstSeq != cut || got.Events != 2 { // the cut and the purge event
		t.Fatalf("integrity after the purge: %s", rec.Body)
	}
	keys, _ := signer.PublicKeys(ctx)
	res, failed, err := verifyAudit(ctx, a.db, keys, "acme", audit.DefaultCheckpointEvery, time.Now())
	if err != nil || failed || res[0].First != cut {
		t.Fatalf("offline: %+v %v %v", res, failed, err)
	}
}

// TestAuditPurgeArgs: "off" keeps everything without touching the
// database or OpenBao; a schedule shorter than an hour is refused.
func TestAuditPurgeArgs(t *testing.T) {
	var out, errOut bytes.Buffer
	env := app.CommandEnv{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Config: config.New(), Stdout: &out, Stderr: &errOut}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // a scheduled "off" waits until stopped
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"--older-than", "off", "--apply", "--repeat", "24h"}, 0},
		{[]string{"--older-than", "400d", "--repeat", "10m"}, 2},
		{[]string{"--older-than", "400d", "--repeat", "-1h"}, 2},
		{[]string{"--older-than", "12h"}, 2},
		{[]string{"--apply"}, 2},
	} {
		if got := runAuditPurge(ctx, env, c.args); got != c.code {
			t.Errorf("%v: exit %d, want %d (%s)", c.args, got, c.code, errOut.String())
		}
	}
}
