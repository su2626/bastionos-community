// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

// localSigner signs checkpoints with a key held in memory, in place of
// OpenBao Transit.
type localSigner struct{ priv ed25519.PrivateKey }

func (s localSigner) Sign(_ context.Context, msg []byte) ([]byte, int, error) {
	return ed25519.Sign(s.priv, msg), 1, nil
}

func (s localSigner) PublicKeys(context.Context) (map[int]ed25519.PublicKey, error) {
	return map[int]ed25519.PublicKey{1: s.priv.Public().(ed25519.PublicKey)}, nil
}

// TestAuditIntegrity covers ADR-0054 from the API and the command: the
// chain alone without a signing key, then signed checkpoints, the public
// keys, and the offline verification with them.
func TestAuditIntegrity(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "alice", authz.RoleOrgAdmin)
	a.user(acme.ID, "oscar", authz.RoleOrgOperator)
	alice, oscar := a.login("alice"), a.login("oscar")
	path := "/api/v1/orgs/" + acme.ID.String() + "/audit-integrity"

	expect(t, oscar.do(http.MethodGet, path, ""), http.StatusForbidden, "")
	rec := alice.do(http.MethodGet, path, "")
	expect(t, rec, http.StatusOK, "")
	var got struct {
		Status      string `json:"status"`
		Events      int64  `json:"events"`
		Checkpoints int64  `json:"checkpoints"`
		Unsigned    int64  `json:"unsigned"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Status != "unsigned" || got.Events == 0 {
		t.Fatalf("without a key: %s", rec.Body)
	}
	expect(t, alice.do(http.MethodGet, "/api/v1/audit-checkpoint-keys", ""), http.StatusOK, "")

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := localSigner{priv: priv}
	a.srv.AuditKeys = signer
	if _, err := audit.NewCheckpointer(a.db, signer, nil).Pass(ctx); err != nil {
		t.Fatal(err)
	}
	rec = alice.do(http.MethodGet, path, "")
	expect(t, rec, http.StatusOK, "")
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Status != "ok" || got.Checkpoints != 1 || got.Unsigned != 0 {
		t.Fatalf("signed: %s", rec.Body)
	}

	rec = oscar.do(http.MethodGet, "/api/v1/audit-checkpoint-keys", "")
	expect(t, rec, http.StatusOK, "")
	var ks struct {
		Items []struct {
			Version   int    `json:"version"`
			PublicKey string `json:"public_key"`
		} `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ks)
	if len(ks.Items) != 1 || ks.Items[0].Version != 1 {
		t.Fatalf("keys: %s", rec.Body)
	}
	keys, err := audit.ParseKeys([]byte(`{"1":"` + ks.Items[0].PublicKey + `"}`))
	if err != nil {
		t.Fatal(err)
	}

	// Offline, with the downloaded key: every organization verifies.
	res, failed, err := verifyAudit(ctx, a.db, keys, "", audit.DefaultCheckpointEvery, time.Now())
	if err != nil || failed || len(res) < 2 {
		t.Fatalf("verify: %+v %v %v", res, failed, err)
	}
	// With another key, the checkpoints are refused.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	res, failed, err = verifyAudit(ctx, a.db, audit.Keys{1: other.Public().(ed25519.PublicKey)}, "acme", audit.DefaultCheckpointEvery, time.Now())
	if err != nil || !failed || len(res) != 1 || res[0].Status != audit.IntegrityBroken {
		t.Fatalf("other key: %+v %v %v", res, failed, err)
	}
}
