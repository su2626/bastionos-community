// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// memVault is an in-memory KV v2: versions per path, destroyed ones
// emptied.
type memVault struct {
	mu       sync.Mutex
	versions map[string][]map[string]any // index = version-1; nil = destroyed
	fail     bool
}

var errVault = errors.New("vault down")

func newMemVault() *memVault { return &memVault{versions: map[string][]map[string]any{}} }

func (v *memVault) Write(_ context.Context, path string, data map[string]any) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail {
		return 0, errVault
	}
	v.versions[path] = append(v.versions[path], data)
	return len(v.versions[path]), nil
}

func (v *memVault) DestroyBefore(_ context.Context, path string, keep int) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail {
		return errVault
	}
	for i := range v.versions[path] {
		if i+1 < keep {
			v.versions[path][i] = nil
		}
	}
	return nil
}

func (v *memVault) DestroyAll(_ context.Context, path string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail {
		return errVault
	}
	delete(v.versions, path)
	return nil
}

func (v *memVault) DestroyVersions(_ context.Context, path string, versions []int) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail {
		return errVault
	}
	for _, n := range versions {
		if n >= 1 && n <= len(v.versions[path]) {
			v.versions[path][n-1] = nil
		}
	}
	return nil
}

// Wrap hands out a version that still holds data, as the real
// response-wrapped read does (a destroyed version is not found).
func (v *memVault) Wrap(_ context.Context, path string, version int) (openbao.WrappedSecret, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail {
		return openbao.WrappedSecret{}, errVault
	}
	if version < 1 || version > len(v.versions[path]) || v.versions[path][version-1] == nil {
		return openbao.WrappedSecret{}, errors.New("not found")
	}
	return openbao.WrappedSecret{Token: "s.wrapped", Path: path, Version: version}, nil
}

// live returns the versions of path that still hold data.
func (v *memVault) live(path string) []int {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []int
	for i, d := range v.versions[path] {
		if d != nil {
			out = append(out, i+1)
		}
	}
	return out
}

func sshKey(t *testing.T, passphrase string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "test")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func TestAccountSecrets(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	ids := iam.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := ids.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	asset, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	root, err := s.CreateAccount(ctx, acme.ID, asset.ID, AccountCreate{Username: "root", CredentialType: CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	deploy, err := s.CreateAccount(ctx, acme.ID, asset.ID, AccountCreate{Username: "deploy", CredentialType: CredentialSSHKey})
	if err != nil {
		t.Fatal(err)
	}
	v := newMemVault()
	rootPath := SecretPath(acme.ID, root.ID)

	// Password: stored, account records it, no secret in the audit trail.
	a, err := s.SetSecret(ctx, v, acme.ID, root.ID, Secret{Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	if !a.HasSecret || a.SecretUpdatedAt == nil {
		t.Fatalf("after set: %+v", a)
	}
	if got := v.versions[rootPath][0]["password"]; got != "correct horse battery" {
		t.Fatalf("vault holds %v", got)
	}
	// Replacing destroys the older version.
	if _, err := s.SetSecret(ctx, v, acme.ID, root.ID, Secret{Password: "second"}); err != nil {
		t.Fatal(err)
	}
	if live := v.live(rootPath); len(live) != 1 || live[0] != 2 {
		t.Fatalf("live versions %v, want [2]", live)
	}
	var ref string
	if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT secret_ref FROM accounts WHERE id = $1", root.ID).Scan(&ref)
	}); err != nil {
		t.Fatal(err)
	}
	if ref != rootPath+"@2" {
		t.Errorf("secret_ref %q", ref)
	}

	// The material must match the credential type.
	for name, bad := range map[string]Secret{
		"empty":            {},
		"key for password": {PrivateKey: sshKey(t, "")},
		"NUL":              {Password: "a\x00b"},
		"too long":         {Password: strings.Repeat("x", 1025)},
	} {
		if _, err := s.SetSecret(ctx, v, acme.ID, root.ID, bad); !errors.Is(err, iam.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	encrypted := sshKey(t, "s3cret")
	for name, bad := range map[string]Secret{
		"password for key":   {Password: "x"},
		"not a key":          {PrivateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"},
		"missing passphrase": {PrivateKey: encrypted},
		"wrong passphrase":   {PrivateKey: encrypted, Passphrase: "nope"},
	} {
		if _, err := s.SetSecret(ctx, v, acme.ID, deploy.ID, bad); !errors.Is(err, iam.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.SetSecret(ctx, v, acme.ID, deploy.ID, Secret{PrivateKey: encrypted, Passphrase: "s3cret"}); err != nil {
		t.Fatalf("encrypted key: %v", err)
	}
	if _, err := s.SetSecret(ctx, v, acme.ID, deploy.ID, Secret{PrivateKey: sshKey(t, "")}); err != nil {
		t.Fatalf("plain key: %v", err)
	}

	// A token account (ADR-0072): a bearer token, and optionally the PEM
	// certificates of the cluster's authority.
	cluster, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "k8s", Address: "10.0.0.9", Platform: "kubernetes"})
	if err != nil {
		t.Fatal(err)
	}
	sa, err := s.CreateAccount(ctx, acme.ID, cluster.ID, AccountCreate{Username: "deployer", CredentialType: CredentialToken})
	if err != nil {
		t.Fatal(err)
	}
	ca := testCertificate(t)
	for name, bad := range map[string]Secret{
		"empty":             {},
		"password":          {Password: "x"},
		"key":               {PrivateKey: sshKey(t, "")},
		"token and key":     {Token: "abc", PrivateKey: sshKey(t, "")},
		"spaces":            {Token: "abc def"},
		"newline":           {Token: "abc\n"},
		"not a certificate": {Token: "abc", CACertificate: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"},
		"a private key":     {Token: "abc", CACertificate: sshKey(t, "")},
		"trailing text":     {Token: "abc", CACertificate: ca + "trailing"},
		"CA only":           {CACertificate: ca},
	} {
		if _, err := s.SetSecret(ctx, v, acme.ID, sa.ID, bad); !errors.Is(err, iam.ErrInvalid) {
			t.Errorf("token %s: %v", name, err)
		}
	}
	if _, err := s.SetSecret(ctx, v, acme.ID, sa.ID, Secret{Token: "fake-service-account-token", CACertificate: ca + ca}); err != nil {
		t.Fatalf("token: %v", err)
	}
	if got := v.versions[SecretPath(acme.ID, sa.ID)][0]; got["token"] != "fake-service-account-token" || got["ca_certificate"] != ca+ca {
		t.Fatalf("vault holds %v", got)
	}
	if _, err := s.SetSecret(ctx, v, acme.ID, sa.ID, Secret{Token: "only-a-token"}); err != nil {
		t.Fatalf("token without authority: %v", err)
	}
	if _, err := s.SetSecret(ctx, v, acme.ID, root.ID, Secret{Token: "abc"}); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("token for a password account: %v", err)
	}

	// Another organization never reaches the account.
	if _, err := s.SetSecret(ctx, v, beta.ID, root.ID, Secret{Password: "x"}); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("cross-org set: %v", err)
	}
	if _, err := s.DeleteSecret(ctx, v, beta.ID, root.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("cross-org delete: %v", err)
	}

	// The credential type cannot change under a stored secret.
	if _, err := s.UpdateAccount(ctx, acme.ID, root.ID, AccountUpdate{CredentialType: ptr(CredentialSSHKey)}); !errors.Is(err, ErrHasSecret) {
		t.Errorf("type change with secret: %v", err)
	}
	if _, err := s.UpdateAccount(ctx, acme.ID, root.ID, AccountUpdate{CredentialType: ptr(CredentialPassword)}); err != nil {
		t.Errorf("same type: %v", err)
	}

	// A vault failure changes nothing.
	v.fail = true
	if _, err := s.SetSecret(ctx, v, acme.ID, root.ID, Secret{Password: "third"}); !errors.Is(err, ErrVaultUnavailable) {
		t.Errorf("set with vault down: %v", err)
	}
	if _, err := s.DeleteSecret(ctx, v, acme.ID, root.ID); !errors.Is(err, ErrVaultUnavailable) {
		t.Errorf("delete with vault down: %v", err)
	}
	v.fail = false
	if a, err := s.GetAccount(ctx, acme.ID, root.ID); err != nil || !a.HasSecret {
		t.Errorf("after failures: %+v %v", a, err)
	}

	// Delete destroys every version; deleting again is fine.
	a, err = s.DeleteSecret(ctx, v, acme.ID, root.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a.HasSecret || a.SecretUpdatedAt != nil || len(v.live(rootPath)) != 0 {
		t.Fatalf("after delete: %+v, live %v", a, v.live(rootPath))
	}
	if _, err := s.DeleteSecret(ctx, v, acme.ID, root.ID); err != nil {
		t.Errorf("second delete: %v", err)
	}
	if _, err := s.UpdateAccount(ctx, acme.ID, root.ID, AccountUpdate{CredentialType: ptr(CredentialSSHKey)}); err != nil {
		t.Errorf("type change without secret: %v", err)
	}

	// Audit: set and delete are recorded, never with the material.
	recs, _, err := audit.List(ctx, db, acme.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var sets, deletes int
	for _, r := range recs {
		raw := string(r.Envelope)
		for _, secret := range []string{"correct horse", "second", "s3cret", "PRIVATE KEY", "fake-service-account", "only-a-token", "CERTIFICATE"} {
			if strings.Contains(raw, secret) {
				t.Fatalf("audit event holds secret material: %s", raw)
			}
		}
		sets += strings.Count(raw, `"action":"secret.set"`)
		deletes += strings.Count(raw, `"action":"secret.delete"`)
	}
	if sets != 6 || deletes != 1 {
		t.Errorf("audit: %d set, %d delete events, want 6 and 1", sets, deletes)
	}
}

func TestCheckoutSecret(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	ids := iam.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := ids.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	asset, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	root, err := s.CreateAccount(ctx, acme.ID, asset.ID, AccountCreate{Username: "root", CredentialType: CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	v := newMemVault()

	if _, _, err := s.CheckoutSecret(ctx, v, acme.ID, root.ID); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("without a secret: %v", err)
	}
	for range 2 {
		if _, err := s.SetSecret(ctx, v, acme.ID, root.ID, Secret{Password: "pw"}); err != nil {
			t.Fatal(err)
		}
	}
	// The recorded (newest) version is wrapped.
	w, typ, err := s.CheckoutSecret(ctx, v, acme.ID, root.ID)
	if err != nil || typ.Type != CredentialPassword || typ.Template != uuid.Nil || w.Path != SecretPath(acme.ID, root.ID) || w.Version != 2 {
		t.Fatalf("checkout: %v %q %v", w, typ, err)
	}
	if _, _, err := s.CheckoutSecret(ctx, v, beta.ID, root.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("cross-org checkout: %v", err)
	}
	v.fail = true
	if _, _, err := s.CheckoutSecret(ctx, v, acme.ID, root.ID); !errors.Is(err, ErrVaultUnavailable) {
		t.Errorf("vault down: %v", err)
	}
	v.fail = false
	if _, err := s.UpdateAccount(ctx, acme.ID, root.ID, AccountUpdate{Status: ptr(iam.StatusDisabled)}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CheckoutSecret(ctx, v, acme.ID, root.ID); !errors.Is(err, ErrAccountDisabled) {
		t.Errorf("disabled account: %v", err)
	}
}

// A cleanup that runs late, after the secret was deleted and stored again,
// must not destroy the new secret (the path restarts at version 1).
func TestLateCleanupKeepsRecreatedSecret(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	acme, err := iam.New(db).CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	asset, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := s.CreateAccount(ctx, acme.ID, asset.ID, AccountCreate{Username: "root", CredentialType: CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	v := newMemVault()
	path := SecretPath(acme.ID, acc.ID)
	for _, p := range []string{"one", "two"} {
		if _, err := s.SetSecret(ctx, v, acme.ID, acc.ID, Secret{Password: p}); err != nil {
			t.Fatal(err)
		}
	}
	// The store of "two" (version 2) is followed by a delete and a new store
	// (version 1 of a new path) before its own cleanup runs.
	if _, err := s.DeleteSecret(ctx, v, acme.ID, acc.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Write(ctx, path, map[string]any{"password": "three"}); err != nil {
		t.Fatal(err)
	}
	if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE accounts SET secret_ref = $2, secret_updated_at = now() WHERE id = $1", acc.ID, path+"@1")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.destroySuperseded(ctx, v, acme.ID, acc.ID); err != nil {
		t.Fatal(err)
	}
	if live := v.live(path); len(live) != 1 || live[0] != 1 {
		t.Fatalf("live versions %v, want [1]", live)
	}
}

func TestConcurrentSecretWrites(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	acme, err := iam.New(db).CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	asset, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := s.CreateAccount(ctx, acme.ID, asset.ID, AccountCreate{Username: "root", CredentialType: CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	v := newMemVault()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.SetSecret(ctx, v, acme.ID, acc.ID, Secret{Password: "p" + string(rune('a'+i))}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	// The recorded version is the newest one, and it is the one still live.
	var ref string
	if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT secret_ref FROM accounts WHERE id = $1", acc.ID).Scan(&ref)
	}); err != nil {
		t.Fatal(err)
	}
	live := v.live(SecretPath(acme.ID, acc.ID))
	if ref != SecretPath(acme.ID, acc.ID)+"@8" || len(live) != 1 || live[0] != 8 {
		t.Fatalf("secret_ref %q, live versions %v", ref, live)
	}
}

// testCertificate is a self-signed certificate, in PEM.
func testCertificate(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"}, IsCA: true,
		BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
