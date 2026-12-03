// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package release

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type signer struct {
	key *ecdsa.PrivateKey
	pub []byte
}

func newSigner(t *testing.T) signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return signer{k, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
}

// sign is cosign sign-blob's output: base64 of an ASN.1 signature.
func (s signer) sign(t *testing.T, b []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(b)
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
}

func manifest(t *testing.T, version string, archive []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(archive)
	b, err := json.Marshal(Manifest{Version: version, Archive: "bastionos-enterprise-" + version + ".tar.gz", SHA256: hex.EncodeToString(sum[:]),
		Editions: []string{"basic", "standard", "ultimate"},
		// The premium modules come in the archive too (ADR-0117), under the
		// same naming, which earlier control planes already accept.
		Images: []Image{{Name: "bastionos/controlplane-enterprise:" + version, ID: "sha256:" + strings.Repeat("ab", 32)},
			{Name: "bastionos/access-workflow-enterprise:" + version, ID: "sha256:" + strings.Repeat("cd", 32)},
			{Name: "bastionos/security-intelligence-enterprise:" + version, ID: "sha256:" + strings.Repeat("ef", 32)}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEmbeddedKey(t *testing.T) {
	block, _ := pem.Decode(signingKey)
	if block == nil {
		t.Fatal("not PEM")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := k.(*ecdsa.PublicKey); !ok || p.Curve != elliptic.P256() {
		t.Fatalf("%T", k)
	}
}

func TestChannel(t *testing.T) {
	for in, want := range map[string]string{"main": "main", "1.4.0": "1.4.0", "v1.5.0-rc.1": "1.5.0-rc.1"} {
		if got, err := Channel(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "dev", "latest", "1.4", "../1.4.0"} {
		if _, err := Channel(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestVerify(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	man := manifest(t, "1.4.0", []byte("archive"))
	if m, err := verifyWith(s.pub, man, s.sign(t, man), "1.4.0"); err != nil || m.Version != "1.4.0" {
		t.Fatalf("%+v %v", m, err)
	}
	main := manifest(t, "0.0.0-main.0123456789ab", []byte("archive"))
	if _, err := verifyWith(s.pub, main, s.sign(t, main), "main"); err != nil {
		t.Fatalf("main: %v", err)
	}
	changed := append([]byte{}, man...)
	changed[len(changed)-3] ^= 1
	for name, c := range map[string]struct {
		key, man, sig []byte
		v             string
	}{
		"another key":     {other.pub, man, s.sign(t, man), "1.4.0"},
		"a changed byte":  {s.pub, changed, s.sign(t, man), "1.4.0"},
		"no signature":    {s.pub, man, nil, "1.4.0"},
		"another version": {s.pub, man, s.sign(t, man), "1.5.0"},
		"main for 1.4.0":  {s.pub, main, s.sign(t, main), "1.4.0"},
		"1.4.0 for main":  {s.pub, man, s.sign(t, man), "main"},
	} {
		if _, err := verifyWith(c.key, c.man, c.sig, c.v); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	bad := []byte(strings.Replace(string(man), "bastionos/controlplane-enterprise", "postgres", 1))
	if _, err := verifyWith(s.pub, bad, s.sign(t, bad), "1.4.0"); err == nil {
		t.Error("an image outside bastionos/*-enterprise accepted")
	}
}

func TestSecureAddress(t *testing.T) {
	for u, want := range map[string]bool{
		"https://control.bastion-os.com": true, "http://127.0.0.1:8080": true, "http://localhost:1": true, "http://[::1]:80": true,
		"http://control.bastion-os.com": false, "http://localhost.attacker.example": false, "http://127.0.0.1.attacker.example": false,
		"https://user@cc.example": false, "ftp://cc.example": false, "": false, "control.bastion-os.com": false,
	} {
		if got := secureAddress(u); got != want {
			t.Errorf("%q: %v", u, got)
		}
	}
}

func TestFetch(t *testing.T) {
	s := newSigner(t)
	archive := []byte("the archive")
	man := manifest(t, "1.4.0", archive)
	sig := s.sign(t, man)
	var asked map[string]string
	served := map[string][]byte{"/r2/archive": archive, "/r2/manifest": man, "/r2/sig": sig}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/releases/v1/links" {
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &asked)
			if asked["installation_id"] == "other" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"detail":"The license is not bound to this installation. (installation)"}`))
				return
			}
			_, _ = w.Write([]byte(`{"version":"1.4.0","links":{"archive":"` + srv.URL + `/r2/archive","manifest":"` + srv.URL + `/r2/manifest","signature":"` + srv.URL + `/r2/sig"}}`))
			return
		}
		b, ok := served[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	// httptest listens on 127.0.0.1: plain HTTP is allowed there only.
	f := Fetcher{ControlCenter: srv.URL, Client: srv.Client(), key: s.pub}
	ctx := context.Background()

	dir := t.TempDir()
	m, err := f.Fetch(ctx, []byte(`{"license":1}`), "inst-1", "1.4.0", dir)
	if err != nil || m.Archive != "bastionos-enterprise-1.4.0.tar.gz" {
		t.Fatalf("%+v %v", m, err)
	}
	if asked["license"] != `{"license":1}` || asked["installation_id"] != "inst-1" || asked["version"] != "1.4.0" {
		t.Fatalf("asked %v", asked)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, m.Archive)); string(b) != string(archive) {
		t.Fatalf("archive %q", b)
	}

	var refused *Refused
	if _, err := f.Fetch(ctx, []byte("x"), "other", "1.4.0", t.TempDir()); !errors.As(err, &refused) || refused.Status != 403 ||
		!strings.Contains(refused.Detail, "installation") {
		t.Fatalf("refusal: %v", err)
	}
	if _, err := f.Fetch(ctx, nil, "inst-1", "1.4.0", t.TempDir()); err == nil {
		t.Fatal("no license accepted")
	}
	if _, err := (Fetcher{ControlCenter: "http://cc.example"}).Fetch(ctx, []byte("x"), "inst-1", "1.4.0", t.TempDir()); err == nil {
		t.Fatal("plain HTTP accepted")
	}

	// An archive that is not the manifest's: refused, not left in place.
	served["/r2/archive"] = []byte("another archive")
	if _, err := f.Fetch(ctx, []byte("x"), "inst-1", "1.4.0", t.TempDir()); err == nil {
		t.Fatal("a changed archive accepted")
	}
}

func TestVerifyDir(t *testing.T) {
	// The embedded key only signs real releases: a directory signed by
	// another key is refused.
	s := newSigner(t)
	dir := t.TempDir()
	archive := []byte("the archive")
	man := manifest(t, "1.4.0", archive)
	for name, b := range map[string][]byte{ManifestFile: man, SignatureFile: s.sign(t, man), "bastionos-enterprise-1.4.0.tar.gz": archive} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := VerifyDir(dir, "1.4.0"); err == nil || !strings.Contains(err.Error(), "not a BastionOS release") {
		t.Fatalf("foreign signature: %v", err)
	}
	if _, err := VerifyDir(t.TempDir(), "1.4.0"); err == nil {
		t.Fatal("an empty directory accepted")
	}
}
