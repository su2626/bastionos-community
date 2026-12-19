// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"bytes"
	"encoding/csv"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/vault"
)

// The KV of OpenBao is what the export reads secrets with.
var _ inventory.SecretReader = (*vault.KV)(nil)

func encryptedSample(t *testing.T, passphrase string) []byte {
	t.Helper()
	at := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	out, err := encryptAccounts([]byte(passphrase), func(w *csv.Writer) error {
		return w.Write(accountExportRow(inventory.ExportedAccount{AssetName: "=web", Address: "10.0.0.1", Platform: "linux", Username: "root",
			CredentialType: "password", Privileged: true, Status: "active", SecretUpdatedAt: &at, Secret: inventory.Secret{Password: "=p,a\"s\rs", PrivateKey: "-----BEGIN-----\nkey\n-----END-----\n"}}))
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestEncryptAccounts(t *testing.T) {
	const pass = "correct horse battery"
	data := encryptedSample(t, pass)
	if bytes.Contains(data, []byte("root")) {
		t.Fatal("the file holds clear text")
	}
	prompted := false
	md, err := openpgp.ReadMessage(bytes.NewReader(data), nil, func(_ []openpgp.Key, symmetric bool) ([]byte, error) {
		if prompted || !symmetric {
			return nil, io.EOF
		}
		prompted = true
		return []byte(pass), nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(md.UnverifiedBody)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(plain, []byte("\xef\xbb\xbf")))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || strings.Join(rows[0], ",") != strings.Join(accountExportHeader, ",") {
		t.Fatalf("rows %q", rows)
	}
	// Facts are guarded against formulas, secrets are written as they are.
	if r := rows[1]; r[0] != "'=web" || r[5] != "true" || r[9] != "2026-12-16T10:00:00Z" || r[10] != "=p,a\"s\rs" || r[11] != "-----BEGIN-----\nkey\n-----END-----\n" {
		t.Errorf("row %q", r)
	}

	// A wrong passphrase opens nothing.
	tries := 0
	if _, err := openpgp.ReadMessage(bytes.NewReader(data), nil, func([]openpgp.Key, bool) ([]byte, error) {
		tries++
		if tries > 1 {
			return nil, io.EOF
		}
		return []byte("wrong passphrase!"), nil
	}, nil); err == nil {
		t.Error("opened with a wrong passphrase")
	}
}

// GnuPG, what the operators open the file with, reads it.
func TestEncryptAccountsOpensWithGnuPG(t *testing.T) {
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg not installed")
	}
	const pass = "correct horse battery"
	dir := t.TempDir()
	in := filepath.Join(dir, "accounts.csv.gpg")
	if err := os.WriteFile(in, encryptedSample(t, pass), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(gpg, "--homedir", dir, "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--decrypt", in)
	cmd.Stdin = strings.NewReader(pass + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("gpg: %v", err)
	}
	if !bytes.Contains(out, []byte("root")) || !bytes.Contains(out, []byte("10.0.0.1")) {
		t.Errorf("gpg read %q", out)
	}
}
