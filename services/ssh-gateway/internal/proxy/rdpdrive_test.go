// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/rdpdr"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/rdpdr/rdpdrtest"
)

// driveTest runs the exchange drive of a session whose client redirects
// a drive named dos.
func driveTest(t *testing.T, actions []string, dos, name string) (*fakeCP, string, string, context.CancelFunc, chan struct{}) {
	t.Helper()
	drivePoll = 50 * time.Millisecond
	t.Cleanup(func() { drivePoll = 3 * time.Second })
	cp := &fakeCP{}
	s := &Server{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), CP: cp, DriveDir: t.TempDir()}
	g := Grant{ID: uuid.NewString(), Mode: "rdp", Actions: actions}
	dir, err := s.driveDir(g)
	if err != nil || dir == "" {
		t.Fatalf("drive dir %q %v", dir, err)
	}
	clientDir := t.TempDir()
	var dr *rdpdr.Server
	client := rdpdrtest.New(clientDir, dos, name, func(b []byte) {
		if err := dr.Handle(b); err != nil {
			t.Errorf("handle: %v", err)
		}
	})
	dr = rdpdr.New(client.Receive)
	if err := dr.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.runDrive(ctx, g, dr, dir, s.Log)
	}()
	t.Cleanup(func() { cancel(); dr.Close(); <-done })
	return cp, dir, clientDir, cancel, done
}

func waitFile(t *testing.T, path string, want []byte) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil && bytes.Equal(b, want) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s never had the content", path)
}

func TestExchangeDrive(t *testing.T) {
	cp, dir, clientDir, cancel, done := driveTest(t, []string{"connect", "upload", "download"}, "C:", "C:")
	folder := filepath.Join(clientDir, DriveName)
	// The exchange folder is made at the root of the client's drive.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st, err := os.Stat(folder); err == nil && st.IsDir() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no exchange folder on the client")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// From the user to the desktop, in a subfolder, larger than one read.
	up := bytes.Repeat([]byte("bastion "), 20000)
	if err := os.MkdirAll(filepath.Join(folder, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "docs", "plan.txt"), up, 0o644); err != nil {
		t.Fatal(err)
	}
	waitFile(t, filepath.Join(dir, "docs", "plan.txt"), up)
	// From the desktop to the user.
	down := []byte("export of the desktop")
	if err := os.WriteFile(filepath.Join(dir, "export.csv"), down, 0o600); err != nil {
		t.Fatal(err)
	}
	waitFile(t, filepath.Join(folder, "export.csv"), down)
	// Nothing copied back and forth again.
	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	got := map[string]TransferItem{}
	for _, it := range cp.Reported() {
		got[it.Operation+" "+it.Path] = it
	}
	if len(got) != 2 || len(cp.Reported()) != 2 {
		t.Fatalf("reported %+v", cp.Reported())
	}
	if it := got["upload BastionOS/docs/plan.txt"]; it.Outcome != "ok" || it.Bytes != int64(len(up)) || it.SHA256 != sum(up) {
		t.Fatalf("upload %+v", it)
	}
	if it := got["download BastionOS/export.csv"]; it.Outcome != "ok" || it.Bytes != int64(len(down)) || it.SHA256 != sum(down) {
		t.Fatalf("download %+v", it)
	}
	// The session's directory goes with the session.
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("drive directory left: %v", err)
	}
}

func TestExchangeDriveRefused(t *testing.T) {
	// Download only, on a drive the client named BastionOS: its root.
	cp, dir, clientDir, cancel, done := driveTest(t, []string{"connect", "download"}, "BASTION", DriveName)
	if err := os.WriteFile(filepath.Join(clientDir, "secret.txt"), []byte("no"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "out.txt"), []byte("yes"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFile(t, filepath.Join(clientDir, "out.txt"), []byte("yes"))
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(dir, "secret.txt")); !os.IsNotExist(err) {
		t.Fatalf("upload not refused: %v", err)
	}
	cancel()
	<-done
	var denied, ok int
	for _, it := range cp.Reported() {
		switch {
		case it.Operation == "upload" && it.Path == "BastionOS/secret.txt" && it.Outcome == "denied":
			denied++
		case it.Operation == "download" && it.Outcome == "ok":
			ok++
		default:
			t.Fatalf("unexpected %+v", it)
		}
	}
	if denied != 1 || ok != 1 {
		t.Fatalf("%d denied (once), %d ok", denied, ok)
	}
}

func TestValidDriveNames(t *testing.T) {
	for _, n := range []string{"", ".", "..", "a/b", `a\b`, "c:", "x\x00", "~bastionos-1.part", "a\nb"} {
		if validName(n) {
			t.Errorf("%q accepted", n)
		}
	}
	for _, n := range []string{"plan.txt", "Résumé 2026.pdf", ".bashrc"} {
		if !validName(n) {
			t.Errorf("%q refused", n)
		}
	}
}

func TestExchangeDriveEditRightAfterCopy(t *testing.T) {
	// A file edited on the desktop just after it arrived goes back to the
	// client, even before the next listing.
	_, dir, clientDir, _, _ := driveTest(t, []string{"connect", "upload", "download"}, "BASTION", DriveName)
	if err := os.WriteFile(filepath.Join(clientDir, "notes.txt"), []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFile(t, filepath.Join(dir, "notes.txt"), []byte("v1"))
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("version two"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFile(t, filepath.Join(clientDir, "notes.txt"), []byte("version two"))
}
