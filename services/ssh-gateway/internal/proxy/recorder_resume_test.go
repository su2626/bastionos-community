// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A gateway that stops while a recording waits for object storage finds it
// again when it starts (ADR-0052): uploaded, then reported stored.
func TestResumeUploadsAPendingRecording(t *testing.T) {
	dir := t.TempDir()
	keys := &fakeKeys{keys: map[string][]byte{}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	g := Grant{ID: "0190f5c0-0000-7000-8000-000000000001", OrgID: "0190f5c0-0000-7000-8000-0000000000aa"}

	// The first run: object storage is down for longer than the test, so
	// the upload is still pending when the gateway "stops".
	down := &fakeObjects{objects: map[string][]byte{}, failures: 1 << 20}
	before := &S3Recorder{Keys: keys, Objects: down, CP: &fakeCP{}, Dir: dir, Log: log,
		Patience: 2 * time.Hour, retry: time.Millisecond, later: time.Hour}
	rec, err := before.Begin(context.Background(), g, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Output([]byte("ran: id\r\n")); err != nil {
		t.Fatal(err)
	}
	rec.Finish()
	if p, _ := filepath.Glob(filepath.Join(dir, "*.bosrec.pending")); len(p) != 1 {
		t.Fatalf("pending files: %v", p)
	}

	// The next run.
	up := &fakeObjects{objects: map[string][]byte{}}
	cp := &fakeCP{}
	after := &S3Recorder{Keys: keys, Objects: up, CP: cp, Dir: dir, Log: log,
		Patience: time.Second, retry: time.Millisecond, later: 10 * time.Millisecond}
	after.Resume()
	r := waitRecordings(t, cp, 1)[0]
	if r.Failed || r.Channel != 1 || r.SHA256 == "" {
		t.Fatalf("report %+v", r)
	}
	env := &recorderEnv{keys: keys, objects: up, dir: dir}
	if _, events := env.replay(t, g, r); len(events) == 0 {
		t.Fatal("no events in the resumed recording")
	}
	waitEmpty(t, dir)
}

// A report the control plane could not take before the stop is sent at the
// next start; one it already holds ends there.
func TestResumeReportsAnUploadedRecording(t *testing.T) {
	dir := t.TempDir()
	keys := &fakeKeys{keys: map[string][]byte{}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	g := Grant{ID: "0190f5c0-0000-7000-8000-000000000002", OrgID: "0190f5c0-0000-7000-8000-0000000000aa"}
	objects := &fakeObjects{objects: map[string][]byte{}}
	down := &fakeCP{recordingErrors: 1 << 20}
	before := &S3Recorder{Keys: keys, Objects: objects, CP: down, Dir: dir, Log: log,
		Patience: time.Hour, retry: time.Millisecond}
	rec, err := before.Begin(context.Background(), g, 3)
	if err != nil {
		t.Fatal(err)
	}
	_ = rec.Output([]byte("hello\r\n"))
	rec.Finish()
	if objects.get(ObjectKey(g, 3)) == nil {
		t.Fatal("not uploaded")
	}

	cp := &fakeCP{}
	after := &S3Recorder{Keys: keys, Objects: objects, CP: cp, Dir: dir, Log: log,
		Patience: time.Second, retry: time.Millisecond}
	after.Resume()
	if r := waitRecordings(t, cp, 1)[0]; r.Failed || r.Channel != 3 {
		t.Fatalf("report %+v", r)
	}
	waitEmpty(t, dir)
}

// A channel the gateway did not end (it stopped meanwhile) has no end: it
// is reported failed at the next start and its file kept for an operator.
func TestResumeReportsACutRecordingFailed(t *testing.T) {
	dir := t.TempDir()
	keys := &fakeKeys{keys: map[string][]byte{}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	g := Grant{ID: "0190f5c0-0000-7000-8000-000000000003", OrgID: "0190f5c0-0000-7000-8000-0000000000aa"}
	before := &S3Recorder{Keys: keys, Objects: &fakeObjects{objects: map[string][]byte{}}, CP: &fakeCP{}, Dir: dir, Log: log}
	rec, err := before.Begin(context.Background(), g, 2)
	if err != nil {
		t.Fatal(err)
	}
	_ = rec.Output([]byte("cut here\r\n")) // never finished
	// A channel on which nothing ran leaves an empty file: removed.
	if _, err := before.Begin(context.Background(), g, 4); err != nil {
		t.Fatal(err)
	}

	cp := &fakeCP{}
	after := &S3Recorder{Keys: keys, Objects: &fakeObjects{objects: map[string][]byte{}}, CP: cp, Dir: dir, Log: log,
		Patience: time.Second, retry: time.Millisecond}
	after.Resume()
	r := waitRecordings(t, cp, 1)[0]
	if !r.Failed || r.Channel != 2 || r.SHA256 != "" || r.KeyCiphertext == "" || r.Size == 0 || r.EndedAt.Before(r.StartedAt) {
		t.Fatalf("report %+v", r)
	}
	if kept, _ := filepath.Glob(filepath.Join(dir, "recording-*.bosrec.failed")); len(kept) != 1 {
		t.Fatalf("kept: %v", kept)
	}
	waitFiles(t, dir, "*.pending", 0)
	waitFiles(t, dir, "recording-*.bosrec", 0)
}

// Without a directory of its own (the system's temporary one), a gateway
// resumes nothing: the files there may belong to another one.
func TestResumeNeedsADirectory(t *testing.T) {
	cp := &fakeCP{}
	(&S3Recorder{CP: cp, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}).Resume()
	if len(cp.Recordings()) != 0 {
		t.Fatal("resumed without a directory")
	}
}

func waitFiles(t *testing.T, dir, pattern string, n int) {
	t.Helper()
	for range 200 {
		if m, _ := filepath.Glob(filepath.Join(dir, pattern)); len(m) == n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	m, _ := filepath.Glob(filepath.Join(dir, pattern))
	t.Fatalf("%s: %v, want %d", pattern, m, n)
}

// waitEmpty waits until the directory holds nothing.
func waitEmpty(t *testing.T, dir string) {
	t.Helper()
	for range 200 {
		if e, _ := os.ReadDir(dir); len(e) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	e, _ := os.ReadDir(dir)
	t.Fatalf("left in the directory: %v", e)
}
