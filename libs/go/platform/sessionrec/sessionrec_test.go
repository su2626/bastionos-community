// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package sessionrec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/recording"
)

type keys struct{ key []byte }

func (k keys) RecordingDataKey(_ context.Context, org string) (openbao.DataKey, error) {
	return openbao.DataKey{Plaintext: bytes.Clone(k.key), Ciphertext: "vault:v1:a2V5", Context: openbao.RecordingContext(org)}, nil
}

type objects struct {
	mu   sync.Mutex
	down bool
	m    map[string][]byte
}

func (o *objects) Put(_ context.Context, key string, body io.ReadSeeker, _ int64, _ string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.down {
		return errors.New("unreachable")
	}
	b, err := io.ReadAll(body)
	o.m[key] = b
	return err
}

// errHeld is the control plane's answer to a report it already holds.
var errHeld = errors.New("held")

type reporter struct {
	mu      sync.Mutex
	reports []Report
}

func (r *reporter) Report(_ context.Context, org, connection string, rep Report) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if org != "org" || connection != "conn" {
		return errors.New("wrong connection")
	}
	for _, old := range r.reports {
		if old.Channel == rep.Channel {
			return errHeld // as the control plane, once per channel
		}
	}
	r.reports = append(r.reports, rep)
	return nil
}

func (r *reporter) all() []Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Report(nil), r.reports...)
}

func newRecorder(t *testing.T, o *objects, cp Reporter) *Recorder {
	t.Helper()
	return &Recorder{Keys: keys{key: bytes.Repeat([]byte{7}, 32)}, Objects: o, CP: cp, Dir: t.TempDir(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Patience: time.Second,
		Transient: func(err error) bool { return !errors.Is(err, errHeld) }, Held: func(err error) bool { return errors.Is(err, errHeld) },
		Retry: time.Millisecond, Later: 10 * time.Millisecond}
}

func TestRecordUploadReport(t *testing.T) {
	o := &objects{m: map[string][]byte{}}
	cp := &reporter{}
	r := newRecorder(t, o, cp)
	c, err := r.Begin(t.Context(), "org", "conn", 3, "")
	if err != nil {
		t.Fatal(err)
	}
	c.Size(120, 40)
	if err := c.Start("exec pods/web-1 -- sh"); err != nil {
		t.Fatal(err)
	}
	if err := c.Output([]byte("uid=0(root)\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := c.Resize(100, 30); err != nil {
		t.Fatal(err)
	}
	c.Finish()
	reps := cp.all()
	if len(reps) != 1 || reps[0].Channel != 3 || reps[0].Failed || reps[0].KeyCiphertext != "vault:v1:a2V5" {
		t.Fatalf("reports %+v", reps)
	}
	obj := o.m[ObjectKey("org", "conn", 3)]
	sum := sha256.Sum256(obj)
	if obj == nil || reps[0].SHA256 != hex.EncodeToString(sum[:]) || reps[0].Size != int64(len(obj)) {
		t.Fatalf("object of %d bytes, report %+v", len(obj), reps[0])
	}
	sealed, err := recording.Parse(bytes.NewReader(obj))
	if err != nil {
		t.Fatal(err)
	}
	if sealed.Meta.Org != "org" || sealed.Meta.Connection != "conn" || sealed.Meta.Channel != 3 {
		t.Fatalf("meta %+v", sealed.Meta)
	}
	plain, err := sealed.Open(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(plain)
	if !bytes.Contains(b, []byte(`"width":120`)) || !bytes.Contains(b, []byte("exec pods/web-1 -- sh")) || !bytes.Contains(b, []byte(`uid=0(root)`)) {
		t.Fatalf("recording %s", b)
	}
	if entries, _ := os.ReadDir(r.Dir); len(entries) != 0 {
		t.Fatalf("left in the directory: %v", entries)
	}
}

func TestNothingRecordedNothingKept(t *testing.T) {
	cp := &reporter{}
	r := newRecorder(t, &objects{m: map[string][]byte{}}, cp)
	c, err := r.Begin(t.Context(), "org", "conn", 1, "")
	if err != nil {
		t.Fatal(err)
	}
	c.Finish()
	if len(cp.all()) != 0 {
		t.Fatal("reported a recording of nothing")
	}
	if entries, _ := os.ReadDir(r.Dir); len(entries) != 0 {
		t.Fatalf("left in the directory: %v", entries)
	}
}

// A recording the previous run left pending is settled at start; one the
// control plane already holds ends its retries.
func TestResume(t *testing.T) {
	o := &objects{m: map[string][]byte{}, down: true}
	cp := &reporter{}
	before := newRecorder(t, o, cp)
	before.Later = time.Hour
	// Longer than one wait between attempts: a retry is due before the
	// stop, never a give-up.
	before.Patience = 2 * time.Hour
	c, _ := before.Begin(t.Context(), "org", "conn", 1, "")
	_ = c.Output([]byte("ls\r\n"))
	c.Finish() // upload pending, retried in the background
	pending, _ := filepath.Glob(filepath.Join(before.Dir, "*.pending"))
	if len(pending) != 1 {
		t.Fatalf("pending files %v", pending)
	}
	// The restarted gateway reaches object storage; the stopped one never
	// does, so that its background retry cannot settle the recording too
	// (two gateways never share a directory).
	after := newRecorder(t, &objects{m: map[string][]byte{}}, cp)
	after.Dir = before.Dir
	after.Resume()
	deadline := time.Now().Add(5 * time.Second)
	for len(cp.all()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if reps := cp.all(); len(reps) != 1 || reps[0].Failed {
		t.Fatalf("reports after the restart %+v", reps)
	}
}

// storages answers where recordings go, once it is up.
type storages struct {
	mu    sync.Mutex
	asked int
	to    Uploader
}

func (s *storages) Current(context.Context) (Uploader, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.asked++; s.asked == 1 {
		return nil, "", errors.New("the control plane does not answer")
	}
	return s.to, "storage-1", nil
}

// The storage is asked before each attempt, and the report names the one
// the recording went to (ADR-0166).
func TestStorageAsked(t *testing.T) {
	own, chosen := &objects{m: map[string][]byte{}}, &objects{m: map[string][]byte{}}
	cp := &reporter{}
	r := newRecorder(t, own, cp)
	r.Storages = &storages{to: chosen}
	c, err := r.Begin(t.Context(), "org", "conn", 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Output([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	c.Finish()
	reps := cp.all()
	if len(reps) != 1 || reps[0].Failed || reps[0].StorageID != "storage-1" || len(own.m) != 0 || len(chosen.m) != 1 {
		t.Fatalf("reports %+v, own %d, chosen %d", reps, len(own.m), len(chosen.m))
	}
}
