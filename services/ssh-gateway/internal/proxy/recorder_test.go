// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/recording"
)

// fakeKeys hands out data keys and remembers them by ciphertext.
type fakeKeys struct {
	mu   sync.Mutex
	keys map[string][]byte
	err  error
}

func (k *fakeKeys) RecordingDataKey(_ context.Context, org string) (openbao.DataKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.err != nil {
		return openbao.DataKey{}, k.err
	}
	key := make([]byte, recording.KeySize)
	_, _ = rand.Read(key)
	ct := "vault:v1:" + hex.EncodeToString(key[:8])
	k.keys[ct] = append([]byte(nil), key...)
	return openbao.DataKey{Plaintext: key, Ciphertext: ct, Context: openbao.RecordingContext(org)}, nil
}

func (k *fakeKeys) key(ct string) []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.keys[ct]
}

// fakeObjects stores objects in memory; the first failures Puts fail.
type fakeObjects struct {
	mu       sync.Mutex
	objects  map[string][]byte
	failures int
	puts     int
}

func (o *fakeObjects) Put(_ context.Context, key string, body io.ReadSeeker, size int64, _ string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.puts++
	if o.failures > 0 {
		o.failures--
		return errors.New("bucket unavailable")
	}
	b, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if int64(len(b)) != size {
		return errors.New("size mismatch")
	}
	o.objects[key] = b
	return nil
}

func (o *fakeObjects) get(key string) []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.objects[key]
}

type recorderEnv struct {
	keys    *fakeKeys
	objects *fakeObjects
	dir     string
}

func withRecorder(t *testing.T) (*recorderEnv, func(*Server)) {
	t.Helper()
	env := &recorderEnv{keys: &fakeKeys{keys: map[string][]byte{}}, objects: &fakeObjects{objects: map[string][]byte{}},
		dir: t.TempDir()}
	// A recording still open or settling when the test ends (its channel
	// closed last) is let finish before the directory is removed.
	t.Cleanup(func() {
		for range 200 {
			p, _ := filepath.Glob(filepath.Join(env.dir, "*.pending*"))
			r, _ := filepath.Glob(filepath.Join(env.dir, "recording-*.bosrec"))
			if len(p)+len(r) == 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return env, func(s *Server) {
		s.Recorder = &S3Recorder{Keys: env.keys, Objects: env.objects, CP: s.CP, Dir: env.dir, Log: s.Log,
			Patience: 500 * time.Millisecond, retry: time.Millisecond, later: 100 * time.Millisecond}
	}
}

func waitRecordings(t *testing.T, cp *fakeCP, n int) []RecordingReport {
	t.Helper()
	for range 200 {
		if r := cp.Recordings(); len(r) >= n {
			return r
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("recordings: %+v", cp.Recordings())
	return nil
}

// replay decrypts a stored recording and returns its header and events.
func (e *recorderEnv) replay(t *testing.T, g Grant, r RecordingReport) (recording.Header, [][]any) {
	t.Helper()
	obj := e.objects.get(ObjectKey(g, r.Channel))
	if obj == nil {
		t.Fatalf("channel %d: no object", r.Channel)
	}
	if sum := sha256.Sum256(obj); hex.EncodeToString(sum[:]) != r.SHA256 || int64(len(obj)) != r.Size {
		t.Fatalf("channel %d: report does not describe the object", r.Channel)
	}
	sealed, err := recording.Parse(strings.NewReader(string(obj)))
	if err != nil {
		t.Fatal(err)
	}
	if sealed.Meta.Channel != r.Channel || sealed.Meta.Connection != g.ID || sealed.Meta.Org != g.OrgID ||
		sealed.Meta.KeyCiphertext != r.KeyCiphertext {
		t.Fatalf("meta %+v", sealed.Meta)
	}
	plain, err := sealed.Open(e.keys.key(r.KeyCiphertext))
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(plain)
	var h recording.Header
	var events [][]any
	for sc.Scan() {
		if h.Version == 0 {
			if err := json.Unmarshal(sc.Bytes(), &h); err != nil {
				t.Fatal(err)
			}
			continue
		}
		var ev []any
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		events = append(events, ev)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return h, events
}

func eventsOf(events [][]any, kind string) string {
	var b strings.Builder
	for _, ev := range events {
		if len(ev) == 3 && ev[1] == kind {
			if b.Len() > 0 && kind == "r" {
				b.WriteByte(' ')
			}
			b.WriteString(ev[2].(string))
		}
	}
	return b.String()
}

func TestRecordsSessionChannels(t *testing.T) {
	env, opt := withRecorder(t)
	grant := grantFor(t, targetServer(t, signer(t)))
	g := startGateway(t, grant, opt)
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Channel 1: a command.
	if out, _ := mustSession(t, c).CombinedOutput("uptime"); !strings.Contains(string(out), "ran: uptime") {
		t.Fatalf("output %q", out)
	}
	// Channel 2: a shell with a terminal, resized while it runs.
	sh := mustSession(t, c)
	if err := sh.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, err := sh.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sh.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Shell(); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(in, "héllo\n")
	if _, err := io.ReadFull(out, make([]byte, len("héllo\n"))); err != nil {
		t.Fatal(err)
	}
	if err := sh.WindowChange(40, 120); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(in, "bye\n")
	_ = in.Close()
	if err := sh.Wait(); err != nil {
		t.Fatal(err)
	}
	// Channel 3: opened, nothing run: no recording.
	idle := mustSession(t, c)
	_ = idle.Close()
	_ = c.Close()
	waitEnd(t, g.cp)

	waitRecordings(t, g.cp, 2)
	time.Sleep(100 * time.Millisecond) // a third report would come now
	reports := g.cp.Recordings()
	if len(reports) != 2 {
		t.Fatalf("reports %+v", reports)
	}
	byChannel := map[int]RecordingReport{}
	for _, r := range reports {
		if r.Failed || r.EndedAt.Before(r.StartedAt) {
			t.Fatalf("report %+v", r)
		}
		byChannel[r.Channel] = r
	}
	h, events := env.replay(t, grant, byChannel[1])
	if h.Command != "uptime" || h.Width != 80 || h.Height != 24 {
		t.Fatalf("command header %+v", h)
	}
	if o := eventsOf(events, "o"); !strings.Contains(o, "ran: uptime") || !strings.Contains(o, "warn") {
		t.Fatalf("command output %q", o)
	}
	h, events = env.replay(t, grant, byChannel[2])
	if h.Command != "" || h.Width != 80 || h.Height != 24 {
		t.Fatalf("shell header %+v", h)
	}
	if o := eventsOf(events, "o"); o != "héllo\nbye\n" {
		t.Fatalf("shell output %q", o)
	}
	if r := eventsOf(events, "r"); r != "120x40" {
		t.Fatalf("resizes %q", r)
	}
	// Uploaded files are removed.
	if files, _ := os.ReadDir(env.dir); len(files) != 0 {
		t.Fatalf("files left: %v", files)
	}
}

func TestRecordingReportIsRetried(t *testing.T) {
	_, opt := withRecorder(t)
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))), opt)
	g.cp.mu.Lock()
	g.cp.recordingErrors = 2
	g.cp.mu.Unlock()
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = mustSession(t, c).Output("id")
	_ = c.Close()
	if r := waitRecordings(t, g.cp, 1)[0]; r.Failed {
		t.Fatalf("report %+v", r)
	}
	g.cp.mu.Lock()
	defer g.cp.mu.Unlock()
	if g.cp.reportCalls != 3 {
		t.Fatalf("%d report attempts", g.cp.reportCalls)
	}
}

// Two channels opened at once get distinct numbers.
func TestConcurrentChannelsHaveDistinctNumbers(t *testing.T) {
	env, opt := withRecorder(t)
	grant := grantFor(t, targetServer(t, signer(t)))
	g := startGateway(t, grant, opt)
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := c.NewSession()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = s.Output("cmd-" + string(rune('a'+i)))
		}()
	}
	wg.Wait()
	_ = c.Close()
	waitEnd(t, g.cp)
	reports := waitRecordings(t, g.cp, 6)
	seen := map[int]bool{}
	commands := map[string]bool{}
	for _, r := range reports {
		if seen[r.Channel] {
			t.Fatalf("channel %d reported twice", r.Channel)
		}
		seen[r.Channel] = true
		h, _ := env.replay(t, grant, r)
		commands[h.Command] = true
	}
	if len(commands) != 6 {
		t.Fatalf("commands %v", commands)
	}
}

func TestChannelRefusedWithoutRecording(t *testing.T) {
	env, opt := withRecorder(t)
	env.keys.err = errors.New("openbao down")
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))), opt)
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, err = c.NewSession()
	if err == nil || !strings.Contains(err.Error(), "Session recording is unavailable") {
		t.Fatalf("session opened without recording: %v", err)
	}
}

func TestFailedUploadKeepsTheFile(t *testing.T) {
	env, opt := withRecorder(t)
	env.objects.failures = 100
	grant := grantFor(t, targetServer(t, signer(t)))
	g := startGateway(t, grant, opt)
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = mustSession(t, c).Output("id")
	_ = c.Close()
	r := waitRecordings(t, g.cp, 1)[0]
	if !r.Failed || r.SHA256 != "" || r.KeyCiphertext == "" {
		t.Fatalf("report %+v", r)
	}
	// Three quick attempts, then every 100 ms for the rest of the 500 ms.
	env.objects.mu.Lock()
	puts := env.objects.puts
	env.objects.mu.Unlock()
	if puts < 5 || puts > 9 {
		t.Fatalf("%d upload attempts", puts)
	}
	files, _ := filepath.Glob(filepath.Join(env.dir, "recording-*.bosrec.failed"))
	if len(files) != 1 {
		t.Fatalf("kept files: %v", files)
	}
	if pending, _ := filepath.Glob(filepath.Join(env.dir, "*.pending")); len(pending) != 0 {
		t.Fatalf("pending files left once reported: %v", pending)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "ran: id") {
		t.Fatal("plaintext in the kept file")
	}
	if _, err := recording.Parse(strings.NewReader(string(b))); err != nil {
		t.Fatalf("kept file: %v", err)
	}
}

// Object storage lost for longer than the quick attempts (ADR-0048): the
// upload goes on in the background, and the recording is reported as
// stored once it is.
func TestUploadRetriedInTheBackground(t *testing.T) {
	env, rec := withRecorder(t)
	env.objects.failures = 5 // three quick attempts, then two in the background
	// Patience well above the two background attempts: on a loaded runner
	// they can take longer than the half second the other tests use.
	opt := func(s *Server) {
		rec(s)
		s.Recorder.(*S3Recorder).Patience = 10 * time.Second
	}
	grant := grantFor(t, targetServer(t, signer(t)))
	g := startGateway(t, grant, opt)
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = mustSession(t, c).Output("id")
	_ = c.Close()
	r := waitRecordings(t, g.cp, 1)[0]
	if r.Failed || r.SHA256 == "" {
		t.Fatalf("report %+v", r)
	}
	if _, events := env.replay(t, grant, r); !strings.Contains(eventsOf(events, "o"), "ran: id") {
		t.Fatalf("events %v", events)
	}
	if files, _ := filepath.Glob(filepath.Join(env.dir, "recording-*.bosrec")); len(files) != 0 {
		t.Fatalf("temporary files left: %v", files)
	}
}

// brokenRecorder starts recordings whose writes fail.
type brokenRecorder struct{ finished chan struct{} }

func (b *brokenRecorder) Begin(context.Context, Grant, int) (ChannelRecording, error) { return b, nil }
func (b *brokenRecorder) Size(int, int)                                               {}
func (b *brokenRecorder) Start(string) error                                          { return nil }
func (b *brokenRecorder) Output([]byte) error                                         { return errors.New("disk full") }
func (b *brokenRecorder) Resize(int, int) error                                       { return nil }
func (b *brokenRecorder) Finish()                                                     { close(b.finished) }

func TestRecordingErrorEndsTheChannel(t *testing.T) {
	rec := &brokenRecorder{finished: make(chan struct{})}
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))), func(s *Server) { s.Recorder = rec })
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	sh := mustSession(t, c)
	in, _ := sh.StdinPipe()
	var out strings.Builder
	sh.Stdout = &out
	if err := sh.Shell(); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(in, "secret output\n")
	done := make(chan struct{})
	go func() { _ = sh.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("channel still open after a recording error")
	}
	if out.Len() != 0 {
		t.Fatalf("unrecorded output reached the user: %q", out.String())
	}
	select {
	case <-rec.finished:
	case <-time.After(5 * time.Second):
		t.Fatal("recording not finished")
	}
}
