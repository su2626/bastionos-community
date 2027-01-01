// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package sessionrec records the channels of connections (EP-SSH-04,
// ADR-0023): each channel to an encrypted file while it runs, then
// uploaded to object storage and reported to the control plane. A file
// left by a stop of the gateway is settled at its next start (ADR-0052).
// The SSH gateway records its sessions and desktops with it, the database
// gateway the exec and attach streams of Kubernetes (ADR-0084).
package sessionrec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/recording"
)

// DefaultPatience is how long a recording's upload and report are retried
// while object storage or the control plane cannot take them (ADR-0039).
const DefaultPatience = 15 * time.Minute

// DefaultUploadPatience is how long the gateways retry an upload: a
// storage chosen in the console may be on the other side of an Internet
// link (ADR-0163, ADR-0166). The encrypted file waits on the gateway's
// disk meanwhile, across restarts too.
const DefaultUploadPatience = 24 * time.Hour

// DataKeys gives recording data keys (openbao.Client).
type DataKeys interface {
	RecordingDataKey(ctx context.Context, org string) (openbao.DataKey, error)
}

// Uploader stores objects (objectstore.Store).
type Uploader interface {
	Put(ctx context.Context, key string, body io.ReadSeeker, size int64, contentType string) error
}

// Reporter tells the control plane about a recording.
type Reporter interface {
	Report(ctx context.Context, org, connection string, r Report) error
}

// Report is the gateway's report of one recording.
type Report struct {
	Channel       int       `json:"channel"`
	Failed        bool      `json:"failed,omitempty"`
	KeyCiphertext string    `json:"key_ciphertext"`
	Size          int64     `json:"size"`
	SHA256        string    `json:"sha256,omitempty"`
	StartedAt     time.Time `json:"started_at"`
	EndedAt       time.Time `json:"ended_at"`
	// StorageID names the storage chosen in the console the recording was
	// sent to (ADR-0166); empty for the installation's own.
	StorageID string `json:"storage_id,omitempty"`
}

// Storages tells where a recording is to be stored now (ADR-0166): the
// uploader, and the storage's id, empty for the installation's own.
type Storages interface {
	Current(ctx context.Context) (Uploader, string, error)
}

// Recorder records to temporary files in Dir, then uploads to Objects.
type Recorder struct {
	Keys    DataKeys
	Objects Uploader
	// Storages, when set, is asked before each upload; Objects then serves
	// only what it answers.
	Storages Storages
	CP       Reporter
	Dir      string // temporary files; os.TempDir() when empty
	Log      *slog.Logger
	// Patience is how long a recording's report is retried while the
	// control plane cannot record it (DefaultPatience when 0).
	Patience time.Duration
	// UploadPatience is how long an upload is retried while object storage
	// cannot take it (Patience when 0): longer for a bucket on the other
	// side of an Internet link.
	UploadPatience time.Duration
	// Transient tells whether a failed report may pass (the control plane
	// could not be reached, or failed): it is retried. Any error is, when
	// nil.
	Transient func(error) bool
	// Held tells whether a refused report is one the control plane
	// already holds (a retry after a lost answer, or after a restart).
	Held func(error) bool

	// Retry is the first delay between upload attempts (2 s when 0) and
	// Later the delay between background upload attempts (30 s when 0);
	// tests shorten them.
	Retry, Later time.Duration

	// resumed is set by Resume: a report may then be one the control
	// plane already holds (sent before the restart, its answer lost).
	resumed bool
}

// ObjectKey is where the recording of a channel is stored; the control
// plane derives the same key.
func ObjectKey(org, connection string, channel int) string {
	return fmt.Sprintf("recordings/%s/%s/%d.bosrec", org, connection, channel)
}

func (r *Recorder) transient(err error) bool {
	if err == nil {
		return false
	}
	if r.Transient == nil {
		return true
	}
	return r.Transient(err)
}

func (r *Recorder) held(err error) bool { return err != nil && r.Held != nil && r.Held(err) }

// patiently calls try until it succeeds, fails for good (!transient), or
// patience has passed. It waits first between attempts, twice as long each
// time, at most 30 s; failed is told of each attempt that will be retried.
// It returns the last error.
func (r *Recorder) patiently(patience, first time.Duration, try func() error, failed func(attempt int, err error)) error {
	deadline := time.Now().Add(patience)
	delay := first
	for attempt := 1; ; attempt++ {
		err := try()
		if err == nil || !r.transient(err) || !time.Now().Add(delay).Before(deadline) {
			return err
		}
		if failed != nil {
			failed(attempt, err)
		}
		time.Sleep(delay)
		delay = min(2*delay, 30*time.Second)
	}
}

// Begin gets a data key and opens the temporary file of a channel. kind
// is the recording's kind ("" for a terminal, recording.KindGuacamole for
// a desktop).
func (r *Recorder) Begin(ctx context.Context, org, connection string, channel int, kind string) (*Channel, error) {
	dk, err := r.Keys.RecordingDataKey(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("recording key: %w", err)
	}
	f, err := os.CreateTemp(r.Dir, "recording-*.bosrec")
	if err != nil {
		clear(dk.Plaintext)
		return nil, errors.New("recording file: cannot create")
	}
	h := sha256.New()
	return &Channel{r: r, org: org, connection: connection, kind: kind, channel: channel, key: dk, f: f, sum: h, out: io.MultiWriter(f, h),
		cols: 80, rows: 24, started: time.Now()}, nil
}

// Channel is the recording of one channel of a connection.
type Channel struct {
	r          *Recorder
	org        string
	connection string
	kind       string
	channel    int
	key        openbao.DataKey
	f          *os.File
	sum        hash.Hash
	out        io.Writer

	mu         sync.Mutex
	w          *recording.Writer
	cols, rows int
	started    time.Time
	err        error
}

// Size records the terminal size asked for, before the recording starts.
func (c *Channel) Size(cols, rows int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cols > 0 && rows > 0 {
		c.cols, c.rows = cols, rows
	}
}

// start creates the writer (c.mu held).
func (c *Channel) start(command string) error {
	if c.w != nil || c.err != nil {
		return c.err
	}
	c.started = time.Now()
	m := recording.Meta{Org: c.org, Connection: c.connection, Channel: c.channel, KeyCiphertext: c.key.Ciphertext,
		KeyContext: c.key.Context, Started: c.started.UTC()}
	h := recording.Header{Width: c.cols, Height: c.rows, Command: command, Kind: c.kind}
	w, err := recording.NewWriter(c.out, c.key.Plaintext, m, h, nil)
	clear(c.key.Plaintext) // the writer holds what it needs
	if err != nil {
		c.err = fmt.Errorf("recording: %w", err)
		return c.err
	}
	c.w = w
	return nil
}

// Start begins the recording when the shell or command starts.
func (c *Channel) Start(command string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.start(command)
}

// Output records what the terminal displayed (it starts the recording if
// needed).
func (c *Channel) Output(p []byte) error {
	c.mu.Lock()
	if err := c.start(""); err != nil {
		c.mu.Unlock()
		return err
	}
	w := c.w
	c.mu.Unlock()
	return w.Output(p)
}

// Resize records a window change.
func (c *Channel) Resize(cols, rows int) error {
	c.mu.Lock()
	if c.w == nil {
		c.mu.Unlock()
		c.Size(cols, rows)
		return nil
	}
	w := c.w
	c.mu.Unlock()
	return w.Resize(cols, rows)
}

// Finish closes, uploads and reports the recording. It never fails the
// channel: errors are logged and reported to the control plane.
func (c *Channel) Finish() {
	c.mu.Lock()
	defer c.mu.Unlock()
	path := c.f.Name()
	log := c.r.Log.With("connection_id", c.connection, "channel", c.channel)
	if c.w == nil {
		// Nothing ran on the channel: nothing to keep.
		clear(c.key.Plaintext)
		_ = c.f.Close()
		_ = os.Remove(path)
		return
	}
	ended := time.Now()
	report := Report{Channel: c.channel, KeyCiphertext: c.key.Ciphertext, StartedAt: c.started.UTC(), EndedAt: ended.UTC()}
	err := c.w.Close()
	if err == nil {
		err = c.f.Sync()
	}
	var size int64
	if err == nil {
		size, err = c.f.Seek(0, io.SeekEnd)
	}
	if err != nil {
		_ = c.f.Close()
		p := &pendingRecording{r: c.r, path: path, log: log, Connection: c.connection, Org: c.org, Report: report}
		p.uploaded(err)
		return
	}
	report.Size = size
	report.SHA256 = hex.EncodeToString(c.sum.Sum(nil))
	_ = c.f.Close()
	p := &pendingRecording{r: c.r, path: path, log: log,
		Connection: c.connection, Org: c.org, Report: report}
	// Written before the first upload attempt: a gateway that stops
	// before the recording is settled finds it again when it starts
	// (ADR-0052).
	_ = p.save()
	p.settle()
}

// pendingRecording is a recording not settled yet: its upload, then its
// report. It is kept next to the encrypted file, in a file of its own
// (".pending"), until both are done.
type pendingRecording struct {
	r    *Recorder
	path string // the encrypted file
	log  *slog.Logger

	Connection string `json:"connection_id"`
	Org        string `json:"org_id"`
	Report     Report `json:"report"`
	// Uploaded is set once the upload is settled (stored, or given up:
	// Report.Failed): only the report is left.
	Uploaded bool `json:"uploaded,omitempty"`
}

const (
	pendingSuffix = ".pending"
	failedSuffix  = ".failed"
)

func (p *pendingRecording) key() string { return ObjectKey(p.Org, p.Connection, p.Report.Channel) }

// save writes the pending file, durably: the temporary file is synced
// before it replaces the pending file, and the directory after. A
// recording whose pending file cannot be written is still settled; only a
// restart of the gateway meanwhile would lose track of it.
func (p *pendingRecording) save() error {
	err := p.write()
	if err != nil {
		p.log.Warn("session recording: cannot keep track of it on disk", "file", p.path, "error", err.Error())
	}
	return err
}

func (p *pendingRecording) write() error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tmp := p.path + pendingSuffix + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- a file of the gateway's own directory
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, p.path+pendingSuffix)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(p.path))
}

// syncDir makes the entries of a directory (a rename) durable.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the gateway's own directory
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// settle uploads the recording, then reports it. A few quick upload
// attempts while the channel closes; while object storage cannot be
// reached, the rest in the background (ADR-0048). The recording is
// reported once it is stored, or once the gateway gives up on it.
func (p *pendingRecording) settle() {
	if p.Uploaded {
		p.report()
		return
	}
	first := p.r.Retry
	if first == 0 {
		first = 2 * time.Second
	}
	patience := p.r.patience()
	if p.r.UploadPatience > 0 {
		patience = p.r.UploadPatience
	}
	try := p.upload
	warn := func(attempt int, err error) {
		p.log.Warn("session recording upload failed, retrying", "attempt", attempt, "error", err.Error())
	}
	if err := p.r.patiently(min(patience, 7*first), first, try, warn); err == nil || patience <= 7*first {
		p.uploaded(err)
		return
	}
	p.log.Warn("session recording upload pending; retrying in the background", "file", p.path,
		"object_key", p.key(), "for", patience.String())
	later := p.r.Later
	if later == 0 {
		later = 30 * time.Second
	}
	go func() {
		err := p.r.patiently(patience, later, try, warn)
		if err == nil {
			p.log.Info("session recording stored late")
		}
		p.uploaded(err)
	}()
}

// uploaded settles the upload: stored (err nil, the encrypted file is
// removed once the report is recorded) or failed (the encrypted file is kept for an operator, renamed
// ".failed"), then reports the recording.
func (p *pendingRecording) uploaded(err error) {
	if err != nil {
		p.Report.Failed, p.Report.SHA256 = true, ""
		kept := p.path + failedSuffix
		if rerr := os.Rename(p.path, kept); rerr != nil {
			kept = p.path
		}
		p.log.Error("session recording not stored; the encrypted file is kept", "file", kept, "error", err.Error())
	}
	// Written down before the local copy of a stored recording goes (once
	// the report is recorded), so that a stop in between does not take the
	// stored recording for a lost one.
	p.Uploaded = true
	_ = p.save()
	p.report()
}

// uploadTimeout bounds one attempt: 5 minutes, or what the recording takes
// at 256 KiB/s (2 Mbit/s), whichever is longer.
func uploadTimeout(size int64) time.Duration {
	return max(5*time.Minute, time.Duration(size/(256<<10))*time.Second)
}

// upload puts the file in object storage, once.
func (p *pendingRecording) upload() error {
	f, err := os.Open(p.path) // #nosec G304 -- a file the recorder created in its own directory
	if err != nil {
		return fmt.Errorf("recording file: %w", err)
	}
	defer func() { _ = f.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), uploadTimeout(p.Report.Size))
	defer cancel()
	to, id := p.r.Objects, ""
	if p.r.Storages != nil {
		if to, id, err = p.r.Storages.Current(ctx); err != nil {
			return err
		}
	}
	if err := to.Put(ctx, p.key(), f, p.Report.Size, "application/octet-stream"); err != nil {
		return err
	}
	p.Report.StorageID = id
	return nil
}

// report tells the control plane about the recording: without its row,
// a stored recording cannot be listed or replayed. It is retried while
// the control plane cannot record it, for reportPatience, in the
// background after the first attempts (ADR-0039). A report the control
// plane already holds (a retry after a lost answer, or after a restart of
// the gateway) is answered CONNECTION_STATE and ends the retries. If it is
// never recorded, it is logged in full so that an operator can recover it
// (it holds no secret: the data key is encrypted), and its pending file is
// kept for the next start of the gateway.
func (p *pendingRecording) report() {
	first := p.r.Retry
	if first == 0 {
		first = time.Second
	}
	patience := p.r.patience()
	report, log := p.Report, p.log
	attempts := 0
	try := func() error {
		attempts++
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := p.r.CP.Report(ctx, p.Org, p.Connection, report)
		if (attempts > 1 || p.r.resumed) && p.r.held(err) {
			return nil
		}
		return err
	}
	warn := func(attempt int, err error) {
		log.Warn("session recording report failed, retrying", "attempt", attempt, "error", err.Error())
	}
	full := func(level slog.Level, msg string, err error) {
		log.Log(context.Background(), level, msg, "error", err.Error(), "object_key", p.key(),
			"failed", report.Failed, "key_ciphertext", report.KeyCiphertext, "size", report.Size, "sha256", report.SHA256,
			"started_at", report.StartedAt, "ended_at", report.EndedAt)
	}
	done := func() {
		if !p.Report.Failed {
			_ = os.Remove(p.path) // stored and reported: the local copy is no longer needed
		}
		_ = os.Remove(p.path + pendingSuffix)
	}
	giveUp := func(err error) {
		full(slog.LevelError, "could not report a session recording", err)
		if !p.r.transient(err) {
			done() // refused: trying again at the next start would not help
		}
	}
	// A few quick attempts while the channel closes, then the rest in
	// the background.
	err := p.r.patiently(min(patience, 8*first), first, try, warn)
	if err == nil {
		done()
		return
	}
	if !p.r.transient(err) {
		giveUp(err)
		return
	}
	// The report is logged in full before the background retries: a
	// gateway that stops meanwhile does not wait for them.
	full(slog.LevelWarn, "session recording report pending; retrying in the background", err)
	go func() {
		if err := p.r.patiently(patience, 30*time.Second, try, warn); err != nil {
			giveUp(err)
			return
		}
		log.Info("session recording reported late")
		done()
	}()
}

func (r *Recorder) patience() time.Duration {
	if r.Patience <= 0 {
		return DefaultPatience
	}
	return r.Patience
}

// Resume settles what a previous run of the gateway left in Dir
// (ADR-0052), in the background; call it before the gateway takes
// connections. Each pending file resumes where its recording stopped:
// upload, then report. An encrypted file without one belongs to a
// channel the gateway did not end (it stopped meanwhile): its end is
// missing, so it cannot be replayed; it is reported failed and kept for
// an operator. Nothing is resumed without a Dir of the gateway's own.
func (r *Recorder) Resume() {
	if r.Dir == "" {
		return
	}
	entries, err := os.ReadDir(r.Dir)
	if err != nil {
		r.Log.Warn("session recordings: cannot read the directory", "dir", r.Dir, "error", err.Error())
		return
	}
	r.resumed = true
	tracked := map[string]bool{}
	for _, e := range entries {
		if name := e.Name(); strings.HasSuffix(name, ".bosrec"+pendingSuffix) {
			tracked[strings.TrimSuffix(name, pendingSuffix)] = true
			r.resumePending(filepath.Join(r.Dir, name))
		}
	}
	for _, e := range entries {
		if name := e.Name(); strings.HasPrefix(name, "recording-") && strings.HasSuffix(name, ".bosrec") && !tracked[name] {
			r.resumeCut(filepath.Join(r.Dir, name))
		}
	}
}

func (r *Recorder) resumePending(name string) {
	b, err := os.ReadFile(name) // #nosec G304 -- a file of the gateway's own directory
	p := &pendingRecording{r: r, path: strings.TrimSuffix(name, pendingSuffix)}
	if err == nil {
		err = json.Unmarshal(b, p)
	}
	if err != nil || p.Connection == "" || p.Org == "" {
		r.Log.Error("session recording: unreadable pending file, kept", "file", name)
		return
	}
	p.log = r.Log.With("connection_id", p.Connection, "channel", p.Report.Channel)
	if !p.Uploaded {
		if _, err := os.Stat(p.path); err != nil {
			p.uploaded(fmt.Errorf("recording file lost: %w", err))
			return
		}
	}
	p.log.Info("session recording left by the previous run: settling it", "file", p.path, "uploaded", p.Uploaded)
	go p.settle()
}

func (r *Recorder) resumeCut(path string) {
	f, err := os.Open(path) // #nosec G304 -- a file of the gateway's own directory
	if err != nil {
		return
	}
	fi, statErr := f.Stat()
	sealed, err := recording.Parse(f)
	_ = f.Close()
	if statErr != nil || err != nil {
		if statErr == nil && fi.Size() == 0 {
			_ = os.Remove(path) // nothing ran on the channel
			return
		}
		_ = os.Rename(path, path+failedSuffix)
		r.Log.Error("session recording: unreadable file left by the previous run, kept", "file", path+failedSuffix)
		return
	}
	m := sealed.Meta
	ended := fi.ModTime().UTC()
	if ended.Before(m.Started) {
		ended = m.Started
	}
	p := &pendingRecording{r: r, path: path, Connection: m.Connection, Org: m.Org, Uploaded: true,
		Report: Report{Channel: m.Channel, Failed: true, KeyCiphertext: m.KeyCiphertext, Size: fi.Size(),
			StartedAt: m.Started.UTC(), EndedAt: ended}}
	p.log = r.Log.With("connection_id", p.Connection, "channel", p.Report.Channel)
	kept := path + failedSuffix
	if err := os.Rename(path, kept); err != nil {
		kept = path
	}
	p.log.Error("session recording cut by a stop of the gateway: its end is missing; reported failed, the encrypted file is kept",
		"file", kept)
	_ = p.save()
	go p.report()
}
