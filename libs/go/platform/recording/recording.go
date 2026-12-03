// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package recording writes and reads encrypted session recordings
// (EP-SSH-04, ADR-0023).
//
// A recording is an asciicast v2 stream (a JSON header line, then one JSON
// event per line) encrypted with Tink's AES-GCM-HKDF streaming AEAD under a
// data key of its own. The key comes from the OpenBao Transit "recordings"
// key (envelope encryption, ADR-0010); its ciphertext travels in the
// object's metadata, so the object holds everything needed to replay it
// except the right to decrypt the data key.
//
// Object layout:
//
//	"BOSREC1\n" | uint32 big-endian length | metadata JSON | ciphertext
//
// The metadata bytes are the associated data of the stream: changing them,
// or moving a ciphertext under another recording's metadata, fails the
// decryption. The stream authenticates its own end, so a truncated object
// is detected too.
package recording

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tink-crypto/tink-go/v2/streamingaead/subtle"
)

// Format names the version of the object layout and cipher.
const Format = "bastionos-recording/v1"

// KeySize is the size of a data key (AES-256).
const KeySize = 32

const (
	magic       = "BOSREC1\n"
	maxMeta     = 64 << 10
	segmentSize = 64 << 10
	hkdfHash    = "SHA256"
)

// Meta describes a recording. It is stored in clear (and authenticated) at
// the start of the object.
type Meta struct {
	Format     string `json:"format"`
	Org        string `json:"org_id"`
	Connection string `json:"connection_id"`
	// Channel is the index of the session channel within the connection,
	// from 1.
	Channel int `json:"channel"`
	// KeyCiphertext is the data key encrypted by OpenBao Transit
	// ("vault:vN:…"); KeyContext the derivation context it was made with.
	KeyCiphertext string    `json:"key_ciphertext"`
	KeyContext    string    `json:"key_context"`
	Started       time.Time `json:"started_at"`
}

// Header is the asciicast v2 header line.
type Header struct {
	Version   int               `json:"version"`
	Width     int               `json:"width"`
	Height    int               `json:"height"`
	Timestamp int64             `json:"timestamp"`
	Command   string            `json:"command,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	// Kind is what the output events hold: absent for a terminal,
	// KindGuacamole for a remote desktop (ADR-0067), whose width and
	// height are in pixels. Players of asciicast ignore it.
	Kind string `json:"bastion_kind,omitempty"`
}

// KindGuacamole marks a recording whose output events are Guacamole
// instructions, as guacd sent them to the browser.
const KindGuacamole = "guacamole"

func newAEAD(key []byte) (*subtle.AESGCMHKDF, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("recording: data key must be %d bytes", KeySize)
	}
	return subtle.NewAESGCMHKDF(key, hkdfHash, KeySize, segmentSize, 0)
}

// Writer appends events to an encrypted recording. It is safe for
// concurrent use (output and resize events come from different goroutines).
type Writer struct {
	mu    sync.Mutex
	enc   io.WriteCloser
	start time.Time
	now   func() time.Time
	carry []byte // an incomplete UTF-8 sequence at the end of the last output
	err   error
}

// NewWriter writes the object header and returns a Writer of events
// encrypted under key. now gives event times (time.Now when nil).
func NewWriter(dst io.Writer, key []byte, m Meta, h Header, now func() time.Time) (*Writer, error) {
	if now == nil {
		now = time.Now
	}
	m.Format = Format
	meta, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(meta) > maxMeta {
		return nil, errors.New("recording: metadata too large")
	}
	a, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	var pre bytes.Buffer
	pre.WriteString(magic)
	_ = binary.Write(&pre, binary.BigEndian, uint32(len(meta))) // #nosec G115 -- bounded by maxMeta
	pre.Write(meta)
	if _, err := dst.Write(pre.Bytes()); err != nil {
		return nil, err
	}
	enc, err := a.NewEncryptingWriter(dst, meta)
	if err != nil {
		return nil, err
	}
	w := &Writer{enc: enc, start: now(), now: now}
	h.Version = 2
	h.Timestamp = w.start.Unix()
	line, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if err := w.write(append(line, '\n')); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Writer) write(p []byte) error {
	if w.err != nil {
		return w.err
	}
	if _, err := w.enc.Write(p); err != nil {
		w.err = err
	}
	return w.err
}

func (w *Writer) event(kind, data string) error {
	t := w.now().Sub(w.start).Seconds()
	line, err := json.Marshal([]any{float64(int64(t*1e6)) / 1e6, kind, data})
	if err != nil {
		return err
	}
	return w.write(append(line, '\n'))
}

// Output records bytes the terminal displayed. A multi-byte character split
// across two calls is recorded whole; invalid UTF-8 becomes U+FFFD.
func (w *Writer) Output(p []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	b := append(w.carry, p...)
	w.carry = nil
	// Keep back the start of a character whose remaining bytes are still
	// to come (at most utf8.UTFMax-1 bytes).
	for i := 1; i < utf8.UTFMax && i <= len(b); i++ {
		c := b[len(b)-i]
		if utf8.RuneStart(c) {
			if !utf8.FullRune(b[len(b)-i:]) {
				w.carry = append([]byte(nil), b[len(b)-i:]...)
				b = b[:len(b)-i]
			}
			break
		}
	}
	if len(b) == 0 {
		return w.err
	}
	return w.event("o", string(b))
}

// Resize records a new terminal size.
func (w *Writer) Resize(cols, rows int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.event("r", fmt.Sprintf("%dx%d", cols, rows))
}

// Close flushes the last output and authenticates the end of the stream.
// It does not close the destination.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.carry) > 0 {
		_ = w.event("o", string(w.carry))
		w.carry = nil
	}
	if err := w.enc.Close(); err != nil && w.err == nil {
		w.err = err
	}
	return w.err
}

// ErrFormat means the object is not a recording of a known format.
var ErrFormat = errors.New("recording: not a BastionOS recording")

// Sealed is a parsed recording object, still encrypted.
type Sealed struct {
	Meta Meta
	raw  []byte
	body io.Reader
}

// Parse reads the object header from r.
func Parse(r io.Reader) (*Sealed, error) {
	pre := make([]byte, len(magic)+4)
	if _, err := io.ReadFull(r, pre); err != nil {
		return nil, ErrFormat
	}
	if string(pre[:len(magic)]) != magic {
		return nil, ErrFormat
	}
	n := binary.BigEndian.Uint32(pre[len(magic):])
	if n == 0 || n > maxMeta {
		return nil, ErrFormat
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, ErrFormat
	}
	var m Meta
	if err := json.Unmarshal(raw, &m); err != nil || m.Format != Format {
		return nil, ErrFormat
	}
	return &Sealed{Meta: m, raw: raw, body: r}, nil
}

// Open returns the plaintext asciicast stream. Reading it fails if the
// object was altered or truncated; the error then comes from Read, so a
// caller must read to the end before trusting the content.
func (s *Sealed) Open(key []byte) (io.Reader, error) {
	a, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return a.NewDecryptingReader(s.body, s.raw)
}
