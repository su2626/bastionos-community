// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// SFTP relay (EP-SSH-03, ADR-0024). The gateway reads every SFTP packet
// between the user and the target (version 3, the one OpenSSH speaks):
// each request is checked against the connection's actions before it
// reaches the target. Each file operation is reported to the control plane
// twice: as started before the request reaches the target (ADR-0097), and
// when it ends, before the user sees its answer, with the same ID. A
// refused request is answered by the gateway (permission denied) and never
// reaches the target. A report that cannot be made ends the channel: no
// file is read, written, removed or renamed on the target unaudited.

// SFTP packet types (draft-ietf-secsh-filexfer-02).
const (
	fxpInit     = 1
	fxpVersion  = 2
	fxpOpen     = 3
	fxpClose    = 4
	fxpRead     = 5
	fxpWrite    = 6
	fxpLstat    = 7
	fxpFstat    = 8
	fxpSetstat  = 9
	fxpFsetstat = 10
	fxpOpendir  = 11
	fxpReaddir  = 12
	fxpRemove   = 13
	fxpMkdir    = 14
	fxpRmdir    = 15
	fxpRealpath = 16
	fxpStat     = 17
	fxpRename   = 18
	fxpReadlink = 19
	fxpSymlink  = 20
	fxpStatus   = 101
	fxpHandle   = 102
	fxpData     = 103
	fxpExtended = 200
)

// Open flags and status codes.
const (
	fxfRead   = 0x01
	fxfWrite  = 0x02
	fxfAppend = 0x04
	fxfCreat  = 0x08
	fxfTrunc  = 0x10
	fxfExcl   = 0x20
	fxfChange = fxfWrite | fxfAppend | fxfCreat | fxfTrunc | fxfExcl

	fxOK               = 0
	fxEOF              = 1
	fxFailure          = 4
	fxPermissionDenied = 3
	fxBadMessage       = 5
	fxOpUnsupported    = 8
)

// Limits of the relay.
const (
	sftpMaxPacket  = 1 << 20 // OpenSSH sends at most 256 KiB
	sftpMaxPending = 4096    // requests waiting for their answer
	sftpMaxHandles = 1024    // files and directories open at once
	sftpMaxPath    = 4096
)

// Extensions relayed without a check: they only read metadata.
var sftpReadOnlyExtensions = map[string]bool{
	"statvfs@openssh.com": true, "fstatvfs@openssh.com": true, "limits@openssh.com": true,
	"expand-path@openssh.com": true, "home-directory": true, "users-groups-by-id@openssh.com": true,
}

// TransferItem is one file operation reported to the control plane.
type TransferItem struct {
	ID         string `json:"id"`
	Channel    int    `json:"channel"`
	Operation  string `json:"operation"`
	Path       string `json:"path"`
	TargetPath string `json:"target_path,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	// SHA256 is the digest of a file copied whole (exchange drive,
	// clipboard: ADR-0135).
	SHA256    string    `json:"sha256,omitempty"`
	Outcome   string    `json:"outcome"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	// Copy is set on both sides of a copy between two file browsers.
	Copy *TransferCopy `json:"copy,omitempty"`
}

// TransferCopy ties one side of a copy to the other: the ID both sides
// report, and the other side's connection and file.
type TransferCopy struct {
	ID         string `json:"id"`
	Connection string `json:"connection_id"`
	Path       string `json:"path"`
}

// copyMark says that operations at path are a side of a copy.
type copyMark struct {
	path string
	copy *TransferCopy
}

// outcomeStarted is the outcome of the report made before a request
// reaches the target; the report of its end carries the same ID.
const outcomeStarted = "started"

// sftpOp is a request waiting for the target's answer.
type sftpOp struct {
	typ     byte
	id      string // of its reports, when op is not ""
	copy    *TransferCopy
	op      string // reported operation, "" when the request is not reported
	path    string
	target  string
	handle  string
	n       int64 // bytes of a write
	read    bool  // an open for reading
	write   bool  // an open for writing
	alters  bool  // an open that creates or truncates
	dir     bool  // an opendir
	part    bool  // a step of the replacement under way, not reported alone
	started time.Time
}

// sftpFile is a handle the target gave.
type sftpFile struct {
	id, op      string // the open's reported operation and the ID of its reports
	copy        *TransferCopy
	path        string
	dir         bool
	read, write bool
	alters      bool  // opened to create or truncate
	readBytes   int64 // bytes the user read
	wroteBytes  int64 // bytes the target confirmed written
	readFailed  bool  // a read failed (other than at the end of the file)
	writeFailed bool  // a write failed
	interrupted bool  // the user stopped it before its end
	part        bool  // opened by a step of the replacement under way
	started     time.Time
}

// transfers are the operations a closed (or interrupted) file amounts to:
// a download when it was read (or opened to read only), an upload when it
// was written or opened to create or truncate it, or opened to write and
// not read. A file opened for both may be both.
func (s *sftpRelay) transfers(f *sftpFile, outcome string) []TransferItem {
	var out []TransferItem
	read := f.read && (f.readBytes > 0 || f.readFailed)
	// A failed read or write fails its direction, whatever the close said.
	or := func(failed bool) string {
		if failed && outcome == "ok" {
			return "failed"
		}
		if f.interrupted && outcome == "ok" {
			return "interrupted"
		}
		return outcome
	}
	if f.read && (read || !f.write) {
		out = append(out, s.item("download", f.path, "", f.readBytes, or(f.readFailed), f.started))
	}
	if f.write && (f.wroteBytes > 0 || f.writeFailed || f.alters || !read) {
		out = append(out, s.item("upload", f.path, "", f.wroteBytes, or(f.writeFailed), f.started))
	}
	for i := range out {
		out[i].Copy = f.copy
	}
	if f.id == "" {
		return out
	}
	// The end of the operation reported as started keeps its ID, so that
	// it completes that record.
	for i := range out {
		if out[i].Operation == f.op {
			out[i].ID = f.id
			return out
		}
	}
	// Opened for both, then only read: the upload started ends too.
	it := s.item(f.op, f.path, "", 0, outcome, f.started)
	it.ID = f.id
	return append(out, it)
}

// errSFTPAudit ends a channel whose file operations cannot be reported.
var errSFTPAudit = errors.New("file transfer report failed")

// sftpRelay filters one SFTP channel.
type sftpRelay struct {
	channel          int
	download, upload bool
	report           func(TransferItem) error
	log              *slog.Logger

	toClient, toServer io.Writer
	clientMu           sync.Mutex // whole packets to the client

	mu      sync.Mutex
	pending map[uint32]sftpOp
	handles map[string]*sftpFile
	repl    *sftpReplace
	copies  map[string]copyMark // by operation: "download", "upload"
	ended   bool
}

// Copying marks what follows of operation op at path as a side of the copy
// c, until it is called with nil.
func (s *sftpRelay) Copying(op, path string, c *TransferCopy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c == nil {
		delete(s.copies, op)
		return
	}
	if s.copies == nil {
		s.copies = map[string]copyMark{}
	}
	s.copies[op] = copyMark{path, c}
}

// copyOf is the copy the operation op at path is a side of, if any (s.mu
// held).
func (s *sftpRelay) copyOf(op, path string) *TransferCopy {
	if m, ok := s.copies[op]; ok && m.path == path {
		return m.copy
	}
	return nil
}

func newSFTPRelay(g Grant, channel int, report func(TransferItem) error, log *slog.Logger, toClient, toServer io.Writer) *sftpRelay {
	return &sftpRelay{channel: channel, download: g.May("download"), upload: g.May("upload"), report: report, log: log,
		toClient: toClient, toServer: toServer, pending: map[uint32]sftpOp{}, handles: map[string]*sftpFile{}}
}

// readPacket reads one packet: its type and body (after the type).
func readPacket(r io.Reader, buf []byte) (byte, []byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, buf, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 1 || n > sftpMaxPacket {
		return 0, nil, buf, fmt.Errorf("sftp packet of %d bytes", n)
	}
	if cap(buf) < int(n)+4 {
		buf = make([]byte, int(n)+4)
	}
	buf = buf[:int(n)+4]
	copy(buf, hdr[:])
	if _, err := io.ReadFull(r, buf[4:]); err != nil {
		return 0, nil, buf, err
	}
	return buf[4], buf[5:], buf, nil
}

// reader reads SFTP fields; a short packet sets bad.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) u32() uint32 {
	if len(r.b) < 4 {
		r.bad = true
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *reader) str() string {
	n := r.u32()
	if r.bad || uint64(n) > uint64(len(r.b)) {
		r.bad = true
		return ""
	}
	s := string(r.b[:n])
	r.b = r.b[n:]
	return s
}

func (r *reader) skip(n int) {
	if len(r.b) < n {
		r.bad = true
		return
	}
	r.b = r.b[n:]
}

// cleanPath makes a path the control plane can store: valid UTF-8,
// no NUL, at most 4096 bytes; "." when empty.
func cleanPath(p string) string {
	p = strings.ToValidUTF8(strings.ReplaceAll(p, "\x00", "�"), "�")
	if len(p) > sftpMaxPath {
		cut := sftpMaxPath
		for cut > 0 && !utf8.RuneStart(p[cut]) {
			cut--
		}
		p = p[:cut]
	}
	if p == "" {
		return "."
	}
	return p
}

// status builds a status answer to request id. msg is one of the
// gateway's own short messages.
func status(id, code uint32, msg string) []byte {
	b := make([]byte, 0, 4+1+4+4+4+len(msg)+4)
	b = binary.BigEndian.AppendUint32(b, uint32(1+4+4+4+len(msg)+4)) // #nosec G115 -- short constant message
	b = append(b, fxpStatus)
	b = binary.BigEndian.AppendUint32(b, id)
	b = binary.BigEndian.AppendUint32(b, code)
	b = binary.BigEndian.AppendUint32(b, uint32(len(msg))) // #nosec G115 -- short constant message
	b = append(b, msg...)
	b = binary.BigEndian.AppendUint32(b, 0) // language tag
	return b
}

func (s *sftpRelay) writeClient(p []byte) error {
	s.clientMu.Lock()
	defer s.clientMu.Unlock()
	_, err := s.toClient.Write(p)
	return err
}

func (s *sftpRelay) item(op, path, target string, bytes int64, outcome string, started time.Time) TransferItem {
	return TransferItem{ID: uuid.Must(uuid.NewV7()).String(), Channel: s.channel, Operation: op, Path: cleanPath(path),
		TargetPath: target, Bytes: bytes, Outcome: outcome, StartedAt: started.UTC(), EndedAt: time.Now().UTC()}
}

// denied is the report of a refused operation.
func (s *sftpRelay) denied(op, path, target string) TransferItem {
	it := s.item(op, path, target, 0, "denied", time.Now())
	s.mu.Lock()
	defer s.mu.Unlock()
	it.Copy = s.copyOf(op, path)
	return it
}

// deny reports a refused operation (when op is not "") and answers it.
func (s *sftpRelay) deny(id uint32, op, path, target string) error {
	if op != "" {
		if target != "" {
			target = cleanPath(target)
		}
		if err := s.report(s.denied(op, path, target)); err != nil {
			return fmt.Errorf("%w: %w", errSFTPAudit, err)
		}
	}
	return s.writeClient(status(id, fxPermissionDenied, "Permission denied by BastionOS"))
}

// FromClient relays the user's requests to the target, checking each.
func (s *sftpRelay) FromClient(r io.Reader) error {
	var buf []byte
	first := true
	for {
		typ, body, b, err := readPacket(r, buf)
		buf = b
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if first {
			// The first packet is the client's version; nothing else
			// goes before it.
			if typ != fxpInit {
				return errors.New("sftp: no init")
			}
			first = false
			if _, err := s.toServer.Write(buf); err != nil {
				return err
			}
			continue
		}
		rd := &reader{b: body}
		id := rd.u32()
		if rd.bad {
			return errors.New("sftp: short request")
		}
		forward, err := s.check(id, typ, rd)
		if err != nil {
			return err
		}
		if forward {
			if typ == fxpOpen {
				buf = s.closed(id, buf)
			}
			if _, err := s.toServer.Write(buf); err != nil {
				return err
			}
		}
	}
}

// closed is the open request pkt, made to create the file with mode 0600
// when it is the one that keeps a replacement's new content: were it open to
// others even for a moment, whoever opened it then would read all that is
// written later. The SFTP client has no way to ask for it.
func (s *sftpRelay) closed(id uint32, pkt []byte) []byte {
	s.mu.Lock()
	part := s.pending[id].part
	s.mu.Unlock()
	rd := &reader{b: pkt[9:]} // length, type, id
	path := rd.str()
	flags := rd.u32()
	if !part || rd.bad || flags&fxfExcl == 0 {
		return pkt
	}
	out := slices.Clone(pkt[:9+4+len(path)+4])
	out = binary.BigEndian.AppendUint32(out, 0x4) // SSH_FILEXFER_ATTR_PERMISSIONS
	out = binary.BigEndian.AppendUint32(out, 0o600)
	binary.BigEndian.PutUint32(out, uint32(len(out)-4)) //nolint:gosec // shorter than sftpMaxPacket
	return out
}

// check decides one request: forward it (and remember it), or answer it
// here.
func (s *sftpRelay) check(id uint32, typ byte, rd *reader) (bool, error) {
	now := time.Now()
	op := sftpOp{typ: typ, started: now}
	switch typ {
	case fxpOpen:
		// An open for writing needs upload, one for reading only needs
		// download. A file opened for both without download is written
		// only: its reads are refused.
		op.path = rd.str()
		flags := rd.u32()
		op.write = flags&fxfChange != 0
		op.alters = flags&(fxfCreat|fxfTrunc|fxfExcl) != 0
		op.read = (flags&fxfRead != 0 || !op.write) && s.download
		if rd.bad {
			break
		}
		switch {
		case op.write && !s.upload:
			return false, s.deny(id, "upload", op.path, "")
		case !op.write && !s.download:
			return false, s.deny(id, "download", op.path, "")
		}
		op.op = "download"
		if op.write {
			op.op = "upload"
		}
	case fxpOpendir:
		op.path, op.dir = rd.str(), true
	case fxpRead, fxpWrite, fxpFsetstat, fxpClose, fxpReaddir, fxpFstat:
		op.handle = rd.str()
		if rd.bad {
			break
		}
		s.mu.Lock()
		f := s.handles[op.handle]
		s.mu.Unlock()
		if f == nil {
			// Only handles the target gave through this relay exist.
			return false, s.writeClient(status(id, fxFailure, "No such handle"))
		}
		op.path = f.path
		switch typ {
		case fxpWrite:
			rd.skip(8) // offset
			data := rd.str()
			op.n = int64(len(data))
			if !f.write {
				return false, s.writeClient(status(id, fxPermissionDenied, "Permission denied by BastionOS"))
			}
		case fxpRead:
			if !f.read {
				return false, s.writeClient(status(id, fxPermissionDenied, "Permission denied by BastionOS"))
			}
		case fxpFsetstat:
			if !s.upload {
				return false, s.deny(id, "setstat", f.path, "")
			}
			op.op = "setstat"
		}
	case fxpSetstat, fxpRemove, fxpMkdir, fxpRmdir:
		op.path = rd.str()
		op.op = map[byte]string{fxpSetstat: "setstat", fxpRemove: "remove", fxpMkdir: "mkdir", fxpRmdir: "rmdir"}[typ]
		if !rd.bad && !s.upload {
			return false, s.deny(id, op.op, op.path, "")
		}
	case fxpRename, fxpSymlink:
		op.path, op.target = rd.str(), rd.str()
		op.op = "rename"
		if typ == fxpSymlink {
			// OpenSSH's sftp-server, like every common client, takes the
			// two paths in the reverse order of the draft: what the link
			// points to first, then the link. Report the link as the path.
			op.op = "symlink"
			op.path, op.target = op.target, op.path
		}
		if !rd.bad && !s.upload {
			return false, s.deny(id, op.op, op.path, op.target)
		}
	case fxpLstat, fxpStat, fxpRealpath, fxpReadlink:
		op.path = rd.str()
	case fxpExtended:
		name := rd.str()
		switch {
		case rd.bad:
		case sftpReadOnlyExtensions[name]:
		case name == "posix-rename@openssh.com" || name == "hardlink@openssh.com":
			op.path, op.target = rd.str(), rd.str()
			op.op = "rename"
			if name == "hardlink@openssh.com" {
				op.op = "link"
			}
			if !rd.bad && !s.upload {
				return false, s.deny(id, op.op, op.path, op.target)
			}
		case name == "lsetstat@openssh.com":
			op.path, op.op = rd.str(), "setstat"
			if !rd.bad && !s.upload {
				return false, s.deny(id, op.op, op.path, "")
			}
		case name == "fsync@openssh.com":
			h := rd.str()
			s.mu.Lock()
			f := s.handles[h]
			s.mu.Unlock()
			if f == nil || !f.write {
				return false, s.writeClient(status(id, fxPermissionDenied, "Permission denied by BastionOS"))
			}
		default:
			return false, s.writeClient(status(id, fxOpUnsupported, "Not supported through BastionOS"))
		}
	default:
		return false, s.writeClient(status(id, fxOpUnsupported, "Not supported through BastionOS"))
	}
	if rd.bad {
		return false, s.writeClient(status(id, fxBadMessage, "Malformed request"))
	}
	s.mu.Lock()
	if _, dup := s.pending[id]; dup || len(s.pending) >= sftpMaxPending ||
		((typ == fxpOpen || typ == fxpOpendir) && len(s.handles) >= sftpMaxHandles) {
		s.mu.Unlock()
		return false, s.writeClient(status(id, fxFailure, "Too many requests"))
	}
	if op.op != "" && s.repl.covers(op) {
		op.op, op.part = "", true
	}
	if op.op != "" {
		op.id = uuid.Must(uuid.NewV7()).String()
		op.copy = s.copyOf(op.op, op.path)
	}
	s.pending[id] = op
	s.mu.Unlock()
	if op.op != "" {
		// Recorded before the target sees it (ADR-0097): a request that
		// cannot be recorded never runs. The channel ends, and End
		// reports the request as interrupted if it still can.
		it := s.item(op.op, op.path, cleanTarget(op.target), 0, outcomeStarted, op.started)
		it.ID, it.Copy = op.id, op.copy
		if err := s.report(it); err != nil {
			return false, fmt.Errorf("%w: %w", errSFTPAudit, err)
		}
	}
	return true, nil
}

func cleanTarget(p string) string {
	if p == "" {
		return ""
	}
	return cleanPath(p)
}

// FromServer relays the target's answers to the user, reporting each
// file operation that ends before its answer is passed on.
func (s *sftpRelay) FromServer(r io.Reader) error {
	var buf []byte
	first := true
	for {
		typ, body, b, err := readPacket(r, buf)
		buf = b
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		rd := &reader{b: body}
		if first {
			// Only version 3 is understood: anything else ends the channel
			// rather than pass unchecked.
			if typ != fxpVersion || rd.u32() != 3 {
				return errors.New("sftp: the target does not speak version 3")
			}
			first = false
		} else if err := s.answer(typ, rd); err != nil {
			return err
		}
		if err := s.writeClient(buf); err != nil {
			return err
		}
	}
}

// answer updates the state for one answer of the target and reports what
// it ends.
func (s *sftpRelay) answer(typ byte, rd *reader) error {
	id := rd.u32()
	s.mu.Lock()
	op, ok := s.pending[id]
	delete(s.pending, id)
	var done []TransferItem
	if ok {
		done = s.update(op, typ, rd)
	}
	s.mu.Unlock()
	for _, it := range done {
		if err := s.report(it); err != nil {
			return fmt.Errorf("%w: %w", errSFTPAudit, err)
		}
	}
	return nil
}

// update applies an answer to a pending request (s.mu held) and returns
// the file operations it ends, if any.
func (s *sftpRelay) update(op sftpOp, typ byte, rd *reader) []TransferItem {
	code := uint32(fxFailure)
	if typ == fxpStatus {
		code = rd.u32()
	}
	switch op.typ {
	case fxpOpen, fxpOpendir:
		if typ == fxpHandle {
			h := rd.str()
			if !rd.bad {
				s.handles[h] = &sftpFile{id: op.id, copy: op.copy, op: op.op, path: op.path, dir: op.dir, read: op.read, write: op.write,
					alters: op.alters, part: op.part, started: op.started}
			}
			return nil
		}
		if op.dir || op.op == "" {
			return nil
		}
		return []TransferItem{s.endOf(op, "failed")}
	case fxpRead:
		if f := s.handles[op.handle]; f != nil {
			switch {
			case typ == fxpData:
				f.readBytes += int64(len(rd.str()))
			case typ != fxpStatus || code != fxEOF:
				f.readFailed = true
			}
		}
		return nil
	case fxpWrite:
		if f := s.handles[op.handle]; f != nil {
			if typ == fxpStatus && code == fxOK {
				f.wroteBytes += op.n
			} else {
				f.writeFailed = true
			}
		}
		return nil
	case fxpClose:
		f := s.handles[op.handle]
		delete(s.handles, op.handle)
		if f == nil || f.dir {
			return nil
		}
		if f.part {
			s.repl.wrote(f)
			return nil
		}
		outcome := "ok"
		if typ != fxpStatus || code != fxOK {
			outcome = "failed"
		}
		return s.transfers(f, outcome)
	}
	if op.op == "" {
		return nil
	}
	outcome := "ok"
	if typ != fxpStatus || code != fxOK {
		outcome = "failed"
	}
	return []TransferItem{s.endOf(op, outcome)}
}

// endOf is the report of the end of a request reported as started: the
// same ID.
func (s *sftpRelay) endOf(op sftpOp, outcome string) TransferItem {
	it := s.item(op.op, op.path, cleanTarget(op.target), 0, outcome, op.started)
	it.Copy = op.copy
	if op.id != "" {
		it.ID = op.id
	}
	return it
}

// Interrupt marks the open files at path as stopped by the user before
// their end: closing them reports them interrupted, not ok.
func (s *sftpRelay) Interrupt(path string) {
	path = cleanPath(path)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.handles {
		if !f.dir && f.path == path {
			f.interrupted = true
		}
	}
}

// sftpReplace is the replacement of a file by the file browser: several
// requests to the target (a file beside it, its rights, the renames) that
// amount to one upload, reported once under the name the user gave.
type sftpReplace struct {
	id, path string
	// real is the file replaced, links followed; names are the paths beside
	// it that the gateway chose, which nothing else uses.
	real    string
	names   []string
	copy    *TransferCopy
	bytes   int64
	started time.Time
}

// covers reports whether op is a step of the replacement. The browser runs
// one transfer at a time: an open for writing meanwhile is the
// replacement's.
func (r *sftpReplace) covers(op sftpOp) bool {
	if r == nil {
		return false
	}
	return (op.typ == fxpOpen && op.write) || slices.Contains(r.names, op.path) ||
		(op.path == r.real && slices.Contains(r.names, op.target))
}

func (r *sftpReplace) wrote(f *sftpFile) {
	if r != nil {
		r.bytes += f.wroteBytes
	}
}

// replaced is the report of the end of the replacement, which it forgets
// (s.mu held).
func (s *sftpRelay) replaced(outcome string) TransferItem {
	r := s.repl
	s.repl = nil
	it := s.item("upload", r.path, "", r.bytes, outcome, r.started)
	it.ID, it.Copy = r.id, r.copy
	return it
}

// Replace begins the replacement of the file at path, found at real: it is
// checked and reported as an upload of path, before the target sees any of
// it. EndReplace ends it.
func (s *sftpRelay) Replace(path, real string, names ...string) error {
	if !s.upload {
		if err := s.report(s.denied("upload", path, "")); err != nil {
			return fmt.Errorf("%w: %w", errSFTPAudit, err)
		}
		return fs.ErrPermission
	}
	r := &sftpReplace{id: uuid.Must(uuid.NewV7()).String(), path: path, real: real, names: names, started: time.Now()}
	s.mu.Lock()
	r.copy = s.copyOf("upload", path)
	s.mu.Unlock()
	it := s.item("upload", path, "", 0, outcomeStarted, r.started)
	it.ID, it.Copy = r.id, r.copy
	if err := s.report(it); err != nil {
		return fmt.Errorf("%w: %w", errSFTPAudit, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.repl = r
	return nil
}

// EndReplace reports how the replacement ended.
func (s *sftpRelay) EndReplace(outcome string) error {
	s.mu.Lock()
	if s.repl == nil {
		s.mu.Unlock()
		return nil // the channel ended, and reported it
	}
	it := s.replaced(outcome)
	s.mu.Unlock()
	if err := s.report(it); err != nil {
		return fmt.Errorf("%w: %w", errSFTPAudit, err)
	}
	return nil
}

// End reports what the channel ended in the middle of: files still open,
// and reported requests that got no answer (an open, a removal, a
// rename...), all as interrupted, which ends their started reports.
func (s *sftpRelay) End() {
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	s.ended = true
	var open []TransferItem
	for _, f := range s.handles {
		if f.part {
			s.repl.wrote(f)
		} else if !f.dir {
			open = append(open, s.transfers(f, "interrupted")...)
		}
	}
	for _, op := range s.pending {
		if op.op != "" {
			open = append(open, s.endOf(op, "interrupted"))
		}
	}
	if s.repl != nil {
		open = append(open, s.replaced("interrupted"))
	}
	clear(s.handles)
	clear(s.pending)
	s.mu.Unlock()
	for _, it := range open {
		if err := s.report(it); err != nil {
			s.log.Error("could not report an interrupted file transfer", "channel", s.channel, "path", it.Path,
				"operation", it.Operation, "bytes", it.Bytes, "error", err.Error())
		}
	}
}

// transferReporter reports one file operation of connection g to the
// control plane, retrying briefly: the user waits for it.
func transferReporter(cp ControlPlane, g Grant, log *slog.Logger) func(TransferItem) error {
	return func(it TransferItem) error {
		var err error
		delay := 200 * time.Millisecond
		for attempt := 1; attempt <= 3; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err = cp.Transfers(ctx, g, []TransferItem{it})
			cancel()
			if err == nil {
				return nil
			}
			if attempt < 3 {
				log.Warn("file transfer report failed, retrying", "attempt", attempt, "error", err.Error())
				time.Sleep(delay)
				delay *= 4
			}
		}
		return err
	}
}
