// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package rdpdr is the server side of the device redirection virtual
// channel ([MS-RDPEFS]) for native RDP clients (ADR-0135), drives only.
//
// The server announces itself and only the drive capability; the client
// announces its redirected drives, and the server sends them file system
// requests (open, list, read, write, close) and waits for their
// completions. Printers, ports and smart cards are refused. The server
// never runs what the client sends: it reads and writes files whose names
// the caller checks.
package rdpdr

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// Components and packet IDs (2.2.1.1).
const (
	componentCore = 0x4472

	pakServerAnnounce   = 0x496e
	pakClientAnnounce   = 0x4343 // also Server Client ID Confirm
	pakClientName       = 0x434e
	pakDeviceList       = 0x4441
	pakDeviceReply      = 0x6472
	pakIORequest        = 0x4952
	pakIOCompletion     = 0x4943
	pakServerCapability = 0x5350
	pakClientCapability = 0x4350
	pakDeviceRemove     = 0x444d
	pakUserLoggedOn     = 0x554c

	versionMajor = 0x0001
	versionMinor = 0x000c

	capGeneral = 1
	capDrive   = 4

	deviceFilesystem = 0x00000008

	irpCreate           = 0x00000000
	irpClose            = 0x00000002
	irpRead             = 0x00000003
	irpWrite            = 0x00000004
	irpQueryInformation = 0x00000005
	irpDirectoryControl = 0x0000000c
	irpQueryDirectory   = 0x00000001

	fileDirectoryInformation = 1
	fileStandardInformation  = 5

	genericRead  = 0x80000000
	genericWrite = 0x40000000

	fileOpen        = 1
	fileOpenIf      = 3
	fileOverwriteIf = 5

	fileDirectoryFile    = 0x00000001
	fileNonDirectoryFile = 0x00000040

	attrDirectory = 0x00000010
	attrNormal    = 0x00000080

	statusSuccess      = 0x00000000
	statusNoMoreFiles  = 0x80000006
	statusNotSupported = 0xc00000bb
)

// MaxRead is the most bytes one read asks for.
const MaxRead = 64 << 10

var (
	// ErrProtocol is an unreadable message from the client.
	ErrProtocol = errors.New("rdpdr: protocol error")
	// ErrGone is returned once the client removed the drive or the channel
	// ended.
	ErrGone = errors.New("rdpdr: drive gone")
)

func protoErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrProtocol, fmt.Sprintf(format, args...))
}

// StatusError is a failed request: its NTSTATUS.
type StatusError uint32

func (e StatusError) Error() string { return fmt.Sprintf("rdpdr: status 0x%08x", uint32(e)) }

// Device is a drive the client redirected.
type Device struct {
	ID uint32
	// DosName is its preferred DOS name (C:, BASTION…), Name its display
	// name when the client sent one.
	DosName, Name string
}

// Entry is a file or directory of a listing.
type Entry struct {
	Name     string
	Dir      bool
	Size     int64
	Modified time.Time
}

type completion struct {
	status uint32
	body   []byte
}

// Server is the device redirection of one native client.
type Server struct {
	send     func([]byte) error
	clientID uint32

	mu      sync.Mutex
	devices []Device
	pending map[uint32]chan completion
	next    uint32
	closed  bool
	changed chan struct{} // closed and replaced when devices change
}

// New returns the device redirection of a client; send sends a message on
// its rdpdr channel.
func New(send func([]byte) error) *Server {
	return &Server{send: send, clientID: 1, pending: map[uint32]chan completion{}, changed: make(chan struct{})}
}

func hdr(packet uint16) []byte {
	b := binary.LittleEndian.AppendUint16(nil, componentCore)
	return binary.LittleEndian.AppendUint16(b, packet)
}

// Start sends the Server Announce Request.
func (s *Server) Start() error {
	b := hdr(pakServerAnnounce)
	b = binary.LittleEndian.AppendUint16(b, versionMajor)
	b = binary.LittleEndian.AppendUint16(b, versionMinor)
	b = binary.LittleEndian.AppendUint32(b, s.clientID)
	return s.send(b)
}

// Close fails the requests under way and those to come.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	for id, ch := range s.pending {
		close(ch)
		delete(s.pending, id)
	}
	close(s.changed)
}

// Handle handles one message of the client. It never blocks.
func (s *Server) Handle(msg []byte) error {
	if len(msg) < 4 {
		return protoErr("short message")
	}
	if binary.LittleEndian.Uint16(msg) != componentCore {
		return nil // printer messages: nothing was announced for them
	}
	body := msg[4:]
	switch binary.LittleEndian.Uint16(msg[2:]) {
	case pakClientAnnounce:
		if err := s.send(s.capabilities()); err != nil {
			return err
		}
		b := hdr(pakClientAnnounce)
		b = binary.LittleEndian.AppendUint16(b, versionMajor)
		b = binary.LittleEndian.AppendUint16(b, versionMinor)
		b = binary.LittleEndian.AppendUint32(b, s.clientID)
		return s.send(b)
	case pakClientCapability:
		// Clients of RDP 5.1 and later announce drives once logged on.
		return s.send(hdr(pakUserLoggedOn))
	case pakDeviceList:
		return s.deviceList(body)
	case pakDeviceRemove:
		s.deviceRemove(body)
	case pakIOCompletion:
		if len(body) < 12 {
			return protoErr("short completion")
		}
		id := binary.LittleEndian.Uint32(body[4:])
		c := completion{status: binary.LittleEndian.Uint32(body[8:]), body: body[12:]}
		s.mu.Lock()
		ch, ok := s.pending[id]
		delete(s.pending, id)
		s.mu.Unlock()
		if ok {
			ch <- c
		}
	case pakClientName:
	}
	return nil
}

func (s *Server) capabilities() []byte {
	b := hdr(pakServerCapability)
	b = binary.LittleEndian.AppendUint16(b, 2) // numCapabilities
	b = binary.LittleEndian.AppendUint16(b, 0)
	// General: protocol 1.12, device removal and user logged on PDUs.
	b = binary.LittleEndian.AppendUint16(b, capGeneral)
	b = binary.LittleEndian.AppendUint16(b, 44)
	b = binary.LittleEndian.AppendUint32(b, 2) // GENERAL_CAPABILITY_VERSION_02
	b = binary.LittleEndian.AppendUint32(b, 0) // osType
	b = binary.LittleEndian.AppendUint32(b, 0) // osVersion
	b = binary.LittleEndian.AppendUint16(b, versionMajor)
	b = binary.LittleEndian.AppendUint16(b, versionMinor)
	b = binary.LittleEndian.AppendUint32(b, 0x0000ffff) // ioCode1: every IRP
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = binary.LittleEndian.AppendUint32(b, 0x1|0x4) // RDPDR_DEVICE_REMOVE_PDUS, RDPDR_USER_LOGGEDON_PDU
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = binary.LittleEndian.AppendUint32(b, 0) // SpecialTypeDeviceCap
	// Drive.
	b = binary.LittleEndian.AppendUint16(b, capDrive)
	b = binary.LittleEndian.AppendUint16(b, 8)
	b = binary.LittleEndian.AppendUint32(b, 2) // DRIVE_CAPABILITY_VERSION_02
	return b
}

func (s *Server) deviceList(b []byte) error {
	if len(b) < 4 {
		return protoErr("short device list")
	}
	count := binary.LittleEndian.Uint32(b)
	b = b[4:]
	var added []Device
	for i := uint32(0); i < count && i < 64; i++ {
		if len(b) < 20 {
			return protoErr("short device announce")
		}
		typ := binary.LittleEndian.Uint32(b)
		id := binary.LittleEndian.Uint32(b[4:])
		dos := strings.TrimRight(string(b[8:16]), "\x00")
		n := binary.LittleEndian.Uint32(b[16:])
		b = b[20:]
		if uint64(n) > uint64(len(b)) {
			return protoErr("device data of %d bytes", n)
		}
		data := b[:n]
		b = b[n:]
		status := uint32(statusNotSupported)
		if typ == deviceFilesystem {
			status = statusSuccess
			added = append(added, Device{ID: id, DosName: printable(dos), Name: displayName(data)})
		}
		r := hdr(pakDeviceReply)
		r = binary.LittleEndian.AppendUint32(r, id)
		r = binary.LittleEndian.AppendUint32(r, status)
		if err := s.send(r); err != nil {
			return err
		}
	}
	if len(added) > 0 {
		s.mu.Lock()
		s.devices = append(s.devices, added...)
		s.notify()
		s.mu.Unlock()
	}
	return nil
}

func (s *Server) deviceRemove(b []byte) {
	if len(b) < 4 {
		return
	}
	count := binary.LittleEndian.Uint32(b)
	b = b[4:]
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := uint32(0); i < count && len(b) >= 4; i++ {
		id := binary.LittleEndian.Uint32(b)
		b = b[4:]
		for j, d := range s.devices {
			if d.ID == id {
				s.devices = append(s.devices[:j], s.devices[j+1:]...)
				break
			}
		}
	}
	s.notify()
}

// notify wakes those waiting for devices; mu held.
func (s *Server) notify() {
	if s.closed {
		return
	}
	close(s.changed)
	s.changed = make(chan struct{})
}

// printable keeps the printable ASCII of a DOS name.
func printable(v string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, v)
}

// displayName reads the display name of a drive: UTF-16 for mstsc, UTF-8
// for FreeRDP.
func displayName(b []byte) string {
	if len(b) >= 2 && len(b)%2 == 0 && b[1] == 0 {
		return utf16z(b)
	}
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return strings.ToValidUTF8(string(b), "")
}

// Devices returns the drives the client redirects now.
func (s *Server) Devices() []Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Device(nil), s.devices...)
}

// WaitDevice waits for a drive, until ctx ends: the first one prefer
// accepts among those announced, else the first announced.
func (s *Server) WaitDevice(ctx context.Context, prefer func(Device) bool) (Device, error) {
	for {
		s.mu.Lock()
		if len(s.devices) > 0 {
			d := s.devices[0]
			for _, c := range s.devices {
				if prefer != nil && prefer(c) {
					d = c
					break
				}
			}
			s.mu.Unlock()
			return d, nil
		}
		if s.closed {
			s.mu.Unlock()
			return Device{}, ErrGone
		}
		ch := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return Device{}, ctx.Err()
		case <-ch:
		}
	}
}

func (s *Server) present(id uint32) bool {
	for _, d := range s.devices {
		if d.ID == id {
			return true
		}
	}
	return false
}

// call sends an I/O request and waits for its completion.
func (s *Server) call(ctx context.Context, dev, file, major, minor uint32, params []byte) (completion, error) {
	s.mu.Lock()
	if s.closed || !s.present(dev) {
		s.mu.Unlock()
		return completion{}, ErrGone
	}
	s.next++
	id := s.next
	ch := make(chan completion, 1)
	s.pending[id] = ch
	s.mu.Unlock()
	b := hdr(pakIORequest)
	b = binary.LittleEndian.AppendUint32(b, dev)
	b = binary.LittleEndian.AppendUint32(b, file)
	b = binary.LittleEndian.AppendUint32(b, id)
	b = binary.LittleEndian.AppendUint32(b, major)
	b = binary.LittleEndian.AppendUint32(b, minor)
	b = append(b, params...)
	drop := func() {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
	}
	if err := s.send(b); err != nil {
		drop()
		return completion{}, err
	}
	select {
	case c, ok := <-ch:
		if !ok {
			return completion{}, ErrGone
		}
		return c, nil
	case <-ctx.Done():
		drop()
		return completion{}, ctx.Err()
	}
}

func utf16Path(p string) []byte {
	var b []byte
	for _, v := range utf16.Encode([]rune(p)) {
		b = binary.LittleEndian.AppendUint16(b, v)
	}
	return append(b, 0, 0)
}

func utf16z(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i:])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}

// Open modes.
const (
	OpenRead  = iota // an existing file, to read
	OpenWrite        // a file created or emptied, to write
	OpenDir          // an existing directory, to list
	OpenMkdir        // a directory, created when missing
)

// Open opens path (\ separated, from the drive's root) on dev and returns
// its file ID.
func (s *Server) Open(ctx context.Context, dev uint32, path string, mode int) (uint32, error) {
	access, attrs, share := uint32(genericRead), uint32(attrNormal), uint32(0x1|0x2)
	disposition, options := uint32(fileOpen), uint32(fileNonDirectoryFile)
	switch mode {
	case OpenWrite:
		access |= genericWrite
		disposition = fileOverwriteIf
	case OpenDir:
		attrs, options = attrDirectory, fileDirectoryFile
	case OpenMkdir:
		attrs, options, disposition = attrDirectory, fileDirectoryFile, fileOpenIf
	}
	p := utf16Path(path)
	b := binary.LittleEndian.AppendUint32(nil, access)
	b = binary.LittleEndian.AppendUint64(b, 0) // AllocationSize
	b = binary.LittleEndian.AppendUint32(b, attrs)
	b = binary.LittleEndian.AppendUint32(b, share)
	b = binary.LittleEndian.AppendUint32(b, disposition)
	b = binary.LittleEndian.AppendUint32(b, options)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(p))) //nolint:gosec // a path of the caller
	b = append(b, p...)
	c, err := s.call(ctx, dev, 0, irpCreate, 0, b)
	if err != nil {
		return 0, err
	}
	if c.status != statusSuccess {
		return 0, StatusError(c.status)
	}
	if len(c.body) < 4 {
		return 0, protoErr("short create response")
	}
	return binary.LittleEndian.Uint32(c.body), nil
}

// CloseFile closes a file ID.
func (s *Server) CloseFile(ctx context.Context, dev, file uint32) error {
	_, err := s.call(ctx, dev, file, irpClose, 0, make([]byte, 32))
	return err
}

// Read reads at most n (MaxRead) bytes at off.
func (s *Server) Read(ctx context.Context, dev, file uint32, off int64, n int) ([]byte, error) {
	n = min(n, MaxRead)
	b := binary.LittleEndian.AppendUint32(nil, uint32(n)) //nolint:gosec // bounded by MaxRead
	b = binary.LittleEndian.AppendUint64(b, uint64(off))  //nolint:gosec // an offset of the caller, not negative
	b = append(b, make([]byte, 20)...)
	c, err := s.call(ctx, dev, file, irpRead, 0, b)
	if err != nil {
		return nil, err
	}
	if c.status != statusSuccess {
		return nil, StatusError(c.status)
	}
	if len(c.body) < 4 {
		return nil, protoErr("short read response")
	}
	l := binary.LittleEndian.Uint32(c.body)
	if int64(l) > int64(len(c.body)-4) || int64(l) > int64(n) {
		return nil, protoErr("read response of %d bytes", l)
	}
	return c.body[4 : 4+l], nil
}

// Write writes data at off.
func (s *Server) Write(ctx context.Context, dev, file uint32, off int64, data []byte) error {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(data))) //nolint:gosec // bounded by the caller
	b = binary.LittleEndian.AppendUint64(b, uint64(off))          //nolint:gosec // not negative
	b = append(b, make([]byte, 20)...)
	b = append(b, data...)
	c, err := s.call(ctx, dev, file, irpWrite, 0, b)
	if err != nil {
		return err
	}
	if c.status != statusSuccess {
		return StatusError(c.status)
	}
	if len(c.body) < 4 || int(binary.LittleEndian.Uint32(c.body)) != len(data) {
		return protoErr("short write")
	}
	return nil
}

// Size returns the size of an open file.
func (s *Server) Size(ctx context.Context, dev, file uint32) (int64, error) {
	b := binary.LittleEndian.AppendUint32(nil, fileStandardInformation)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = append(b, make([]byte, 24)...)
	c, err := s.call(ctx, dev, file, irpQueryInformation, 0, b)
	if err != nil {
		return 0, err
	}
	if c.status != statusSuccess {
		return 0, StatusError(c.status)
	}
	if len(c.body) < 4+16 {
		return 0, protoErr("short information")
	}
	return int64(binary.LittleEndian.Uint64(c.body[4+8:])), nil //nolint:gosec // a file size
}

// maxListing bounds the entries of one directory.
const maxListing = 4096

// List lists the directory path of dev, without . and ...
func (s *Server) List(ctx context.Context, dev uint32, path string) ([]Entry, error) {
	f, err := s.Open(ctx, dev, path, OpenDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.CloseFile(context.WithoutCancel(ctx), dev, f) }()
	pattern := strings.TrimSuffix(path, `\`) + `\*`
	var out []Entry
	for first := true; len(out) < maxListing; first = false {
		b := binary.LittleEndian.AppendUint32(nil, fileDirectoryInformation)
		if first {
			p := utf16Path(pattern)
			b = append(b, 1)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(p))) //nolint:gosec // a path of the caller
			b = append(b, make([]byte, 23)...)
			b = append(b, p...)
		} else {
			b = append(b, 0)
			b = binary.LittleEndian.AppendUint32(b, 0)
			b = append(b, make([]byte, 23)...)
		}
		c, err := s.call(ctx, dev, f, irpDirectoryControl, irpQueryDirectory, b)
		if err != nil {
			return nil, err
		}
		if c.status == statusNoMoreFiles {
			break
		}
		if c.status != statusSuccess {
			return nil, StatusError(c.status)
		}
		e, ok, err := directoryEntry(c.body)
		if err != nil {
			return nil, err
		}
		if ok && e.Name != "." && e.Name != ".." {
			out = append(out, e)
		}
	}
	return out, nil
}

// fileTime converts a Windows FILETIME.
func fileTime(v uint64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	const epoch = 116444736000000000 // 1601 to 1970, in 100 ns
	if v < epoch {
		return time.Time{}
	}
	return time.Unix(0, int64((v-epoch)*100)).UTC() //nolint:gosec // a date before 2262
}

// directoryEntry reads one FILE_DIRECTORY_INFORMATION.
func directoryEntry(b []byte) (Entry, bool, error) {
	if len(b) < 4 {
		return Entry{}, false, protoErr("short directory response")
	}
	l := binary.LittleEndian.Uint32(b)
	b = b[4:]
	if uint64(l) > uint64(len(b)) {
		return Entry{}, false, protoErr("directory response of %d bytes", l)
	}
	b = b[:l]
	if len(b) < 64 {
		return Entry{}, false, nil
	}
	written := binary.LittleEndian.Uint64(b[24:])
	size := binary.LittleEndian.Uint64(b[40:])
	attrs := binary.LittleEndian.Uint32(b[56:])
	n := binary.LittleEndian.Uint32(b[60:])
	if int64(n) > int64(len(b)-64) {
		return Entry{}, false, protoErr("file name of %d bytes", n)
	}
	name := utf16z(append(append([]byte{}, b[64:64+n]...), 0, 0))
	return Entry{Name: name, Dir: attrs&attrDirectory != 0, Size: int64(size), Modified: fileTime(written)}, true, nil //nolint:gosec // a file size
}
