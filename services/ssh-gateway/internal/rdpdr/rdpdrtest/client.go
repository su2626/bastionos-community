// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package rdpdrtest is the client side of drive redirection for tests
// (ADR-0135): it redirects one directory as a drive and answers the
// server's file system requests from it, as mstsc or FreeRDP do.
package rdpdrtest

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// Client is a redirected drive.
type Client struct {
	// Deliver passes a message of the client to the server.
	Deliver func([]byte)
	Dir     string
	DosName string
	Name    string

	mu    sync.Mutex
	files map[uint32]*open
	next  uint32
	in    chan []byte
}

type open struct {
	path    string
	f       *os.File
	entries []os.DirEntry
	listed  bool
}

// New returns a client redirecting dir; deliver passes its messages to
// the server.
func New(dir, dosName, name string, deliver func([]byte)) *Client {
	c := &Client{Deliver: deliver, Dir: dir, DosName: dosName, Name: name, files: map[uint32]*open{}, in: make(chan []byte, 256)}
	go c.loop()
	return c
}

// Receive takes a message of the server (the server's send).
func (c *Client) Receive(b []byte) error {
	c.in <- append([]byte(nil), b...)
	return nil
}

func le16(b []byte, v uint16) []byte { return binary.LittleEndian.AppendUint16(b, v) }
func le32(b []byte, v uint32) []byte { return binary.LittleEndian.AppendUint32(b, v) }
func le64(b []byte, v uint64) []byte { return binary.LittleEndian.AppendUint64(b, v) }

func hdr(packet uint16) []byte { return le16(le16(nil, 0x4472), packet) }

func utf16le(s string) []byte {
	var b []byte
	for _, v := range utf16.Encode([]rune(s)) {
		b = le16(b, v)
	}
	return b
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

func (c *Client) loop() {
	for m := range c.in {
		if len(m) < 4 {
			continue
		}
		switch binary.LittleEndian.Uint16(m[2:]) {
		case 0x496e: // server announce
			b := hdr(0x4343)
			b = le16(le16(b, 1), 0x0c)
			b = le32(b, binary.LittleEndian.Uint32(m[8:]))
			c.Deliver(b)
			name := utf16le("TESTPC")
			n := hdr(0x434e)
			n = le32(le32(n, 1), 0)
			n = le32(n, uint32(len(name)+2)) //nolint:gosec // a test name
			c.Deliver(append(append(n, name...), 0, 0))
		case 0x5350: // server capabilities
			c.Deliver(append(hdr(0x4350), 0, 0, 0, 0))
		case 0x554c: // user logged on
			b := hdr(0x4441)
			b = le32(b, 1)
			b = le32(b, 8) // filesystem
			b = le32(b, 1)
			dos := make([]byte, 8)
			copy(dos, c.DosName)
			b = append(b, dos...)
			data := append([]byte(c.Name), 0)
			b = le32(b, uint32(len(data))) //nolint:gosec // a test name
			c.Deliver(append(b, data...))
		case 0x4952:
			c.request(m[4:])
		}
	}
}

func (c *Client) complete(id, status uint32, body []byte) {
	b := hdr(0x4943)
	b = le32(le32(le32(b, 1), id), status)
	c.Deliver(append(b, body...))
}

// local maps a path of the drive into Dir.
func (c *Client) local(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	return filepath.Join(c.Dir, filepath.FromSlash(filepath.Clean("/"+p)))
}

func fileTime(t time.Time) uint64 {
	return uint64(t.UnixNano()/100) + 116444736000000000 //nolint:gosec // a recent date
}

const (
	statusFail    = 0xc0000001
	statusNoFile  = 0xc0000034
	statusNoMore  = 0x80000006
	statusSuccess = 0
)

func (c *Client) request(b []byte) {
	file := binary.LittleEndian.Uint32(b[4:])
	id := binary.LittleEndian.Uint32(b[8:])
	major := binary.LittleEndian.Uint32(b[12:])
	p := b[20:]
	c.mu.Lock()
	defer c.mu.Unlock()
	switch major {
	case 0: // create
		attrs := binary.LittleEndian.Uint32(p[12:])
		disp := binary.LittleEndian.Uint32(p[20:])
		n := binary.LittleEndian.Uint32(p[28:])
		path := c.local(utf16z(p[32 : 32+n]))
		var o open
		o.path = path
		var err error
		switch {
		case attrs&0x10 != 0:
			if disp == 3 {
				err = os.MkdirAll(path, 0o750)
			}
			if err == nil {
				var st os.FileInfo
				if st, err = os.Stat(path); err == nil && !st.IsDir() {
					err = errors.New("not a directory")
				}
			}
		case disp == 5:
			o.f, err = os.Create(path) //nolint:gosec // under the test's directory
		default:
			o.f, err = os.Open(path) //nolint:gosec // under the test's directory
		}
		if err != nil {
			c.complete(id, statusNoFile, le32(nil, 0))
			return
		}
		c.next++
		c.files[c.next] = &o
		c.complete(id, statusSuccess, append(le32(nil, c.next), 0))
	case 2: // close
		if o := c.files[file]; o != nil && o.f != nil {
			_ = o.f.Close()
		}
		delete(c.files, file)
		c.complete(id, statusSuccess, make([]byte, 4))
	case 3: // read
		n := binary.LittleEndian.Uint32(p)
		off := binary.LittleEndian.Uint64(p[4:])
		o := c.files[file]
		buf := make([]byte, n)
		k, err := o.f.ReadAt(buf, int64(off)) //nolint:gosec // a test offset
		if err != nil && !errors.Is(err, io.EOF) {
			c.complete(id, statusFail, le32(nil, 0))
			return
		}
		c.complete(id, statusSuccess, append(le32(nil, uint32(k)), buf[:k]...)) //nolint:gosec // bounded
	case 4: // write
		n := binary.LittleEndian.Uint32(p)
		off := binary.LittleEndian.Uint64(p[4:])
		o := c.files[file]
		if _, err := o.f.WriteAt(p[32:32+n], int64(off)); err != nil { //nolint:gosec // a test offset
			c.complete(id, statusFail, le32(nil, 0))
			return
		}
		c.complete(id, statusSuccess, append(le32(nil, n), 0))
	case 5: // query information
		st, err := os.Stat(c.files[file].path)
		if err != nil {
			c.complete(id, statusFail, le32(nil, 0))
			return
		}
		info := le64(le64(nil, uint64(st.Size())), uint64(st.Size())) //nolint:gosec // a size
		info = append(le32(info, 1), 0, 0)
		c.complete(id, statusSuccess, append(le32(nil, uint32(len(info))), info...)) //nolint:gosec // small
	case 0xc: // query directory
		o := c.files[file]
		if !o.listed {
			o.entries, _ = os.ReadDir(o.path)
			o.listed = true
		}
		if len(o.entries) == 0 {
			c.complete(id, statusNoMore, []byte{0, 0, 0, 0, 0})
			return
		}
		e := o.entries[0]
		o.entries = o.entries[1:]
		st, err := e.Info()
		if err != nil {
			c.complete(id, statusFail, le32(nil, 0))
			return
		}
		name := utf16le(e.Name())
		attrs := uint32(0x80)
		if e.IsDir() {
			attrs = 0x10
		}
		t := fileTime(st.ModTime())
		d := le32(le32(nil, 0), 0)
		d = le64(le64(le64(le64(d, t), t), t), t)
		d = le64(le64(d, uint64(st.Size())), uint64(st.Size())) //nolint:gosec // a size
		d = le32(le32(d, attrs), uint32(len(name)))             //nolint:gosec // a name
		d = append(d, name...)
		c.complete(id, statusSuccess, append(le32(nil, uint32(len(d))), d...)) //nolint:gosec // small
	default:
		c.complete(id, statusFail, le32(nil, 0))
	}
}
