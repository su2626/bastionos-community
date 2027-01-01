// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
)

// begin starts an upload of size bytes and sends part of it.
func (c *filesClient) begin(path, part string, size int64) fileAnswer {
	c.t.Helper()
	a := c.ask(fileRequest{Type: "put", Path: path, Size: size})
	if a.Type != "accept" {
		c.t.Fatalf("put: %+v", a)
	}
	if err := c.ws.Write(context.Background(), websocket.MessageBinary, []byte(part)); err != nil {
		c.t.Fatal(err)
	}
	return a
}

func (c *filesClient) cancel(id int64) fileAnswer {
	c.t.Helper()
	b, _ := json.Marshal(fileRequest{Type: "cancel", ID: id})
	if err := c.ws.Write(context.Background(), websocket.MessageText, b); err != nil {
		c.t.Fatal(err)
	}
	return c.answer()
}

// holds checks that the target has the file /a.txt alone, with content.
func (c *filesClient) holds(content string) {
	c.t.Helper()
	if a := c.ask(fileRequest{Type: "list", Path: "/"}); !a.OK || len(a.Entries) != 1 || a.Entries[0].Name != "a.txt" {
		c.t.Fatalf("list: %+v", a)
	}
	if got, r := c.get("/a.txt"); !r.OK || got != content {
		c.t.Fatalf("content %q %+v, want %q", got, r, content)
	}
}

// refusesNew are files where nothing new can be created once closed is set.
type refusesNew struct {
	sftp.FileWriter
	closed bool
}

func (r *refusesNew) Filewrite(req *sftp.Request) (io.WriterAt, error) {
	if r.closed && req.Pflags().Creat {
		return nil, os.ErrPermission
	}
	return r.FileWriter.Filewrite(req)
}

func filesGrant(t *testing.T, addr string) Grant {
	gr := grantFor(t, addr)
	gr.Mode, gr.Actions = "sftp", []string{"download", "upload"}
	return gr
}

func TestWebFilesReplace(t *testing.T) {
	for name, extension := range map[string]string{"in one step": posixRename, "without the extension": "statvfs@openssh.com"} {
		t.Run(name, func(t *testing.T) {
			if err := sftp.SetSFTPExtensions(extension); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sftp.SetSFTPExtensions("hardlink@openssh.com", posixRename, "statvfs@openssh.com") }()
			c, cp, _ := openFiles(t, filesGrant(t, targetServer(t, signer(t))))
			if a := c.put("/a.txt", "former"); !a.OK {
				t.Fatalf("put: %+v", a)
			}
			// Stopped midway: the former file is as it was, and what is
			// written beside it neither shows nor stays.
			if a := c.begin("/a.txt", "ne", 1000); a.InPlace {
				t.Fatalf("in place: %+v", a)
			}
			put := c.id
			if a := c.ask(fileRequest{Type: "list", Path: "/"}); !a.OK || len(a.Entries) != 1 {
				t.Fatalf("list during a replacement: %+v", a)
			}
			if a := c.cancel(put); a.ID != put || a.Error != "canceled" {
				t.Fatalf("cancel: %+v", a)
			}
			c.holds("former")
			if a := c.put("/a.txt", "the new one"); !a.OK {
				t.Fatalf("replace: %+v", a)
			}
			c.holds("the new one")
			// One operation each, under the name the user gave.
			want := []string{
				"upload /a.txt 6 ok",
				"upload /a.txt 2 interrupted",
				"download /a.txt 6 ok",
				"upload /a.txt 11 ok",
				"download /a.txt 11 ok",
			}
			if got := waitReported(t, cp, len(want)); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("reported\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			// Each was reported before the target saw it, with its ID.
			ends := map[string]bool{}
			for _, it := range cp.Reported() {
				ends[it.ID] = true
			}
			for _, it := range cp.Started() {
				if !ends[it.ID] || strings.Contains(it.Path+it.TargetPath, ".bastionos-") {
					t.Fatalf("started %+v", it)
				}
			}
		})
	}
}

// A browser that goes away, as a network cut does, keeps the former file.
func TestWebFilesReplaceCut(t *testing.T) {
	addr := targetServer(t, signer(t))
	c, cp, _ := openFiles(t, filesGrant(t, addr))
	if a := c.put("/a.txt", "former"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	c.begin("/a.txt", "ne", 1000)
	_ = c.ws.CloseNow()
	if r := waitEnd(t, cp); r != "client_disconnected" {
		t.Fatalf("end %q", r)
	}
	if got := waitReported(t, cp, 2); len(got) != 2 || got[1] != "upload /a.txt 2 interrupted" && got[1] != "upload /a.txt 0 interrupted" {
		t.Fatalf("reported %q", got)
	}
	c, _, _ = openFiles(t, filesGrant(t, addr))
	c.holds("former")
}

// Where nothing can be created beside it, the file is overwritten in
// place, and the browser knows.
func TestWebFilesReplaceInPlace(t *testing.T) {
	files := sftp.InMemHandler()
	folder := &refusesNew{FileWriter: files.FilePut}
	files.FilePut = folder
	c, cp, _ := openFiles(t, filesGrant(t, targetWithFiles(t, signer(t), files)))
	if a := c.put("/a.txt", "former"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	folder.closed = true
	if a := c.begin("/a.txt", "new", 3); !a.InPlace {
		t.Fatalf("not in place: %+v", a)
	}
	if a := c.answer(); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	c.holds("new")
	if got := waitReported(t, cp, 3); got[1] != "upload /a.txt 3 ok" {
		t.Fatalf("reported %q", got)
	}
}

// A replacement that cannot be reported does not begin.
func TestWebFilesReplaceNeedsItsReport(t *testing.T) {
	addr := targetServer(t, signer(t))
	c, cp, _ := openFiles(t, filesGrant(t, addr))
	if a := c.put("/a.txt", "former"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	cp.mu.Lock()
	cp.transferErrors = true
	cp.mu.Unlock()
	b, _ := json.Marshal(fileRequest{Type: "put", ID: 9, Path: "/a.txt", Size: 1})
	if err := c.ws.Write(context.Background(), websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
	// A failed result, or the end of the session.
	if a := c.answer(); a.Type == "accept" || a.OK {
		t.Fatalf("put without a report: %+v", a)
	}
	waitEnd(t, cp)
	c, _, _ = openFiles(t, filesGrant(t, addr))
	c.holds("former")
}

// The part is created closed to others: narrowed afterwards, it could be
// opened in between, and read as it is written.
func TestReplacePartCreatedClosed(t *testing.T) {
	open := func(path string, flags uint32) []byte {
		p := []byte{0, 0, 0, 0, fxpOpen, 0, 0, 0, 7}
		p = binary.BigEndian.AppendUint32(p, uint32(len(path))) //nolint:gosec // a short name
		p = append(p, path...)
		p = binary.BigEndian.AppendUint32(p, flags)
		p = binary.BigEndian.AppendUint32(p, 0)         // no attributes
		binary.BigEndian.PutUint32(p, uint32(len(p)-4)) //nolint:gosec // a short packet
		return p
	}
	const create = fxfWrite | fxfCreat | fxfExcl
	s := &sftpRelay{pending: map[uint32]sftpOp{7: {typ: fxpOpen, part: true}}}

	got := s.closed(7, open("/srv/.a.part", create))
	want := open("/srv/.a.part", create)
	want = append(want[:len(want)-4], 0, 0, 0, 4, 0, 0, 0o600>>8, 0o600&0xff)
	binary.BigEndian.PutUint32(want, uint32(len(want)-4)) //nolint:gosec // a short packet
	if !bytes.Equal(got, want) {
		t.Fatalf("part\n%x\nwant\n%x", got, want)
	}
	// Overwriting in place, and any other open, stay as they are.
	if p := open("/srv/a", fxfWrite|fxfTrunc); !bytes.Equal(s.closed(7, p), p) {
		t.Fatal("in place: changed")
	}
	s.pending[7] = sftpOp{typ: fxpOpen}
	if p := open("/srv/a", create); !bytes.Equal(s.closed(7, p), p) {
		t.Fatal("new file: changed")
	}
}

func TestBesideName(t *testing.T) {
	long := "/srv/" + strings.Repeat("é", 127)
	for _, p := range []string{"/srv/app.yml", long} {
		got := besideName(p, ".part")
		if !strings.HasPrefix(got, "/srv/.") || len(got)-len("/srv/") > 255 || got == besideName(p, ".part") {
			t.Fatalf("%q", got)
		}
	}
}
