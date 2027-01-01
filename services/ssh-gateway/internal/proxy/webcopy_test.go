// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
)

// pairCP is a control plane with two connections: its own, opened by
// "ticket-ok", and that of to, opened by "ticket-to" on the asset "to".
type pairCP struct {
	*fakeCP
	to *fakeCP
}

func (p *pairCP) of(g Grant) *fakeCP {
	if g.AssetID == "to" {
		return p.to
	}
	return p.fakeCP
}

func (p *pairCP) Terminal(ctx context.Context, ticket, relay string) (Grant, error) {
	if ticket == "ticket-to" {
		return p.to.Terminal(ctx, "ticket-ok", relay)
	}
	return p.fakeCP.Terminal(ctx, ticket, relay)
}

func (p *pairCP) HostKey(ctx context.Context, g Grant, key string, jump bool) error {
	return p.of(g).HostKey(ctx, g, key, jump)
}

func (p *pairCP) Transfers(ctx context.Context, g Grant, items []TransferItem) error {
	return p.of(g).Transfers(ctx, g, items)
}

func (p *pairCP) End(ctx context.Context, g Grant, failed bool, reason string) error {
	return p.of(g).End(ctx, g, failed, reason)
}

// openPair opens a file browser on each grant, on one gateway.
func openPair(t *testing.T, from, to Grant) (a, b *filesClient, cp *pairCP, link string) {
	t.Helper()
	to.ID, to.AssetID, to.Credential.Token = "c-to", "to", "s.to"
	cp = &pairCP{to: &fakeCP{grant: to, ended: make(chan string, 10)}}
	url, own := startWeb(t, from, func(s *Server) {
		cp.fakeCP, _ = s.CP.(*fakeCP)
		s.CP = cp
	})
	cp.fakeCP = own
	open := func(ticket string) (*filesClient, webMessage) {
		c, err := dialWeb(t, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.ws.SetReadLimit(1 << 20)
		c.send(webMessage{Type: "start", Ticket: ticket})
		var shown strings.Builder
		m := c.next(&shown)
		if m.Type != "ready" || len(m.Link) != 64 {
			t.Fatalf("ready: %+v", m)
		}
		return &filesClient{webClient: c}, m
	}
	a, ready := open("ticket-ok")
	b, other := open("ticket-to")
	if ready.Link == other.Link {
		t.Fatal("same link twice")
	}
	return a, b, cp, ready.Link
}

// copy asks for source, of the browser link leads to; it returns the size
// told and the result.
func (c *filesClient) copy(link, source, path string) (int64, fileAnswer) {
	c.t.Helper()
	size := int64(-1)
	for a := c.ask(fileRequest{Type: "copy", Path: path, Link: link, Source: source}); ; a = c.answer() {
		switch a.Type {
		case "accept":
			size = *a.Size
		case "result":
			return size, a
		}
	}
}

func reportsAre(t *testing.T, cp *fakeCP, want ...string) {
	t.Helper()
	if got := waitReported(t, cp, len(want)); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("reported\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestWebFilesCopy(t *testing.T) {
	from, to, cp, link := openPair(t, filesGrant(t, targetServer(t, signer(t))), filesGrant(t, targetServer(t, signer(t))))
	big := strings.Repeat("0123456789abcdef", 200_000) // more than one part
	if a := from.put("/src.txt", "hello"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	if n, r := to.copy(link, "/src.txt", "/a.txt"); !r.OK || n != 5 {
		t.Fatalf("copy: %d %+v", n, r)
	}
	to.holds("hello")
	// Over a file that is there.
	f := from.ask(fileRequest{Type: "put", Path: "/src.txt", Size: int64(len(big))})
	if f.Type != "accept" {
		t.Fatalf("put: %+v", f)
	}
	for at := 0; at < len(big); at += 1 << 18 {
		if err := from.ws.Write(context.Background(), websocket.MessageBinary, []byte(big[at:min(at+1<<18, len(big))])); err != nil {
			t.Fatal(err)
		}
	}
	if a := from.answer(); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	if n, r := to.copy(link, "/src.txt", "/a.txt"); !r.OK || n != int64(len(big)) {
		t.Fatalf("copy: %d %+v", n, r)
	}
	to.holds(big)
	if _, r := to.copy(link, "/missing", "/a.txt"); r.OK || r.Error != "not_found" {
		t.Fatalf("missing: %+v", r)
	}
	if _, r := to.copy(link, "/", "/a.txt"); r.OK {
		t.Fatalf("folder: %+v", r)
	}
	to.holds(big)
	reportsAre(t, cp.fakeCP, "upload /src.txt 5 ok", "download /src.txt 5 ok", "upload /src.txt 3200000 ok", "download /src.txt 3200000 ok", "download /missing 0 failed", "download / 0 failed")
	reportsAre(t, cp.to, "upload /a.txt 5 ok", "download /a.txt 5 ok", "upload /a.txt 3200000 ok", "download /a.txt 3200000 ok", "download /a.txt 3200000 ok")
}

// Each side's own actions decide.
func TestWebFilesCopyNeedsBothRights(t *testing.T) {
	src, dst := targetServer(t, signer(t)), targetServer(t, signer(t))
	c, _, _ := openFiles(t, filesGrant(t, src))
	if a := c.put("/src.txt", "secret"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	c, _, _ = openFiles(t, filesGrant(t, dst))
	if a := c.put("/a.txt", "former"); !a.OK {
		t.Fatalf("put: %+v", a)
	}

	noDownload := filesGrant(t, src)
	noDownload.Actions = []string{"upload"}
	_, to, cp, link := openPair(t, noDownload, filesGrant(t, dst))
	if _, r := to.copy(link, "/src.txt", "/a.txt"); r.OK || r.Error != "denied" {
		t.Fatalf("without download: %+v", r)
	}
	to.holds("former")
	reportsAre(t, cp.fakeCP, "download /src.txt 0 denied")
	reportsAre(t, cp.to, "download /a.txt 6 ok")

	noUpload := filesGrant(t, dst)
	noUpload.Actions = []string{"download"}
	_, to, cp, link = openPair(t, filesGrant(t, src), noUpload)
	for _, path := range []string{"/a.txt", "/new.txt"} {
		if _, r := to.copy(link, "/src.txt", path); r.OK || r.Error != "denied" {
			t.Fatalf("without upload: %+v", r)
		}
	}
	to.holds("former")
	if got := waitReported(t, cp.to, 3); got[0] != "upload /a.txt 0 denied" || got[1] != "upload /new.txt 0 denied" {
		t.Fatalf("reported %q", got)
	}
}

// A link that leads nowhere, or no longer, is told apart.
func TestWebFilesCopyUnknownLink(t *testing.T) {
	from, to, cp, link := openPair(t, filesGrant(t, targetServer(t, signer(t))), filesGrant(t, targetServer(t, signer(t))))
	for _, l := range []string{"", strings.Repeat("0", 64)} {
		if _, r := to.copy(l, "/src.txt", "/a.txt"); r.OK || r.Error != "no_link" {
			t.Fatalf("link %q: %+v", l, r)
		}
	}
	_ = from.ws.Close(websocket.StatusNormalClosure, "")
	waitEnd(t, cp.fakeCP)
	if _, r := to.copy(link, "/src.txt", "/a.txt"); r.OK || r.Error != "no_link" {
		t.Fatalf("after the end: %+v", r)
	}
}

// A file is not copied onto itself, which could empty it.
func TestWebFilesCopySameFile(t *testing.T) {
	from, _, _, link := openPair(t, filesGrant(t, targetServer(t, signer(t))), filesGrant(t, targetServer(t, signer(t))))
	if a := from.put("/a.txt", "kept"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	if _, r := from.copy(link, "/a.txt", "/a.txt"); r.OK {
		t.Fatalf("copy onto itself: %+v", r)
	}
	from.holds("kept")
}

// slowRead holds the reads of a file past its first part until freed.
type slowRead struct {
	sftp.FileReader
	free chan struct{}
}

func (s *slowRead) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	f, err := s.FileReader.Fileread(r)
	if err != nil {
		return nil, err
	}
	return &slowFile{f, s.free}, nil
}

type slowFile struct {
	io.ReaderAt
	free chan struct{}
}

func (s *slowFile) ReadAt(b []byte, off int64) (int, error) {
	if off >= 1<<20 {
		<-s.free
		return 0, os.ErrDeadlineExceeded
	}
	return s.ReaderAt.ReadAt(b, off)
}

// Stopped by the user, or because the source's session ended, a copy leaves
// the destination's file as it was.
func TestWebFilesCopyInterrupted(t *testing.T) {
	for _, how := range []string{"stopped", "source ended"} {
		t.Run(how, func(t *testing.T) {
			files := sftp.InMemHandler()
			slow := &slowRead{FileReader: files.FileGet, free: make(chan struct{})}
			files.FileGet = slow
			free := sync.OnceFunc(func() { close(slow.free) })
			defer free()
			from, to, cp, link := openPair(t, filesGrant(t, targetWithFiles(t, signer(t), files)), filesGrant(t, targetServer(t, signer(t))))
			if a := to.put("/a.txt", "former"); !a.OK {
				t.Fatalf("put: %+v", a)
			}
			if a := from.ask(fileRequest{Type: "put", Path: "/src.bin", Size: 2 << 20}); a.Type != "accept" {
				t.Fatalf("put: %+v", a)
			}
			for range 2 {
				if err := from.ws.Write(context.Background(), websocket.MessageBinary, make([]byte, 1<<20)); err != nil {
					t.Fatal(err)
				}
			}
			if a := from.answer(); !a.OK {
				t.Fatalf("put: %+v", a)
			}
			if a := to.ask(fileRequest{Type: "copy", Path: "/a.txt", Link: link, Source: "/src.bin"}); a.Type != "accept" || a.InPlace {
				t.Fatalf("copy: %+v", a)
			}
			want := "failed"
			switch how {
			case "stopped":
				want = "canceled"
				b, _ := json.Marshal(fileRequest{Type: "cancel", ID: to.id})
				if err := to.ws.Write(context.Background(), websocket.MessageText, b); err != nil {
					t.Fatal(err)
				}
			case "source ended":
				_ = from.ws.CloseNow()
			}
			a := to.answer()
			for a.Type == "progress" {
				a = to.answer()
			}
			if a.Type != "result" || a.OK || a.Error != want {
				t.Fatalf("copy: %+v, want %s", a, want)
			}
			to.holds("former")
			free()
			// The part read counts as a download that did not end.
			if got := waitReported(t, cp.fakeCP, 2); len(got) != 2 || !strings.HasPrefix(got[1], "download /src.bin ") || !strings.HasSuffix(got[1], " interrupted") {
				t.Fatalf("source reported %q", got)
			}
			outcome := " failed"
			if how == "stopped" {
				outcome = " interrupted"
			}
			if got := waitReported(t, cp.to, 3); !strings.HasPrefix(got[1], "upload /a.txt ") || !strings.HasSuffix(got[1], outcome) {
				t.Fatalf("destination reported %q", got)
			}
		})
	}
}

// shortRead gives the first bytes of a file, then its end, as one that is
// cut while it is read.
type shortRead struct {
	sftp.FileReader
	n int64
}

func (s *shortRead) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	f, err := s.FileReader.Fileread(r)
	if err != nil {
		return nil, err
	}
	return io.NewSectionReader(f, 0, s.n), nil
}

// A source that is cut meanwhile replaces nothing, and leaves no part of a
// new file.
func TestWebFilesCopyTruncatedSource(t *testing.T) {
	files := sftp.InMemHandler()
	short := &shortRead{FileReader: files.FileGet, n: 1 << 20}
	files.FileGet = short
	from, to, cp, link := openPair(t, filesGrant(t, targetWithFiles(t, signer(t), files)), filesGrant(t, targetServer(t, signer(t))))
	if a := to.put("/a.txt", "former"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	if a := from.put("/src.txt", "a file cut to four bytes"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	for _, n := range []int64{4, 0} {
		short.n = n
		for _, path := range []string{"/a.txt", "/new.txt"} {
			if _, r := to.copy(link, "/src.txt", path); r.OK || r.Error != "changed" {
				t.Fatalf("copy of %d bytes to %s: %+v", n, path, r)
			}
		}
	}
	to.holds("former")
	for _, it := range cp.to.Reported() {
		if it.Operation == "upload" && it.Copy != nil && it.Outcome == "ok" {
			t.Fatalf("reported whole: %+v", it)
		}
	}
}

// Where a file could only be overwritten in place, a copy is refused before
// anything is lost: the source may be that very file, reached through
// another asset.
func TestWebFilesCopyNeverInPlace(t *testing.T) {
	files := sftp.InMemHandler()
	folder := &refusesNew{FileWriter: files.FilePut}
	files.FilePut = folder
	addr := targetWithFiles(t, signer(t), files)
	_, to, _, link := openPair(t, filesGrant(t, addr), filesGrant(t, addr)) // two assets, one machine
	if a := to.put("/a.txt", "kept"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	// Beside it, the file is only ever replaced by its own whole content.
	if _, r := to.copy(link, "/a.txt", "/a.txt"); !r.OK {
		t.Fatalf("copy: %+v", r)
	}
	to.holds("kept")
	folder.closed = true
	if n, r := to.copy(link, "/a.txt", "/a.txt"); r.OK || r.Error != "not_safe" || n != -1 {
		t.Fatalf("copy in place: %d %+v", n, r)
	}
	to.holds("kept")
}

// Every report of a copy, on either side, leads to the other side.
func TestWebFilesCopyReportsTied(t *testing.T) {
	from, to, cp, link := openPair(t, filesGrant(t, targetServer(t, signer(t))), filesGrant(t, targetServer(t, signer(t))))
	if a := from.put("/src.txt", "hello"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	for range 2 { // a new file, then a replacement
		if _, r := to.copy(link, "/src.txt", "/a.txt"); !r.OK {
			t.Fatalf("copy: %+v", r)
		}
	}
	if got, r := from.get("/src.txt"); !r.OK || got != "hello" {
		t.Fatalf("get: %q %+v", got, r)
	}
	waitReported(t, cp.fakeCP, 4)
	waitReported(t, cp.to, 2)
	seen := map[string]int{}
	check := func(items []TransferItem, op, connection, path string) {
		t.Helper()
		for _, it := range items {
			if it.Operation != op {
				if it.Copy != nil {
					t.Fatalf("not a copy: %+v", it)
				}
				continue
			}
			if it.Copy == nil {
				seen[""]++
				continue
			}
			if it.Copy.Connection != connection || it.Copy.Path != path {
				t.Fatalf("%s tied to %+v", op, it.Copy)
			}
			seen[it.Copy.ID]++
		}
	}
	for _, reports := range []func(*fakeCP) []TransferItem{(*fakeCP).Started, (*fakeCP).Reported} {
		check(reports(cp.fakeCP), "download", cp.to.grant.ID, "/a.txt")
		check(reports(cp.to), "upload", cp.grant.ID, "/src.txt")
	}
	// Two copies, each started and ended on both sides; the plain download
	// is tied to nothing.
	if len(seen) != 3 || seen[""] != 2 {
		t.Fatalf("reports %v", seen)
	}
	for id, n := range seen {
		if id != "" && n != 4 {
			t.Fatalf("reports %v", seen)
		}
	}
}
