// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// filesClient is a browser using the file browser.
type filesClient struct {
	*webClient
	id int64
}

// openFiles starts a file browser for gr and returns its ready message.
func openFiles(t *testing.T, gr Grant) (*filesClient, *fakeCP, webMessage) {
	t.Helper()
	url, cp := startWeb(t, gr)
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	var shown strings.Builder
	return &filesClient{webClient: c}, cp, c.next(&shown)
}

func (c *filesClient) read() (websocket.MessageType, []byte) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	typ, data, err := c.ws.Read(ctx)
	if err != nil {
		c.t.Fatalf("read: %v", err)
	}
	return typ, data
}

func (c *filesClient) answer() fileAnswer {
	c.t.Helper()
	typ, data := c.read()
	var a fileAnswer
	if typ != websocket.MessageText || json.Unmarshal(data, &a) != nil {
		c.t.Fatalf("answer: %d %q", typ, data)
	}
	return a
}

func (c *filesClient) ask(req fileRequest) fileAnswer {
	c.t.Helper()
	c.id++
	req.ID = c.id
	b, _ := json.Marshal(req)
	if err := c.ws.Write(context.Background(), websocket.MessageText, b); err != nil {
		c.t.Fatal(err)
	}
	a := c.answer()
	if a.ID != req.ID {
		c.t.Fatalf("answer to %d: %+v", req.ID, a)
	}
	return a
}

// put uploads content in chunks of 4 bytes; it returns the result.
func (c *filesClient) put(path, content string) fileAnswer {
	c.t.Helper()
	a := c.ask(fileRequest{Type: "put", Path: path, Size: int64(len(content))})
	if a.Type != "accept" {
		return a
	}
	for i := 0; i < len(content); i += 4 {
		if err := c.ws.Write(context.Background(), websocket.MessageBinary, []byte(content[i:min(i+4, len(content))])); err != nil {
			c.t.Fatal(err)
		}
	}
	return c.answer()
}

// get downloads path; it returns the content and the result.
func (c *filesClient) get(path string) (string, fileAnswer) {
	c.t.Helper()
	a := c.ask(fileRequest{Type: "get", Path: path})
	if a.Type != "file" {
		return "", a
	}
	var got strings.Builder
	for {
		typ, data := c.read()
		if typ == websocket.MessageBinary {
			got.Write(data)
			continue
		}
		var r fileAnswer
		if json.Unmarshal(data, &r) != nil || r.Type != "result" {
			c.t.Fatalf("after the file: %q", data)
		}
		if a.Size == nil || int64(got.Len()) != *a.Size {
			c.t.Fatalf("size %v, got %d bytes", a.Size, got.Len())
		}
		return got.String(), r
	}
}

func TestWebFiles(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	gr.Mode, gr.Actions = "sftp", []string{"download", "upload"}
	c, cp, ready := openFiles(t, gr)
	if ready.Type != "ready" || ready.Mode != "sftp" || ready.Home != "/" || ready.Connection != "c1" ||
		strings.Join(ready.Actions, ",") != "download,upload" || ready.Recorded == nil || *ready.Recorded {
		t.Fatalf("ready: %+v", ready)
	}
	if a := c.put("/notes.txt", "hello browser"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	if a := c.ask(fileRequest{Type: "mkdir", Path: "/d"}); !a.OK {
		t.Fatalf("mkdir: %+v", a)
	}
	if a := c.ask(fileRequest{Type: "rename", Path: "/notes.txt", To: "/d/notes.txt"}); !a.OK {
		t.Fatalf("rename: %+v", a)
	}
	a := c.ask(fileRequest{Type: "list", Path: "/d"})
	if !a.OK || len(a.Entries) != 1 || a.Entries[0].Name != "notes.txt" || a.Entries[0].Size != 13 || a.Entries[0].Dir {
		t.Fatalf("list: %+v", a)
	}
	if a := c.ask(fileRequest{Type: "list", Path: "/"}); !a.OK || len(a.Entries) != 1 || !a.Entries[0].Dir {
		t.Fatalf("list root: %+v", a)
	}
	if got, r := c.get("/d/notes.txt"); !r.OK || got != "hello browser" {
		t.Fatalf("get: %q %+v", got, r)
	}
	if _, r := c.get("/missing"); r.OK || r.Error != "not_found" {
		t.Fatalf("missing: %+v", r)
	}
	if a := c.ask(fileRequest{Type: "remove", Path: "/d/notes.txt"}); !a.OK {
		t.Fatalf("remove: %+v", a)
	}
	if a := c.ask(fileRequest{Type: "rmdir", Path: "/d"}); !a.OK {
		t.Fatalf("rmdir: %+v", a)
	}
	if a := c.ask(fileRequest{Type: "chmod", Path: "/"}); a.OK || a.Error != "failed" {
		t.Fatalf("unknown request: %+v", a)
	}
	if a := c.ask(fileRequest{Type: "list", Path: ""}); a.OK {
		t.Fatalf("empty path: %+v", a)
	}
	want := []string{
		"upload /notes.txt 13 ok",
		"mkdir /d 0 ok",
		"rename /notes.txt>/d/notes.txt 0 ok",
		"download /d/notes.txt 13 ok",
		"download /missing 0 failed",
		"remove /d/notes.txt 0 ok",
		"rmdir /d 0 ok",
	}
	if got := waitReported(t, cp, len(want)); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("reported\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	_ = c.ws.Close(websocket.StatusNormalClosure, "")
	if r := waitEnd(t, cp); r != "client_disconnected" {
		t.Fatalf("end reason %q", r)
	}
	if got, want := cp.Calls(), "terminal,host-key,start,end:client_disconnected"; !strings.HasPrefix(got, "terminal,host-key,start,") || !strings.HasSuffix(got, "end:client_disconnected") {
		t.Fatalf("calls\n got %s\nwant %s", got, want)
	}
}

func TestWebFilesRefusesWhatTheActionsDoNotAllow(t *testing.T) {
	addr := targetServer(t, signer(t))
	gr := grantFor(t, addr)
	gr.Mode, gr.Actions = "sftp", []string{"download", "upload"}
	c, _, ready := openFiles(t, gr)
	if ready.Type != "ready" {
		t.Fatalf("ready: %+v", ready)
	}
	if a := c.put("/report.csv", "a,b\n"); !a.OK {
		t.Fatalf("put: %+v", a)
	}

	// Download only: writes are refused by the gateway and reported denied.
	gr.Actions = []string{"download"}
	c, cp, ready := openFiles(t, gr)
	if ready.Type != "ready" || strings.Join(ready.Actions, ",") != "download" {
		t.Fatalf("ready: %+v", ready)
	}
	if a := c.put("/report.csv", "x"); a.Type != "result" || a.OK || a.Error != "denied" {
		t.Fatalf("put without upload: %+v", a)
	}
	if a := c.ask(fileRequest{Type: "mkdir", Path: "/d"}); a.OK || a.Error != "denied" {
		t.Fatalf("mkdir without upload: %+v", a)
	}
	if got, r := c.get("/report.csv"); !r.OK || got != "a,b\n" {
		t.Fatalf("get: %q %+v", got, r)
	}
	want := []string{"upload /report.csv 0 denied", "mkdir /d 0 denied", "download /report.csv 4 ok"}
	if got := waitReported(t, cp, len(want)); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("reported\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Upload only: reads are refused.
	gr.Actions = []string{"upload"}
	c, _, _ = openFiles(t, gr)
	if _, r := c.get("/report.csv"); r.OK || r.Error != "denied" {
		t.Fatalf("get without download: %+v", r)
	}

	// A file ticket on a decision without download or upload is refused
	// before the target is reached.
	gr.Actions = []string{"connect"}
	c, cp, m := openFiles(t, gr)
	if m.Type != "error" || m.Code != "ACCESS_DENIED" {
		t.Fatalf("connect only: %+v", m)
	}
	if r := waitEnd(t, cp); r != "failed:files_not_allowed" {
		t.Fatalf("end %q", r)
	}
	if strings.Contains(cp.Calls(), "host-key") {
		t.Fatalf("target reached: %s", cp.Calls())
	}
	_ = c

	// An unknown mode opens nothing.
	gr.Mode, gr.Actions = "rdp", []string{"connect", "download", "upload"}
	_, cp, m = openFiles(t, gr)
	if m.Type != "error" || strings.Contains(cp.Calls(), "host-key") {
		t.Fatalf("unknown mode: %+v %s", m, cp.Calls())
	}
}

func TestWebFilesEnds(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	gr.Mode, gr.Actions = "sftp", []string{"download", "upload"}
	terminate := make(chan struct{})
	url, cp := startWeb(t, gr, func(s *Server) { s.HeartbeatInterval = 20 * time.Millisecond })
	cp.heartbeat = func() (bool, error) {
		select {
		case <-terminate:
			return true, nil
		default:
			return false, nil
		}
	}
	wc, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	wc.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	var shown strings.Builder
	if m := wc.next(&shown); m.Type != "ready" {
		t.Fatalf("ready: %+v", m)
	}
	c := &filesClient{webClient: wc}
	// An upload the connection ends in the middle of is reported
	// interrupted.
	if a := c.ask(fileRequest{Type: "put", Path: "/big.bin", Size: 1000}); a.Type != "accept" {
		t.Fatalf("put: %+v", a)
	}
	if err := c.ws.Write(context.Background(), websocket.MessageBinary, []byte("part")); err != nil {
		t.Fatal(err)
	}
	close(terminate)
	if m := c.next(&shown); m.Type != "exit" || m.Reason != ReasonTerminated {
		t.Fatalf("exit: %+v", m)
	}
	if r := waitEnd(t, cp); r != ReasonTerminated {
		t.Fatalf("end %q", r)
	}
	if got := waitReported(t, cp, 2); len(got) != 2 || got[0] != "upload /big.bin 4 interrupted" || got[1] != "remove /big.bin 0 ok" {
		t.Fatalf("reported %q", got)
	}
}

func TestWebFilesDownloadNeedsItsReport(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	gr.Mode, gr.Actions = "sftp", []string{"download", "upload"}
	c, cp, ready := openFiles(t, gr)
	if ready.Type != "ready" {
		t.Fatalf("ready: %+v", ready)
	}
	if a := c.put("/f.txt", "content"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	// The download is reported on close: when the report fails, the
	// browser is not told it succeeded.
	cp.mu.Lock()
	cp.transferErrors = true
	cp.mu.Unlock()
	c.id++
	b, _ := json.Marshal(fileRequest{Type: "get", ID: c.id, Path: "/f.txt"})
	if err := c.ws.Write(context.Background(), websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
	for {
		typ, data := c.read()
		if typ == websocket.MessageBinary {
			continue
		}
		var a fileAnswer
		if json.Unmarshal(data, &a) != nil {
			t.Fatalf("%q", data)
		}
		if a.Type == "file" {
			continue
		}
		if a.Type == "result" && a.OK {
			t.Fatal("download acknowledged without its report")
		}
		break // a failed result, or the end of the session
	}
}

func TestWebFilesCancel(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	gr.Mode, gr.Actions = "sftp", []string{"download", "upload"}
	c, cp, ready := openFiles(t, gr)
	if ready.Type != "ready" {
		t.Fatalf("ready: %+v", ready)
	}
	c.ws.SetReadLimit(-1)
	write := func(typ websocket.MessageType, data []byte) {
		t.Helper()
		if err := c.ws.Write(context.Background(), typ, data); err != nil {
			t.Fatal(err)
		}
	}
	cancel := func(id int64) {
		t.Helper()
		b, _ := json.Marshal(fileRequest{Type: "cancel", ID: id})
		write(websocket.MessageText, b)
	}

	// An upload stopped midway: canceled, reported with what it wrote, and
	// its part is gone.
	if a := c.ask(fileRequest{Type: "put", Path: "/half.bin", Size: 1000}); a.Type != "accept" {
		t.Fatalf("put: %+v", a)
	}
	put := c.id
	write(websocket.MessageBinary, []byte("part"))
	// Folders are read while the transfer waits for its bytes; a second
	// transfer is refused.
	if a := c.ask(fileRequest{Type: "list", Path: "/"}); !a.OK || len(a.Entries) != 1 {
		t.Fatalf("list during a put: %+v", a)
	}
	if a := c.ask(fileRequest{Type: "get", Path: "/half.bin"}); a.OK || a.Error != "failed" {
		t.Fatalf("get during a put: %+v", a)
	}
	cancel(put)
	if a := c.answer(); a.Type != "result" || a.ID != put || a.OK || a.Error != "canceled" {
		t.Fatalf("canceled put: %+v", a)
	}
	if a := c.ask(fileRequest{Type: "list", Path: "/"}); !a.OK || len(a.Entries) != 0 {
		t.Fatalf("after a canceled put: %+v", a)
	}

	// A cancel that comes after the end changes nothing and has no answer.
	if a := c.put("/ok.txt", "whole"); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	cancel(c.id)
	if got, r := c.get("/ok.txt"); !r.OK || got != "whole" {
		t.Fatalf("get: %q %+v", got, r)
	}

	// A download stopped midway: more than the socket's buffers hold, so
	// the gateway is still sending when the cancel comes.
	big := strings.Repeat("x", 256*1024)
	const parts = 40
	if a := c.ask(fileRequest{Type: "put", Path: "/big.bin", Size: int64(parts * len(big))}); a.Type != "accept" {
		t.Fatalf("put: %+v", a)
	}
	for range parts {
		write(websocket.MessageBinary, []byte(big))
	}
	if a := c.answer(); !a.OK {
		t.Fatalf("put: %+v", a)
	}
	if a := c.ask(fileRequest{Type: "get", Path: "/big.bin"}); a.Type != "file" {
		t.Fatalf("get: %+v", a)
	}
	cancel(c.id)
	for {
		typ, data := c.read()
		if typ == websocket.MessageBinary {
			continue
		}
		var a fileAnswer
		if json.Unmarshal(data, &a) != nil || a.ID != c.id || a.OK || a.Error != "canceled" {
			t.Fatalf("canceled get: %q", data)
		}
		break
	}
	if a := c.ask(fileRequest{Type: "list", Path: "/"}); !a.OK || len(a.Entries) != 2 {
		t.Fatalf("after a canceled get: %+v", a)
	}

	got := waitReported(t, cp, 6)
	if len(got) != 6 || got[0] != "upload /half.bin 4 interrupted" || got[1] != "remove /half.bin 0 ok" ||
		!strings.HasPrefix(got[5], "download /big.bin ") || !strings.HasSuffix(got[5], " interrupted") {
		t.Fatalf("reported %q", got)
	}
}
