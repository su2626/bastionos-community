// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Files in the browser (EP-SSH-03, docs/features/SSH-WEB-TERMINAL.md §3).
//
// A ticket of mode "sftp" opens a file browser instead of a shell. The
// gateway opens the target's SFTP subsystem and speaks SFTP to it through
// the same relay as an SFTP client's (sftp.go): every request is checked
// against the actions of the connection, refused locally when they do not
// allow it, and reported before its answer. Nothing reaches the target
// without passing the relay.
//
// After the "ready" message (with the home directory and the actions),
// the browser sends one request at a time, as a text message with an id:
//
//	{"type":"list","id":1,"path":"/home/u"}
//	{"type":"mkdir"|"remove"|"rmdir","id":2,"path":…}
//	{"type":"rename","id":3,"path":…,"to":…}
//	{"type":"get","id":4,"path":…}        file, binary chunks, result
//	{"type":"put","id":5,"path":…,"size":n} accept, n bytes in binary messages, result
//
// Each request ends with {"type":"result","id":…,"ok":…,"error":…} where
// error is denied, not_found or failed; a list result carries the entries.

// Limits of the file browser.
const (
	filesChunk      = 64 * 1024
	filesMaxEntries = 10000
	filesMaxPut     = 16 << 30 // 16 GiB
)

// fileRequest is a request of the browser.
type fileRequest struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
	Path string `json:"path"`
	To   string `json:"to,omitempty"`
	Size int64  `json:"size,omitempty"`
}

// fileEntry is one entry of a directory.
type fileEntry struct {
	Name  string    `json:"name"`
	Dir   bool      `json:"dir"`
	Link  bool      `json:"link,omitempty"`
	Size  int64     `json:"size"`
	Mode  string    `json:"mode"`
	MTime time.Time `json:"mtime"`
}

// fileAnswer is what the gateway answers a request.
type fileAnswer struct {
	Type      string      `json:"type"`
	ID        int64       `json:"id"`
	OK        bool        `json:"ok"`
	Error     string      `json:"error,omitempty"`
	Path      string      `json:"path,omitempty"`
	Size      *int64      `json:"size,omitempty"`
	Entries   []fileEntry `json:"entries,omitempty"`
	Truncated bool        `json:"truncated,omitempty"`
}

// fileError is what the browser is told of a failed operation.
func fileError(err error) string {
	var se *sftp.StatusError
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "denied"
	case errors.Is(err, fs.ErrNotExist):
		return "not_found"
	case errors.As(err, &se) && se.FxCode() == sftp.ErrSSHFxPermissionDenied:
		return "denied"
	case errors.As(err, &se) && se.FxCode() == sftp.ErrSSHFxNoSuchFile:
		return "not_found"
	default:
		return "failed"
	}
}

// wsMessage is one message read from the browser.
type wsMessage struct {
	typ  websocket.MessageType
	data []byte
}

// webFiles runs a file browser on t for grant g, until the browser leaves
// or the connection ends. It returns why the connection ended.
func (s *Server) webFiles(cctx, ctx, life context.Context, ws *websocket.Conn, t *target, g Grant, log *slog.Logger) string {
	done := make(chan string, 10)
	hctx, stopHeartbeat := context.WithCancel(cctx)
	defer stopHeartbeat()
	go s.heartbeat(hctx, g, done)

	// Whatever ends the connection while SFTP is opening closes the
	// target, which unblocks the requests that open it.
	setup := make(chan struct{})
	endSetup := sync.OnceFunc(func() { close(setup) })
	defer endSetup()
	setupReason := make(chan string, 1)
	go func() {
		select {
		case r := <-done:
			setupReason <- r
			_ = t.Close()
		case <-cctx.Done():
			_ = t.Close()
		case <-setup:
		}
	}()
	ended := func() string {
		select {
		case r := <-setupReason:
			return r
		default:
		}
		if cctx.Err() != nil {
			if ctx.Err() != nil {
				return "gateway_shutdown"
			}
			return "expired"
		}
		return ""
	}
	fail := func(code, msg string) string {
		if r := ended(); r != "" {
			return r
		}
		_ = sendControl(cctx, ws, webMessage{Type: "error", Code: code, Message: msg})
		return "target_closed"
	}

	// The browser's messages, read from now on so that a browser that
	// leaves is noticed.
	in := make(chan wsMessage, 4)
	go func() {
		for {
			typ, data, err := ws.Read(life)
			if err != nil {
				done <- "client_disconnected"
				return
			}
			select {
			case in <- wsMessage{typ, data}:
			case <-life.Done():
				return
			}
		}
	}()

	tch, treqs, err := t.OpenChannel("session", nil)
	if err != nil {
		log.Warn("the target refused the session", "error", err.Error())
		return fail("TARGET_UNAVAILABLE", msgTarget)
	}
	defer func() { _ = tch.Close() }()
	go func() {
		for r := range treqs {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	if ok, err := tch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"})); err != nil || !ok {
		return fail("TARGET_UNAVAILABLE", msgTarget)
	}

	// client -> relay -> target, target -> relay -> client: the relay
	// checks and reports every request, as for an SFTP client.
	toRelay, fromClient := io.Pipe()
	toClient, fromRelay := io.Pipe()
	relay := newSFTPRelay(g, 1, transferReporter(s.CP, g, log), log, fromRelay, tch)
	var relays sync.WaitGroup
	relays.Add(2)
	go func() {
		defer relays.Done()
		if err := relay.FromClient(toRelay); err != nil {
			log.Error("sftp channel ended", "error", err.Error())
			_ = tch.Close()
			done <- "target_closed"
		}
		_ = tch.CloseWrite()
	}()
	go func() {
		defer relays.Done()
		if err := relay.FromServer(tch); err != nil {
			log.Error("sftp channel ended", "error", err.Error())
			_ = tch.Close()
		}
		_ = fromRelay.Close()
		done <- "target_closed"
	}()
	defer func() {
		_ = tch.Close()
		_ = fromClient.Close()
		_ = toRelay.Close()
		_ = fromRelay.Close()
		relays.Wait()
		relay.End()
	}()
	client, err := sftp.NewClientPipe(toClient, fromClient)
	if err != nil {
		log.Warn("sftp did not start", "error", err.Error())
		return fail("TARGET_UNAVAILABLE", msgTarget)
	}
	defer func() { _ = client.Close() }()
	home, err := client.Getwd()
	if err != nil {
		home = "/"
	}
	endSetup()
	recorded := false
	if err := sendControl(cctx, ws, webMessage{Type: "ready", Asset: g.AssetName, Account: g.Username, Connection: g.ID,
		Recorded: &recorded, Mode: "sftp", Home: home, Actions: g.Actions}); err != nil {
		return "client_disconnected"
	}

	go func() { // keep proxies from closing an idle browser
		tick := time.NewTicker(webPingInterval)
		defer tick.Stop()
		for {
			select {
			case <-hctx.Done():
				return
			case <-tick.C:
			}
			pctx, cancel := context.WithTimeout(life, 15*time.Second)
			err := ws.Ping(pctx)
			cancel()
			if err != nil && hctx.Err() == nil {
				done <- "client_disconnected"
				return
			}
		}
	}()

	fb := &fileBrowser{ws: ws, client: client, in: in, life: life, log: log}
	work := make(chan struct{})
	go func() {
		defer close(work)
		fb.serve(hctx)
	}()

	var reason string
	select {
	case reason = <-setupReason:
	case reason = <-done:
	case <-cctx.Done():
		reason = "expired"
		if ctx.Err() != nil {
			reason = "gateway_shutdown"
		}
	}
	stopHeartbeat()
	_ = tch.Close()
	_ = t.Close()
	_ = client.Close()
	<-work
	return reason
}

// fileBrowser answers the requests of one browser, one at a time.
type fileBrowser struct {
	ws     *websocket.Conn
	client *sftp.Client
	in     <-chan wsMessage
	life   context.Context
	log    *slog.Logger
}

func (b *fileBrowser) send(v any) error {
	p, err := json.Marshal(v)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(b.life, webWriteTimeout)
	defer cancel()
	return b.ws.Write(wctx, websocket.MessageText, p)
}

func (b *fileBrowser) result(id int64, err error) error {
	if err != nil {
		return b.send(fileAnswer{Type: "result", ID: id, Error: fileError(err)})
	}
	return b.send(fileAnswer{Type: "result", ID: id, OK: true})
}

// next waits for the browser's next message.
func (b *fileBrowser) next(ctx context.Context) (wsMessage, bool) {
	select {
	case m := <-b.in:
		return m, true
	case <-ctx.Done():
		return wsMessage{}, false
	}
}

// serve answers requests until ctx ends or the browser fails.
func (b *fileBrowser) serve(ctx context.Context) {
	for {
		m, ok := b.next(ctx)
		if !ok {
			return
		}
		var req fileRequest
		if m.typ != websocket.MessageText || json.Unmarshal(m.data, &req) != nil {
			continue // stray data: nothing waits for it
		}
		if err := b.handle(ctx, req); err != nil {
			b.log.Info("file browser stopped", "error", err.Error())
			return
		}
	}
}

// validPath reports whether p may be sent to the target.
func validPath(p string) bool {
	return p != "" && len(p) <= 4096 && !strings.ContainsRune(p, 0)
}

// handle answers one request. An error means the browser can no longer
// be answered.
func (b *fileBrowser) handle(ctx context.Context, req fileRequest) error {
	if !validPath(req.Path) || (req.Type == "rename" && !validPath(req.To)) {
		return b.send(fileAnswer{Type: "result", ID: req.ID, Error: "failed"})
	}
	switch req.Type {
	case "list":
		infos, err := b.client.ReadDir(req.Path)
		if err != nil {
			return b.result(req.ID, err)
		}
		out := fileAnswer{Type: "result", ID: req.ID, OK: true, Path: req.Path, Entries: []fileEntry{}}
		slices.SortFunc(infos, func(x, y os.FileInfo) int { return strings.Compare(x.Name(), y.Name()) })
		for _, fi := range infos {
			if len(out.Entries) == filesMaxEntries {
				out.Truncated = true
				break
			}
			out.Entries = append(out.Entries, fileEntry{Name: fi.Name(), Dir: fi.IsDir(), Link: fi.Mode()&fs.ModeSymlink != 0,
				Size: fi.Size(), Mode: fi.Mode().String(), MTime: fi.ModTime().UTC()})
		}
		return b.send(out)
	case "mkdir":
		return b.result(req.ID, b.client.Mkdir(req.Path))
	case "remove":
		return b.result(req.ID, b.client.Remove(req.Path))
	case "rmdir":
		return b.result(req.ID, b.client.RemoveDirectory(req.Path))
	case "rename":
		return b.result(req.ID, b.client.Rename(req.Path, req.To))
	case "get":
		return b.get(req)
	case "put":
		return b.put(ctx, req)
	default:
		return b.send(fileAnswer{Type: "result", ID: req.ID, Error: "failed"})
	}
}

// get sends a file: its size, its content in binary messages, the result.
func (b *fileBrowser) get(req fileRequest) error {
	f, err := b.client.Open(req.Path)
	if err != nil {
		return b.result(req.ID, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return b.result(req.ID, err)
	}
	if fi.IsDir() {
		return b.send(fileAnswer{Type: "result", ID: req.ID, Error: "failed"})
	}
	size := fi.Size()
	if err := b.send(fileAnswer{Type: "file", ID: req.ID, Size: &size}); err != nil {
		return err
	}
	buf := make([]byte, filesChunk)
	var werr error
	for {
		n, err := f.Read(buf)
		if n > 0 {
			wctx, cancel := context.WithTimeout(b.life, webWriteTimeout)
			werr = b.ws.Write(wctx, websocket.MessageBinary, buf[:n])
			cancel()
			if werr != nil {
				return werr
			}
		}
		if errors.Is(err, io.EOF) {
			// The download is reported when the file is closed: success
			// only once the report went through.
			return b.result(req.ID, f.Close())
		}
		if err != nil {
			return b.result(req.ID, err)
		}
	}
}

// put receives a file: accept, then size bytes in binary messages, then
// the result. A file the target refuses is not accepted: the browser sends
// nothing. A write that fails midway still reads the rest of the bytes.
func (b *fileBrowser) put(ctx context.Context, req fileRequest) error {
	if req.Size < 0 || req.Size > filesMaxPut {
		return b.send(fileAnswer{Type: "result", ID: req.ID, Error: "failed"})
	}
	f, err := b.client.OpenFile(req.Path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return b.result(req.ID, err)
	}
	if err := b.send(fileAnswer{Type: "accept", ID: req.ID}); err != nil {
		_ = f.Close()
		return err
	}
	var werr error
	for left := req.Size; left > 0; {
		m, ok := b.next(ctx)
		if !ok {
			_ = f.Close()
			return ctx.Err()
		}
		if m.typ != websocket.MessageBinary || int64(len(m.data)) > left {
			_ = f.Close()
			return errors.New("file browser: unexpected message during an upload")
		}
		left -= int64(len(m.data))
		if werr == nil {
			_, werr = f.Write(m.data)
		}
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return b.result(req.ID, werr)
}
