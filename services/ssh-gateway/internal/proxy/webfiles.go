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
// the browser sends requests as text messages with an id. One transfer
// runs at a time; the other requests are answered meanwhile, one after the
// other, so that folders can still be read during a long transfer:
//
//	{"type":"list","id":1,"path":"/home/u"}
//	{"type":"mkdir"|"remove"|"rmdir","id":2,"path":…}
//	{"type":"rename","id":3,"path":…,"to":…}
//	{"type":"get","id":4,"path":…}        file, binary chunks, result
//	{"type":"put","id":5,"path":…,"size":n} accept, n bytes in binary messages, result;
//	                                      accept has in_place when a file is overwritten as it comes
//	{"type":"copy","id":6,"path":…,"link":…,"source":…} a file of another target: accept, progress…, result (webcopy.go)
//	{"type":"cancel","id":5}              stops the transfer with that id
//
// Each request ends with {"type":"result","id":…,"ok":…,"error":…} where
// error is denied, not_found, canceled or failed; a list result carries
// the entries. A cancel has no answer of its own: the transfer it stops
// ends with canceled, one that is already over is not changed.

// Limits of the file browser.
const (
	filesChunk      = 64 * 1024
	filesMaxEntries = 10000
	filesMaxPut     = 16 << 30 // 16 GiB
	filesCleanup    = 3 * time.Second
)

// fileRequest is a request of the browser.
type fileRequest struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
	Path string `json:"path"`
	To   string `json:"to,omitempty"`
	Size int64  `json:"size,omitempty"`
	// Link and Source name the file a copy reads.
	Link   string `json:"link,omitempty"`
	Source string `json:"source,omitempty"`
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
	// InPlace is set on accept when the file already there is overwritten
	// as the content comes.
	InPlace bool `json:"in_place,omitempty"`
	// Done is how much of a copy is written.
	Done int64 `json:"done,omitempty"`
}

// errCanceled ends a transfer the browser stopped.
var errCanceled = errors.New("canceled by the user")

// fileError is what the browser is told of a failed operation.
func fileError(err error) string {
	var se *sftp.StatusError
	switch {
	case errors.Is(err, errCanceled):
		return "canceled"
	case errors.Is(err, errNoLink):
		return "no_link"
	case errors.Is(err, errChanged):
		return "changed"
	case errors.Is(err, errNotSafe):
		return "not_safe"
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
		err := relay.FromClient(toRelay)
		// Nothing reads it any more: a request being sent would wait for
		// ever, and the client, which holds its lock meanwhile, never close.
		_ = toRelay.CloseWithError(io.ErrClosedPipe)
		if err != nil {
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
	client, err := sftp.NewClientPipe(toClient, fromClient, sftp.UseConcurrentWrites(true))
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
	fb := &fileBrowser{ws: ws, client: client, relay: relay, in: in, life: life, log: log, asset: g.AssetID, connection: g.ID, links: &s.files}
	link := s.files.add(fb)
	defer s.files.remove(link)
	recorded := false
	if err := sendControl(cctx, ws, webMessage{Type: "ready", Asset: g.AssetName, Account: g.Username, Connection: g.ID,
		Recorded: &recorded, Mode: "sftp", Home: home, Actions: g.Actions, Link: link}); err != nil {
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
	// The transfer under way stops, and what an upload left unfinished is
	// removed while the target can still be reached.
	stopHeartbeat()
	select {
	case <-work:
	case <-time.After(filesCleanup):
	}
	_ = tch.Close()
	_ = t.Close()
	_ = client.Close()
	<-work
	return reason
}

// fileBrowser answers the requests of one browser.
type fileBrowser struct {
	ws     *websocket.Conn
	client *sftp.Client
	relay  *sftpRelay
	in     <-chan wsMessage
	life   context.Context
	log    *slog.Logger
	asset  string
	// connection is the ID of the connection the browser works on.
	connection string
	links      *fileLinks

	// opening is held while a file is opened to be read.
	opening sync.Mutex

	mu sync.Mutex
	// beside are the names of the files a replacement keeps beside the one
	// it replaces: neither listed nor changed by other requests.
	beside []string
}

// fileTransfer is the get, put or copy under way.
type fileTransfer struct {
	id     int64
	upload bool
	data   chan []byte   // the content of an upload
	source *copySource   // what a copy reads
	stop   chan struct{} // closed when the browser cancels
	cancel func()
	// done receives the end of the transfer: its result, or an error when
	// the browser can no longer be answered.
	done chan transferEnd
}

type transferEnd struct{ result, fatal error }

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

// serve answers requests until ctx ends or the browser fails.
func (b *fileBrowser) serve(ctx context.Context) {
	ctx, stop := context.WithCancel(ctx)
	var tr *fileTransfer
	defer func() {
		stop()
		if tr != nil {
			<-tr.done
		}
	}()
	// ended answers the transfer that just ended.
	ended := func(e transferEnd) error {
		id := tr.id
		tr = nil
		if e.fatal != nil {
			return e.fatal
		}
		return b.result(id, e.result)
	}
	for {
		var done chan transferEnd
		if tr != nil {
			done = tr.done
		}
		var err error
		select {
		case <-ctx.Done():
			return
		case e := <-done:
			err = ended(e)
		case m := <-b.in:
			var req fileRequest
			switch {
			case m.typ == websocket.MessageBinary:
				if tr == nil || !tr.upload {
					continue // stray data: nothing waits for it
				}
				select {
				case tr.data <- m.data:
				case e := <-tr.done:
					err = ended(e)
				case <-ctx.Done():
					return
				}
			case json.Unmarshal(m.data, &req) != nil:
				continue
			case req.Type == "cancel":
				// A transfer that ended before its cancel came stays as it is.
				if tr != nil && tr.id == req.ID {
					tr.cancel()
				}
			case (req.Type == "get" || req.Type == "put" || req.Type == "copy") && validPath(req.Path):
				if tr != nil {
					err = b.send(fileAnswer{Type: "result", ID: req.ID, Error: "failed"})
					break
				}
				tr = b.start(ctx, req)
			default:
				err = b.handle(req)
			}
		}
		if err != nil {
			b.log.Info("file browser stopped", "error", err.Error())
			return
		}
	}
}

// start runs the transfer req beside the other requests.
func (b *fileBrowser) start(ctx context.Context, req fileRequest) *fileTransfer {
	tr := &fileTransfer{id: req.ID, upload: req.Type == "put", data: make(chan []byte), stop: make(chan struct{}), done: make(chan transferEnd, 1)}
	tr.cancel = sync.OnceFunc(func() { close(tr.stop) })
	run := b.get
	switch req.Type {
	case "put":
		run = b.put
	case "copy":
		run = b.copy
	}
	go func() {
		result, fatal := run(ctx, req, tr)
		tr.done <- transferEnd{result, fatal}
	}()
	return tr
}

// validPath reports whether p may be sent to the target.
func validPath(p string) bool {
	return p != "" && len(p) <= 4096 && !strings.ContainsRune(p, 0)
}

// handle answers one request other than a transfer. An error means the
// browser can no longer be answered.
func (b *fileBrowser) handle(req fileRequest) error {
	if !validPath(req.Path) || (req.Type == "rename" && !validPath(req.To)) || b.isBeside(req.Path) || b.isBeside(req.To) {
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
			if b.isBeside(fi.Name()) {
				continue
			}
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
	default:
		return b.send(fileAnswer{Type: "result", ID: req.ID, Error: "failed"})
	}
}

// errNotAFile and errTooLarge end a transfer that cannot start.
var (
	errNotAFile = errors.New("not a file")
	errTooLarge = errors.New("size out of range")
)

// get sends a file: its size, then its content in binary messages.
func (b *fileBrowser) get(ctx context.Context, req fileRequest, tr *fileTransfer) (result, fatal error) {
	b.opening.Lock()
	f, err := b.client.Open(req.Path)
	b.opening.Unlock()
	if err != nil {
		return err, nil
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err, nil
	}
	if fi.IsDir() {
		return errNotAFile, nil
	}
	size := fi.Size()
	if err := b.send(fileAnswer{Type: "file", ID: req.ID, Size: &size}); err != nil {
		return nil, err
	}
	buf := make([]byte, filesChunk)
	for {
		select {
		case <-tr.stop:
			b.relay.Interrupt(req.Path)
			if err := f.Close(); err != nil {
				return err, nil
			}
			return errCanceled, nil
		case <-ctx.Done():
			b.relay.Interrupt(req.Path)
			return nil, ctx.Err()
		default:
		}
		n, err := f.Read(buf)
		if n > 0 {
			wctx, cancel := context.WithTimeout(b.life, webWriteTimeout)
			werr := b.ws.Write(wctx, websocket.MessageBinary, buf[:n])
			cancel()
			if werr != nil {
				return nil, werr
			}
		}
		if errors.Is(err, io.EOF) {
			// The download is reported when the file is closed: success
			// only once the report went through.
			return f.Close(), nil
		}
		if err != nil {
			return err, nil
		}
	}
}

// put receives a file: accept, then size bytes in binary messages. A file
// the target refuses is not accepted: the browser sends nothing. A new file
// that does not come whole is removed: under its name, it would pass for
// the whole one. A file already there is replaced (webreplace.go).
func (b *fileBrowser) put(ctx context.Context, req fileRequest, tr *fileTransfer) (result, fatal error) {
	if req.Size < 0 || req.Size > filesMaxPut {
		return errTooLarge, nil
	}
	if fi, err := b.client.Stat(req.Path); err == nil {
		if fi.IsDir() {
			return errNotAFile, nil
		}
		return b.replace(ctx, req, tr)
	}
	f, err := b.client.OpenFile(req.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err, nil
	}
	result, fatal = b.receive(ctx, req, tr, f, false)
	if errors.Is(result, errCanceled) || fatal != nil || (result != nil && tr.source != nil) {
		b.relay.Interrupt(req.Path)
	}
	if err := f.Close(); err != nil && result == nil {
		result = err
	}
	if result != nil || fatal != nil {
		b.discard(req.Path)
	}
	return result, fatal
}

// receive accepts the upload and writes its content to f. A write that
// fails midway still reads the rest of the bytes. inPlace tells the browser
// that stopping leaves the former file overwritten.
func (b *fileBrowser) receive(ctx context.Context, req fileRequest, tr *fileTransfer, f io.Writer, inPlace bool) (result, fatal error) {
	if tr.source != nil {
		return b.receiveCopy(ctx, req, tr, f)
	}
	if err := b.send(fileAnswer{Type: "accept", ID: req.ID, InPlace: inPlace}); err != nil {
		return nil, err
	}
	for left := req.Size; left > 0; {
		var data []byte
		select {
		case data = <-tr.data:
		case <-tr.stop:
			return errCanceled, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if int64(len(data)) > left {
			return nil, errors.New("file browser: more data than the upload announced")
		}
		left -= int64(len(data))
		if result == nil {
			_, result = f.Write(data)
		}
	}
	return result, nil
}

// discard removes a file that did not come whole.
func (b *fileBrowser) discard(path string) {
	if err := b.client.Remove(path); err != nil {
		b.log.Warn("could not remove the part of an upload", "path", cleanPath(path), "error", err.Error())
	}
}
