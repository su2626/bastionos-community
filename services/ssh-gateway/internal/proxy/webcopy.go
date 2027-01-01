// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Copies between two targets. A browser with a file browser open on each
// asks the destination's for the file; the gateway reads it from one and
// writes it to the other, and nothing of it goes through the browser.
//
// Each side keeps its own connection, with its own decision, actions,
// expiry and audit: the file is opened through the source's relay, which
// checks "download" and reports the download on that connection, and
// written through the destination's, which checks "upload" and reports the
// upload on its own. When either connection ends, so does the copy, and the
// destination is as after any upload that did not come whole. Both reports
// carry the same copy ID, and each the other side's connection and file.
//
// A file browser is found by its link, a secret sent to its browser alone
// with "ready": who has it can already download from that connection.

// Limits of a copy.
const (
	copyChunk    = 1 << 20
	copyProgress = 250 * time.Millisecond
)

// errNoLink ends a copy whose source is not open on this gateway.
var errNoLink = errors.New("no such file browser on this gateway")

// errChanged ends a copy whose source gave less than the size it had: it was
// cut or emptied meanwhile, and would replace a whole file.
var errChanged = errors.New("the source changed during the copy")

// errNotSafe ends a copy over a file that could only be overwritten in
// place: whatever goes wrong with the source would be lost there too, and
// the two may be one file, reached through two assets.
var errNotSafe = errors.New("the destination can only be overwritten in place")

// errSameFile ends a copy of a file onto itself.
var errSameFile = errors.New("source and destination are the same file")

// fileLinks are the open file browsers, by link.
type fileLinks struct {
	mu   sync.Mutex
	open map[string]*fileBrowser
}

func (l *fileLinks) add(b *fileBrowser) string {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	link := hex.EncodeToString(secret)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open == nil {
		l.open = map[string]*fileBrowser{}
	}
	l.open[link] = b
	return link
}

func (l *fileLinks) remove(link string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.open, link)
}

func (l *fileLinks) find(link string) *fileBrowser {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open[link]
}

// copySource is the file a copy reads. It is read on its own goroutine: a
// source that no longer answers holds neither the destination's connection
// nor its end.
type copySource struct {
	opened chan copyOpened
	parts  chan copyPart
	quit   chan struct{}
}

type copyOpened struct {
	size int64
	err  error
}

// copyPart is some content, then an error: io.EOF once the whole file was
// read and its download reported.
type copyPart struct {
	data []byte
	err  error
}

// read opens the file at path on b and hands over its content until the
// end, or until quit is closed.
func (b *fileBrowser) read(path string, c *TransferCopy) *copySource {
	s := &copySource{opened: make(chan copyOpened, 1), parts: make(chan copyPart), quit: make(chan struct{})}
	go func() {
		// The open is checked and reported before it returns; no other of
		// the same file is taken for it.
		b.opening.Lock()
		b.relay.Copying("download", path, c)
		f, err := b.client.Open(path)
		b.relay.Copying("download", path, nil)
		b.opening.Unlock()
		if err != nil {
			s.opened <- copyOpened{err: err}
			return
		}
		size, err := int64(0), error(nil)
		if fi, serr := f.Stat(); serr != nil {
			err = serr
		} else if size = fi.Size(); !fi.Mode().IsRegular() {
			err = errNotAFile
		}
		s.opened <- copyOpened{size: size, err: err}
		hand := func(p copyPart) bool {
			select {
			case s.parts <- p:
				return true
			case <-s.quit:
				return false
			}
		}
		for err == nil {
			buf := make([]byte, copyChunk)
			var n int
			n, err = f.Read(buf)
			if n > 0 && !hand(copyPart{data: buf[:n]}) {
				err = errCanceled
			}
		}
		if !errors.Is(err, io.EOF) {
			b.relay.Interrupt(path)
			_ = f.Close()
			hand(copyPart{err: err})
			return
		}
		// The download is reported when the file is closed: the copy is
		// whole only once the report went through.
		if cerr := f.Close(); cerr != nil {
			err = cerr
		}
		hand(copyPart{err: err})
	}()
	return s
}

// copy receives a file from another file browser.
func (b *fileBrowser) copy(ctx context.Context, req fileRequest, tr *fileTransfer) (result, fatal error) {
	from := b.links.find(req.Link)
	if from == nil {
		return errNoLink, nil
	}
	if !validPath(req.Source) || from.isBeside(req.Source) {
		return errNotAFile, nil
	}
	if from.asset == b.asset {
		// Overwriting in place would empty the file before it is read.
		if to, err := b.client.RealPath(req.Path); err == nil {
			if src, err := from.client.RealPath(req.Source); err == nil && src == to {
				return errSameFile, nil
			}
		}
	}
	// The source is opened first: refused, it leaves the destination alone.
	id := uuid.Must(uuid.NewV7()).String()
	tr.source = from.read(req.Source, &TransferCopy{ID: id, Connection: b.connection, Path: cleanPath(req.Path)})
	defer close(tr.source.quit)
	select {
	case o := <-tr.source.opened:
		if o.err != nil {
			return o.err, nil
		}
		req.Size = o.size
	case <-tr.stop:
		return errCanceled, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	b.relay.Copying("upload", req.Path, &TransferCopy{ID: id, Connection: from.connection, Path: cleanPath(req.Source)})
	defer b.relay.Copying("upload", req.Path, nil)
	return b.put(ctx, req, tr)
}

// receiveCopy is receive for a copy: the content comes from the source, and
// the browser is told how far it is.
func (b *fileBrowser) receiveCopy(ctx context.Context, req fileRequest, tr *fileTransfer, f io.Writer) (result, fatal error) {
	if err := b.send(fileAnswer{Type: "accept", ID: req.ID, Size: &req.Size}); err != nil {
		return nil, err
	}
	var done int64
	told := time.Now()
	for {
		var p copyPart
		select {
		case p = <-tr.source.parts:
		case <-tr.stop:
			return errCanceled, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if errors.Is(p.err, io.EOF) {
			// One that grew meanwhile was read to its end.
			if done < req.Size {
				return errChanged, nil
			}
			return nil, nil
		}
		if p.err != nil {
			return p.err, nil
		}
		if done += int64(len(p.data)); done > filesMaxPut {
			return errTooLarge, nil
		}
		if _, err := f.Write(p.data); err != nil {
			return err, nil
		}
		if time.Since(told) >= copyProgress {
			told = time.Now()
			if err := b.send(fileAnswer{Type: "progress", ID: req.ID, Done: done}); err != nil {
				return nil, err
			}
		}
	}
}
