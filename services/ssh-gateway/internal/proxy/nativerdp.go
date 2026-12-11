// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/drain"
	"github.com/su2626/bastionos/libs/go/platform/preauth"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/guac"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/guacdisplay"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/keymap"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/rdpsrv"
)

// Native RDP clients (ADR-0109). mstsc, FreeRDP or Remmina connect to the
// gateway's RDP listener with, as their user name (or password), a
// terminal ticket the console put in a .rdp file. The gateway speaks RDP
// to the client and opens the desktop exactly as for the browser: guacd,
// the gateway's own route to the target, the account's credential, the
// certificate checked, the recording of what guacd sends. It draws what
// guacd sends into the client's screen and sends what changed as bitmaps;
// the client's keys and mouse go to guacd.

// Native RDP limits.
const (
	// rdpSetupTimeout bounds the client's negotiation up to its Client
	// Info PDU, which waits for the user to accept the certificate.
	rdpSetupTimeout = 2 * time.Minute
	// ticketLength is the length of a terminal ticket: base64url of the
	// organization's ID and 32 random bytes.
	ticketLength = 64
)

// nativeImages are the image types the gateway decodes.
var nativeImages = []string{"image/png", "image/jpeg"}

// ServeRDP serves native RDP clients on ln until ctx ends, then waits for
// the open sessions.
func (s *Server) ServeRDP(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	var open sync.WaitGroup
	defer open.Wait()
	for {
		nc, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, drain.ErrDraining) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		open.Add(1)
		go func() {
			defer open.Done()
			s.nativeRDP(ctx, nc)
		}()
	}
}

// isTicket reports whether v has the form of a terminal ticket.
func isTicket(v string) bool {
	if len(v) != ticketLength {
		return false
	}
	for _, c := range v {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// rdpRefusal maps a refusal code to what mstsc explains.
func rdpRefusal(code string) uint32 {
	switch code {
	case "ACCESS_DENIED", "MFA_ENROLL_REQUIRED":
		return rdpsrv.ErrInfoInsufficientPrivileges
	default:
		return rdpsrv.ErrInfoServerDenied
	}
}

// rdpEnd maps the reason a desktop ended to what mstsc explains.
func rdpEnd(reason string) uint32 {
	switch reason {
	case "client_disconnected":
		return 0
	case reasonGuacdClosed:
		return rdpsrv.ErrInfoLogoff
	case "expired":
		return rdpsrv.ErrInfoLogonTimeout
	case ReasonTerminated, "gateway_shutdown", ReasonControlPlaneLost:
		return rdpsrv.ErrInfoRPCDisconnect
	default:
		return rdpsrv.ErrInfoServerDenied
	}
}

// nativeRDP serves one native client.
func (s *Server) nativeRDP(ctx context.Context, nc net.Conn) {
	defer func() { _ = nc.Close() }() // counted by the drain gate until then
	client := clientAddr(nc.RemoteAddr())
	actx, cancel := context.WithTimeout(ctx, rdpSetupTimeout)
	rc, err := rdpsrv.Accept(actx, nc, s.RDPTLS)
	cancel()
	if err != nil {
		s.Log.Info("rdp client refused", "client_address", client, "error", err.Error())
		return
	}
	// The ticket is the user name; a client that has no field for it
	// alone may give it as the password.
	ticket := rc.Info.User
	if !isTicket(ticket) && isTicket(rc.Info.Password) {
		ticket = rc.Info.Password
	}
	if err := rc.License(); err != nil {
		return
	}
	if !isTicket(ticket) {
		s.Log.Info("rdp client refused: no terminal ticket", "client_address", client)
		rc.Disconnect(rdpsrv.ErrInfoServerDenied)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	g, err := s.CP.Terminal(rctx, ticket, "")
	cancel()
	if err != nil {
		code, _ := webRefusal(err)
		s.Log.Info("rdp client refused", "client_address", client, "code", Code(err), "error", err.Error())
		rc.Disconnect(rdpRefusal(code))
		return
	}
	// Signed in: the connection no longer counts against its source's
	// limit before sign-in (preauth.Listener in the service).
	preauth.Done(nc)
	log := s.Log.With("connection_id", g.ID, "channel", 1, "client", "native")
	switch {
	case g.Mode != "rdp" && g.Mode != "vnc":
		// A shell's or a file browser's ticket opens no desktop.
		s.end(g, true, "control_plane_refused")
		rc.Disconnect(rdpsrv.ErrInfoServerDenied)
		return
	case !g.May("connect"):
		s.end(g, true, "shell_not_allowed")
		rc.Disconnect(rdpsrv.ErrInfoInsufficientPrivileges)
		return
	}
	cctx, cancel := context.WithDeadline(ctx, g.ExpiresAt)
	defer cancel()
	s.rdpDesktop(cctx, ctx, rc, g, log)
}

// rdpDesktop runs the desktop of a native client.
func (s *Server) rdpDesktop(cctx, ctx context.Context, rc *rdpsrv.Conn, g Grant, log *slog.Logger) {
	width, height := rc.Info.Width, rc.Info.Height
	layout := keymap.ForLocale(rc.Info.KeyboardLayout)
	od, refused := s.openDesktop(cctx, g, desktopOptions{width: width, height: height, dpi: defaultDPI,
		layout: layout.Name, images: nativeImages, noClipboard: true}, log)
	if refused != nil {
		rc.Disconnect(rdpRefusal(refused.code))
		return
	}
	defer od.close()
	defer od.finish()
	if err := rc.Activate(width, height); err != nil {
		od.finish()
		s.end(g, false, "client_disconnected")
		return
	}
	log.Info("desktop opened", "mode", g.Mode, "width", width, "height", height, "bpp", rc.Info.Bpp, "keyboard", layout.Name)

	done := make(chan string, 10)
	hctx, stopHeartbeat := context.WithCancel(cctx)
	defer stopHeartbeat()
	go s.heartbeat(hctx, g, done)
	var gw sync.Mutex // writes to guacd
	toGuacd := func(ins ...guac.Instruction) error {
		var b strings.Builder
		for _, in := range ins {
			in.AppendTo(&b)
		}
		gw.Lock()
		defer gw.Unlock()
		_ = od.gc.SetWriteDeadline(time.Now().Add(webWriteTimeout))
		_, err := io.WriteString(od.gc, b.String())
		return err
	}
	var dm sync.Mutex // the display and what is sent to the client
	display := guacdisplay.New(width, height)
	suppressed := false
	// show sends the client what changed; dm held.
	show := func() error {
		rects, resized := display.TakeFrame()
		if resized {
			w, h := display.Size()
			if ok, err := rc.Resize(w, h); err != nil {
				return err
			} else if ok {
				return nil // the client asks for the whole screen when active again
			}
		}
		if display.CursorChanged {
			display.CursorChanged = false
			if err := rc.SetPointer(display.Cursor, display.HotX, display.HotY); err != nil {
				return err
			}
		}
		if suppressed || len(rects) == 0 {
			return nil
		}
		return rc.WriteBitmaps(display.Screen(), rects)
	}

	go func() {
		// As the console's client does: guacd ends a connection whose
		// user sends nothing for a while.
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-hctx.Done():
				return
			case <-t.C:
				if toGuacd(guac.New("nop")) != nil {
					return
				}
			}
		}
	}()
	go func() { // the client
		in := newRDPInput(layout, width, height)
		for {
			e, err := rc.ReadEvent()
			if err != nil {
				if !errors.Is(err, io.EOF) {
					log.Info("desktop ended: unreadable PDU from the client", "error", err.Error())
				}
				done <- "client_disconnected"
				return
			}
			switch e.Kind {
			case rdpsrv.Refresh, rdpsrv.Suppress, rdpsrv.Resume:
				dm.Lock()
				switch e.Kind {
				case rdpsrv.Suppress:
					suppressed = true
				case rdpsrv.Resume:
					suppressed = false
				default:
					w, h := rc.Size()
					in.size(w, h)
					display.Invalidate(e.Rect)
					display.CursorChanged = display.Cursor != nil
				}
				err := show()
				dm.Unlock()
				if err != nil {
					done <- "client_disconnected"
					return
				}
				continue
			}
			if ins := in.event(e); len(ins) > 0 {
				if toGuacd(ins...) != nil {
					done <- reasonGuacdClosed
					return
				}
			}
		}
	}()
	go func() { // guacd
		st := &streams{in: map[string]bool{}, blocked: map[string]bool{}}
		var batch strings.Builder
		var pending []guac.Instruction // recorded in batch, not drawn yet
		record := func() error {
			if batch.Len() == 0 || od.rec == nil {
				batch.Reset()
				return nil
			}
			err := od.rec.Output([]byte(batch.String()))
			batch.Reset()
			if err != nil {
				log.Error("desktop ended: recording failed", "error", err.Error())
			}
			return err
		}
		for {
			in, raw, err := od.gr.Read()
			if err != nil {
				if errors.Is(err, guac.ErrMalformed) {
					log.Warn("desktop ended: unreadable instructions from guacd")
				}
				if record() == nil {
					done <- reasonGuacdClosed
				} else {
					done <- "recording_failed"
				}
				return
			}
			switch in.Opcode {
			case "error":
				if len(in.Args) >= 2 {
					log.Info("guacd reported an error", "message", in.Args[0], "status", in.Args[1])
				}
			case "required":
				// guacd asks for credentials it was given: refused.
				log.Warn("desktop ended: guacd asked for credentials")
				done <- reasonGuacdClosed
				return
			}
			pass, refuse := st.fromGuacd(in, g)
			if refuse != nil && toGuacd(*refuse) != nil {
				done <- reasonGuacdClosed
				return
			}
			if !pass {
				continue
			}
			// Recorded as the browser would have been sent it: the console
			// replays it. Drawn only once recorded, so that nothing the
			// client sees, even on a refresh, is missing from the
			// recording (fail closed).
			batch.WriteString(raw)
			pending = append(pending, in)
			sync := in.Opcode == "sync"
			if !sync && batch.Len() < desktopBatch {
				continue
			}
			if record() != nil {
				done <- "recording_failed"
				return
			}
			err = func() error {
				dm.Lock()
				defer dm.Unlock()
				for _, p := range pending {
					if _, err := display.Apply(p); err != nil {
						return err
					}
				}
				return nil
			}()
			pending = pending[:0]
			if err != nil {
				log.Warn("desktop ended: guacd's drawing refused", "error", err.Error())
				done <- reasonGuacdClosed
				return
			}
			if !sync {
				continue
			}
			dm.Lock()
			err = show()
			dm.Unlock()
			if err != nil {
				done <- "client_disconnected"
				return
			}
			// The frame is shown: guacd may send the next one.
			if len(in.Args) > 0 && toGuacd(guac.New("sync", in.Args[0])) != nil {
				done <- reasonGuacdClosed
				return
			}
		}
	}()
	var reason string
	select {
	case reason = <-done:
	case <-cctx.Done():
		reason = "expired"
		if ctx.Err() != nil {
			reason = "gateway_shutdown"
		}
	}
	_ = toGuacd(guac.New("disconnect"))
	_ = od.gc.Close()
	od.finish()
	s.end(g, false, reason)
	rc.Disconnect(rdpEnd(reason))
	log.Info("desktop ended", "reason", reason)
}

// rdpInput turns a native client's input into Guacamole instructions.
type rdpInput struct {
	layout        *keymap.Layout
	width, height int

	shiftL, shiftR, altGr bool
	caps, num             bool
	pause                 bool              // a Pause sequence (E1 1D 45) is under way
	pressed               map[uint16]uint32 // scan code (E0 in bit 8) → keysym sent
	x, y, buttons         int
}

func newRDPInput(layout *keymap.Layout, width, height int) *rdpInput {
	return &rdpInput{layout: layout, width: width, height: height, pressed: map[uint16]uint32{}}
}

func (in *rdpInput) size(width, height int) { in.width, in.height = width, height }

// Keysyms of the keypad without Num Lock (guacd's layouts know them on the
// extended keys).
var keypadNavigation = map[uint8]uint32{
	0x47: 0xff50, 0x48: 0xff52, 0x49: 0xff55, 0x4b: 0xff51, 0x4d: 0xff53,
	0x4f: 0xff57, 0x50: 0xff54, 0x51: 0xff56, 0x52: 0xff63, 0x53: 0xffff,
}

// Guacamole mouse buttons.
const (
	guacLeft      = 1
	guacMiddle    = 2
	guacRight     = 4
	guacWheelUp   = 8
	guacWheelDown = 16
)

func (in *rdpInput) mouse() guac.Instruction {
	return guac.New("mouse", strconv.Itoa(in.x), strconv.Itoa(in.y), strconv.Itoa(in.buttons))
}

func (in *rdpInput) key(keysym uint32, down bool) guac.Instruction {
	p := "0"
	if down {
		p = "1"
	}
	return guac.New("key", strconv.FormatUint(uint64(keysym), 10), p)
}

func (in *rdpInput) event(e rdpsrv.Event) []guac.Instruction {
	switch e.Kind {
	case rdpsrv.Sync:
		in.caps = e.Locks&rdpsrv.LockCaps != 0
		in.num = e.Locks&rdpsrv.LockNum != 0
	case rdpsrv.Mouse, rdpsrv.MouseX:
		in.x = min(max(e.X, 0), max(in.width-1, 0))
		in.y = min(max(e.Y, 0), max(in.height-1, 0))
		f := e.PointerFlags
		if e.Kind == rdpsrv.MouseX {
			return []guac.Instruction{in.mouse()} // no extended buttons
		}
		if f&rdpsrv.PtrHWheel != 0 {
			return nil
		}
		if f&rdpsrv.PtrWheel != 0 {
			bit := guacWheelUp
			if f&rdpsrv.PtrWheelNegative != 0 {
				bit = guacWheelDown
			}
			in.buttons |= bit
			press := in.mouse()
			in.buttons &^= bit
			return []guac.Instruction{press, in.mouse()}
		}
		var bit int
		switch {
		case f&rdpsrv.PtrButton1 != 0:
			bit = guacLeft
		case f&rdpsrv.PtrButton2 != 0:
			bit = guacRight
		case f&rdpsrv.PtrButton3 != 0:
			bit = guacMiddle
		}
		if f&rdpsrv.PtrDown != 0 {
			in.buttons |= bit
		} else {
			in.buttons &^= bit
		}
		return []guac.Instruction{in.mouse()}
	case rdpsrv.Unicode:
		if e.Release || (e.Code >= 0xd800 && e.Code <= 0xdfff) {
			return nil
		}
		ks := uint32(e.Code)
		if ks >= 0x100 {
			ks |= 0x01000000
		}
		return []guac.Instruction{in.key(ks, true), in.key(ks, false)}
	case rdpsrv.Key:
		return in.scancode(e)
	}
	return nil
}

func (in *rdpInput) scancode(e rdpsrv.Event) []guac.Instruction {
	code := uint8(e.Code) //nolint:gosec // scan codes are one byte; rdpsrv reads them so
	if e.Extended1 {
		// Pause: E1 1D, then 45, which is not Num Lock.
		if code == 0x1d {
			in.pause = !e.Release
		}
		return nil
	}
	if code == 0x45 && in.pause && !e.Extended {
		if e.Release {
			in.pause = false
		}
		return nil
	}
	id := uint16(code)
	if e.Extended {
		id |= 0x100
	}
	modifier := func(down bool) {
		switch {
		case code == 0x2a && !e.Extended:
			in.shiftL = down
		case code == 0x36 && !e.Extended:
			in.shiftR = down
		case code == 0x38 && e.Extended && in.layout.HasAltGr():
			in.altGr = down
		}
	}
	if e.Release {
		ks, ok := in.pressed[id]
		modifier(false)
		if !ok {
			return nil
		}
		delete(in.pressed, id)
		return []guac.Instruction{in.key(ks, false)}
	}
	ks, ok := in.pressed[id]
	if !ok {
		shift := in.shiftL || in.shiftR
		if nav, isPad := keypadNavigation[code]; isPad && !e.Extended && (!in.num || shift) {
			ks, ok = nav, true
		} else {
			ks, ok = in.layout.Keysym(code, e.Extended, keymap.State{Shift: shift, Caps: in.caps, AltGr: in.altGr, Num: in.num})
		}
		if !ok {
			return nil
		}
		switch {
		case code == 0x3a && !e.Extended:
			in.caps = !in.caps
		case code == 0x45 && !e.Extended:
			in.num = !in.num
		}
	}
	modifier(true)
	in.pressed[id] = ks
	return []guac.Instruction{in.key(ks, true)}
}
