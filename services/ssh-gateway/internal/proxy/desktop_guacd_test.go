// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"crypto/des" // #nosec G502 -- VNC authentication is DES by definition (RFB 6.2.2); a test server
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math/bits"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/su2626/bastionos/libs/go/platform/recording"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/guac"
)

// vncServer is a VNC server (RFB 3.8) of a 64x48 desktop of one colour
// that asks for VNC authentication with password, and draws it as one raw
// rectangle when asked for the whole desktop. It reports the keys it receives on keys.
func vncServer(t *testing.T, password string) (string, <-chan uint32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	keys := make(chan uint32, 100)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				if err := serveVNC(c, password, keys); err != nil && !errors.Is(err, io.EOF) {
					t.Logf("vnc server: %v", err)
				}
			}()
		}
	}()
	return ln.Addr().String(), keys
}

// vncCuts, when set, receives the text the VNC client cut.
var vncCuts chan string

func serveVNC(c net.Conn, password string, keys chan<- uint32) error {
	const w, h = 64, 48
	if _, err := io.WriteString(c, "RFB 003.008\n"); err != nil {
		return err
	}
	version := make([]byte, 12)
	if _, err := io.ReadFull(c, version); err != nil {
		return err
	}
	if _, err := c.Write([]byte{1, 2}); err != nil { // one type: VNC authentication
		return err
	}
	choice := make([]byte, 1)
	if _, err := io.ReadFull(c, choice); err != nil || choice[0] != 2 {
		return errors.New("no VNC authentication")
	}
	challenge := bytes.Repeat([]byte{0x5a, 0xa5}, 8)
	if _, err := c.Write(challenge); err != nil {
		return err
	}
	answer := make([]byte, 16)
	if _, err := io.ReadFull(c, answer); err != nil {
		return err
	}
	key := make([]byte, 8)
	copy(key, password)
	for i := range key {
		key[i] = bits.Reverse8(key[i])
	}
	block, err := des.NewCipher(key) // #nosec G401 -- RFB's own scheme, in a test
	if err != nil {
		return err
	}
	want := make([]byte, 16)
	block.Encrypt(want[:8], challenge[:8])
	block.Encrypt(want[8:], challenge[8:])
	if !bytes.Equal(answer, want) {
		_, _ = c.Write([]byte{0, 0, 0, 1})
		return errors.New("wrong VNC password")
	}
	if _, err := c.Write([]byte{0, 0, 0, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil { // ClientInit
		return err
	}
	var init bytes.Buffer
	_ = binary.Write(&init, binary.BigEndian, []uint16{w, h})
	init.Write([]byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0}) // 32 bpp true color
	name := "bastion-test"
	_ = binary.Write(&init, binary.BigEndian, uint32(len(name)))
	init.WriteString(name)
	if _, err := c.Write(init.Bytes()); err != nil {
		return err
	}
	pixels := bytes.Repeat([]byte{0x20, 0x80, 0xe0, 0}, w*h)
	for {
		typ := make([]byte, 1)
		if _, err := io.ReadFull(c, typ); err != nil {
			return err
		}
		switch typ[0] {
		case 0: // SetPixelFormat
			_, err = io.ReadFull(c, make([]byte, 19))
		case 2: // SetEncodings
			hdr := make([]byte, 3)
			if _, err = io.ReadFull(c, hdr); err == nil {
				_, err = io.ReadFull(c, make([]byte, 4*int(binary.BigEndian.Uint16(hdr[1:]))))
			}
		case 3: // FramebufferUpdateRequest: the whole desktop, unless only
			// changes are asked for (there are none).
			req := make([]byte, 9)
			if _, err = io.ReadFull(c, req); err == nil && req[0] == 0 {
				var u bytes.Buffer
				u.Write([]byte{0, 0, 0, 1})
				_ = binary.Write(&u, binary.BigEndian, []uint16{0, 0, w, h})
				_ = binary.Write(&u, binary.BigEndian, int32(0)) // raw
				u.Write(pixels)
				_, err = c.Write(u.Bytes())
			}
		case 4: // KeyEvent
			ev := make([]byte, 7)
			if _, err = io.ReadFull(c, ev); err == nil && ev[0] == 1 {
				select {
				case keys <- binary.BigEndian.Uint32(ev[3:]):
				default:
				}
			}
		case 5: // PointerEvent
			_, err = io.ReadFull(c, make([]byte, 5))
		case 6: // ClientCutText: with vncCuts, reported and answered
			// with a ServerCutText of the desktop.
			hdr := make([]byte, 7)
			if _, err = io.ReadFull(c, hdr); err == nil {
				text := make([]byte, binary.BigEndian.Uint32(hdr[3:]))
				if _, err = io.ReadFull(c, text); err == nil && vncCuts != nil {
					vncCuts <- string(text)
					reply := "from desktop: " + string(text)
					var u bytes.Buffer
					u.Write([]byte{3, 0, 0, 0})
					_ = binary.Write(&u, binary.BigEndian, uint32(len(reply))) //nolint:gosec // a test text
					u.WriteString(reply)
					_, err = c.Write(u.Bytes())
				}
			}
		default:
			return errors.New("unknown client message")
		}
		if err != nil {
			return err
		}
	}
}

// TestDesktopThroughGuacd opens a VNC desktop through a real guacd named
// by BASTION_TEST_GUACD_ADDR, on the test's loopback (in CI, guacd's image
// with host networking): the gateway signs guacd in with the account's
// password, guacd draws the desktop, keys reach it, and the recording
// holds what the browser was sent.
func TestDesktopThroughGuacd(t *testing.T) {
	addr := os.Getenv("BASTION_TEST_GUACD_ADDR")
	if addr == "" {
		t.Skip("BASTION_TEST_GUACD_ADDR not set")
	}
	env, opt := withRecorder(t)
	vaddr, keys := vncServer(t, "root-pw")
	gr := grantFor(t, vaddr)
	gr.Mode, gr.Username = "vnc", ""
	url, cp := startWeb(t, gr, opt, func(s *Server) {
		s.Guacd = addr
		s.Log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	})
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok", Width: 800, Height: 600})
	var shown strings.Builder
	if m := c.next(&shown); m.Type != "ready" || m.Mode != "vnc" {
		t.Fatalf("ready: %+v", m)
	}
	// guacd sizes the desktop and draws it on the default layer (one
	// colour: a fill); the browser answers its syncs.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// As the console's client does: a nop every few seconds keeps guacd
	// from deciding the user is gone.
	go func() {
		for ctx.Err() == nil {
			_ = c.ws.Write(ctx, websocket.MessageBinary, []byte("3.nop;"))
			time.Sleep(time.Second)
		}
	}()
	for !strings.Contains(shown.String(), "5.cfill,2.14,1.0,") {
		typ, data, err := c.ws.Read(ctx)
		if err != nil {
			t.Fatalf("waiting for the desktop: %v (shown %.600q)", err, shown.String())
		}
		if typ == websocket.MessageText {
			t.Fatalf("control message %s (shown %.400q)", data, shown.String())
		}
		shown.Write(data)
		// As the console's client does: acknowledge each blob, answer
		// each sync.
		ins, err := guac.ParseAll(string(data), guacdLimits)
		if err != nil {
			t.Fatal(err)
		}
		var reply strings.Builder
		for _, in := range ins {
			switch in.Opcode {
			case "blob":
				guac.New("ack", in.Args[0], "OK", "0").AppendTo(&reply)
			case "sync":
				guac.New("sync", in.Args[0]).AppendTo(&reply)
			}
		}
		if reply.Len() > 0 {
			c.guac(reply.String())
		}
	}
	for _, want := range []string{"4.size,1.0,2.64,2.48;", "4.sync,"} {
		if !strings.Contains(shown.String(), want) {
			t.Fatalf("%q not shown: %.600q", want, shown.String())
		}
	}
	c.guac("3.key,3.120,1.1;3.key,3.120,1.0;")
	select {
	case k := <-keys:
		if k != 120 {
			t.Fatalf("key %d", k)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the key did not reach the desktop")
	}
	_ = c.ws.Close(websocket.StatusNormalClosure, "")
	if r := waitEnd(t, cp); r != "client_disconnected" {
		t.Fatalf("end reason %q", r)
	}
	recs := waitRecordings(t, cp, 1)
	h, events := env.replay(t, gr, recs[0])
	if h.Kind != recording.KindGuacamole {
		t.Fatalf("header %+v", h)
	}
	var out strings.Builder
	for _, e := range events {
		if e[1] == "o" {
			out.WriteString(e[2].(string))
		}
	}
	if !strings.Contains(out.String(), "4.size,1.0,2.64,2.48;") || !strings.Contains(out.String(), "5.cfill,2.14,1.0,") {
		t.Fatalf("recorded %.400q", out.String())
	}
	if strings.Contains(out.String(), "root-pw") {
		t.Fatal("the password is in the recording")
	}
}
