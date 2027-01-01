// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/recording"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/keymap"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/rdpdr/rdpdrtest"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/rdpsrv"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/rdpsrv/rdptest"
)

// nativeTicket has the form of a terminal ticket.
var nativeTicket = strings.Repeat("Tk", 32)

func testRDPTLS(t *testing.T) *tls.Config {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bastion"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
}

// startRDP serves native RDP clients for grant.
func startRDP(t *testing.T, grant Grant, opts ...func(*Server)) (string, *fakeCP) {
	t.Helper()
	cp := &fakeCP{grant: grant, ended: make(chan string, 10)}
	s := &Server{CP: cp, Vault: &fakeVault{used: map[string]bool{}}, HostKey: signer(t), RDPTLS: testRDPTLS(t),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), DialTimeout: 5 * time.Second}
	for _, o := range opts {
		o(s)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.ServeRDP(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String(), cp
}

// A native client with a used or unknown ticket is told the server denied
// it, before any desktop is opened.
func TestNativeRDPRefused(t *testing.T) {
	addr, cp := startRDP(t, Grant{ID: "c-1", Mode: "rdp", Actions: []string{"connect"}})
	for _, user := range []string{"alice", strings.Repeat("x", 64)} {
		_, err := rdptest.Dial(addr, rdptest.Options{User: user, Width: 800, Height: 600, Bpp: 32})
		if err == nil {
			t.Fatalf("%s: connected", user)
		}
	}
	cp.mu.Lock()
	got := cp.calls
	cp.mu.Unlock()
	if len(got) != 1 || got[0] != "terminal" {
		t.Fatalf("calls %v", got)
	}
}

// A ticket of a shell opens no desktop.
func TestNativeRDPNotADesktop(t *testing.T) {
	addr, cp := startRDP(t, Grant{ID: "c-1", Mode: "ssh", Actions: []string{"connect"}})
	if _, err := rdptest.Dial(addr, rdptest.Options{User: nativeTicket, Width: 800, Height: 600, Bpp: 32}); err == nil {
		t.Fatal("connected")
	}
	if r := waitEnd(t, cp); r != "failed:control_plane_refused" {
		t.Fatalf("end reason %q", r)
	}
}

// Through guacd (BASTION_TEST_GUACD_ADDR), a native client sees the VNC
// desktop drawn, its keys reach the desktop with the client's layout, and
// the recording holds what guacd sent, as for the browser.
func TestNativeRDPThroughGuacd(t *testing.T) {
	addr := os.Getenv("BASTION_TEST_GUACD_ADDR")
	if addr == "" {
		t.Skip("BASTION_TEST_GUACD_ADDR not set")
	}
	env, opt := withRecorder(t)
	vaddr, keys := vncServer(t, "root-pw")
	gr := grantFor(t, vaddr)
	gr.Mode, gr.Username = "vnc", ""
	raddr, cp := startRDP(t, gr, opt, func(s *Server) {
		s.Guacd = addr
		s.Log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	})
	c, err := rdptest.Dial(raddr, rdptest.Options{User: nativeTicket, Width: 800, Height: 600, Bpp: 32, KeyboardLayout: 0x040c})
	if err != nil {
		t.Fatal(err)
	}
	// The VNC desktop is 64x48: the client is offered that size, then
	// sent it drawn.
	var drawn []rdptest.Bitmap
	reactivated := false
	deadline := time.Now().Add(20 * time.Second)
	for len(drawn) == 0 || !reactivated {
		u, err := c.Next(time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for the desktop: %v (reactivated %v, drawn %d)", err, reactivated, len(drawn))
		}
		reactivated = reactivated || u.Reactivated
		if reactivated {
			drawn = append(drawn, u.Bitmaps...)
		}
	}
	if c.Width != 64 || c.Height != 48 {
		t.Fatalf("desktop %dx%d", c.Width, c.Height)
	}
	b := drawn[0]
	if b.Bpp != 32 || len(b.Data) != b.Width*b.Height*4 || b.Data[3] != 0xff {
		t.Fatalf("bitmap %+v", b)
	}
	// French layout: the key left of Z (0x10) is "a".
	if err := c.Key(0x10, false); err != nil {
		t.Fatal(err)
	}
	if err := c.Key(0x10, true); err != nil {
		t.Fatal(err)
	}
	select {
	case k := <-keys:
		if k != 'a' {
			t.Fatalf("key %d", k)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the key did not reach the desktop")
	}
	if err := c.Mouse(rdpsrv.PtrMove, 30, 20); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // read by the gateway before the client leaves
	_ = c.Close()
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
	if !strings.Contains(out.String(), "4.size,1.0,2.64,2.48;") {
		t.Fatalf("recorded %.400q", out.String())
	}
	if !strings.Contains(out.String(), "5.mouse,2.30,2.20,1.0,") {
		t.Fatalf("the pointer is not recorded: %.4000q", out.String())
	}
	if strings.Contains(out.String(), "root-pw") {
		t.Fatal("the password is in the recording")
	}
}

// Scan codes become the keys of the client's layout, released as pressed,
// and the keypad follows Num Lock.
func TestRDPInputKeys(t *testing.T) {
	in := newRDPInput(keymap.ForLocale(0x040c), 800, 600)
	keysOf := func(evs ...rdpsrv.Event) []string {
		var out []string
		for _, e := range evs {
			for _, i := range in.event(e) {
				out = append(out, i.String())
			}
		}
		return out
	}
	key := func(code uint16, ext, release bool) rdpsrv.Event {
		return rdpsrv.Event{Kind: rdpsrv.Key, Code: code, Extended: ext, Release: release}
	}
	got := strings.Join(keysOf(key(0x10, false, false), key(0x2a, false, false), key(0x10, false, true), key(0x2a, false, true)), "")
	// a pressed, Shift, then a released as pressed though Shift is down.
	if want := "3.key,2.97,1.1;3.key,5.65505,1.1;3.key,2.97,1.0;3.key,5.65505,1.0;"; got != want {
		t.Fatalf("got %s", got)
	}
	// AltGr (E0 38) then 0x03: "~" on a French keyboard.
	got = strings.Join(keysOf(key(0x38, true, false), key(0x03, false, false)), "")
	if want := "3.key,5.65027,1.1;3.key,3.126,1.1;"; got != want {
		t.Fatalf("got %s", got)
	}
	in = newRDPInput(keymap.ForLocale(0x0409), 800, 600)
	if got := keysOf(key(0x47, false, false)); got[0] != "3.key,5.65360,1.1;" { // Home without Num Lock
		t.Fatalf("got %v", got)
	}
	keysOf(rdpsrv.Event{Kind: rdpsrv.Sync, Locks: rdpsrv.LockNum})
	if got := keysOf(key(0x48, false, false)); got[0] != "3.key,5.65464,1.1;" { // KP_8
		t.Fatalf("got %v", got)
	}
	// Pause (E1 1D 45) is not Num Lock.
	if got := keysOf(rdpsrv.Event{Kind: rdpsrv.Key, Code: 0x1d, Extended1: true}, key(0x45, false, false)); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	// The wheel is a press and release of a button.
	got = strings.Join(keysOf(rdpsrv.Event{Kind: rdpsrv.Mouse, PointerFlags: rdpsrv.PtrWheel | rdpsrv.PtrWheelNegative | 0x88, X: 5, Y: 6}), "")
	if want := "5.mouse,1.5,1.6,2.16;5.mouse,1.5,1.6,1.0;"; got != want {
		t.Fatalf("got %s", got)
	}
}

// clip is a message of the clipboard channel.
func clip(typ, flags uint16, body []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, typ)
	b = binary.LittleEndian.AppendUint16(b, flags)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(body))) //nolint:gosec // a test message
	return append(b, body...)
}

func utf16z(s string) []byte {
	var b []byte
	for _, v := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, v)
	}
	return append(b, 0, 0)
}

// Through guacd (BASTION_TEST_GUACD_ADDR), text copied on the user's
// computer is pasted on the desktop and text copied on the desktop is
// offered to the user, each reported with its SHA-256 (ADR-0135).
func TestNativeRDPClipboard(t *testing.T) {
	addr := os.Getenv("BASTION_TEST_GUACD_ADDR")
	if addr == "" {
		t.Skip("BASTION_TEST_GUACD_ADDR not set")
	}
	vncCuts = make(chan string, 4)
	t.Cleanup(func() { vncCuts = nil })
	_, opt := withRecorder(t)
	vaddr, _ := vncServer(t, "root-pw")
	gr := grantFor(t, vaddr)
	gr.Mode, gr.Username = "vnc", ""
	gr.Actions = []string{"connect", "upload", "download"}
	raddr, cp := startRDP(t, gr, opt, func(s *Server) {
		s.Guacd = addr
	})
	c, err := rdptest.Dial(raddr, rdptest.Options{User: nativeTicket, Width: 800, Height: 600, Bpp: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	deadline := time.Now().Add(20 * time.Second)
	next := func(typ uint16) []byte {
		t.Helper()
		for {
			u, err := c.Next(time.Until(deadline))
			if err != nil {
				t.Fatalf("waiting for clipboard message %d: %v", typ, err)
			}
			if u.Channel == "cliprdr" && len(u.Data) >= 8 && binary.LittleEndian.Uint16(u.Data) == typ {
				return u.Data[8:]
			}
		}
	}
	next(0x0007) // capabilities
	next(0x0001) // monitor ready
	caps := binary.LittleEndian.AppendUint32([]byte{1, 0, 0, 0, 1, 0, 12, 0}, 2)
	caps = binary.LittleEndian.AppendUint32(caps, 2) // long format names
	send := func(b []byte) {
		t.Helper()
		if err := c.SendChannel("cliprdr", b); err != nil {
			t.Fatal(err)
		}
	}
	send(clip(0x0007, 0, caps))
	send(clip(0x0002, 0, append(binary.LittleEndian.AppendUint32(nil, 13), 0, 0)))
	next(0x0003)
	if req := next(0x0004); binary.LittleEndian.Uint32(req) != 13 {
		t.Fatalf("asked for format %d", binary.LittleEndian.Uint32(req))
	}
	send(clip(0x0005, 1, utf16z("hello desktop")))
	select {
	case got := <-vncCuts:
		if got != "hello desktop" {
			t.Fatalf("desktop got %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing pasted on the desktop")
	}
	// The desktop's answer is offered, then sent when asked for.
	next(0x0002)
	send(clip(0x0003, 1, nil))
	send(clip(0x0004, 0, binary.LittleEndian.AppendUint32(nil, 13)))
	if got := next(0x0005); !bytes.Equal(got, utf16z("from desktop: hello desktop")) {
		t.Fatalf("copied %x", got)
	}
	var ops []string
	for time.Now().Before(deadline) && len(ops) < 2 {
		ops = ops[:0]
		for _, it := range cp.Reported() {
			if it.Path == "clipboard" && it.Outcome == "ok" && len(it.SHA256) == 64 {
				ops = append(ops, it.Operation)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if strings.Join(ops, ",") != "paste,copy" {
		t.Fatalf("reported %v", ops)
	}
}

// Through guacd (BASTION_TEST_GUACD_ADDR) to a real RDP server
// (BASTION_TEST_RDP_ADDR, with BASTION_TEST_RDP_USER and the password
// root-pw), with the exchange drive in BASTION_TEST_DRIVE_DIR, a directory
// guacd shares at the same path: the desktop opens with the drive, and
// files cross it both ways (ADR-0135).
func TestNativeRDPDriveThroughGuacd(t *testing.T) {
	addr, target, drives := os.Getenv("BASTION_TEST_GUACD_ADDR"), os.Getenv("BASTION_TEST_RDP_ADDR"), os.Getenv("BASTION_TEST_DRIVE_DIR")
	if addr == "" || target == "" || drives == "" {
		t.Skip("BASTION_TEST_GUACD_ADDR, BASTION_TEST_RDP_ADDR or BASTION_TEST_DRIVE_DIR not set")
	}
	drivePoll = 200 * time.Millisecond
	t.Cleanup(func() { drivePoll = 3 * time.Second })
	_, opt := withRecorder(t)
	gr := grantFor(t, target)
	gr.ID = uuid.NewString()
	gr.Mode, gr.Username = "rdp", os.Getenv("BASTION_TEST_RDP_USER")
	gr.Actions = []string{"connect", "upload", "download"}
	raddr, cp := startRDP(t, gr, opt, func(s *Server) {
		s.Guacd, s.DriveDir = addr, drives
		s.Log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	})
	c, err := rdptest.Dial(raddr, rdptest.Options{User: nativeTicket, Width: 1024, Height: 768, Bpp: 32, Channels: []string{"cliprdr", "rdpdr"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	clientDir := t.TempDir()
	client := rdpdrtest.New(clientDir, "BASTION", DriveName, func(b []byte) { _ = c.SendChannel("rdpdr", b) })
	if err := os.WriteFile(filepath.Join(clientDir, "from-user.txt"), []byte("to the desktop"), 0o644); err != nil {
		t.Fatal(err)
	}
	sessionDir := filepath.Join(drives, gr.ID)
	deadline := time.Now().Add(60 * time.Second)
	drawn, wrote := false, false
	for {
		u, err := c.Next(time.Until(deadline))
		if err != nil {
			t.Fatalf("drawn %v: %v (%s)", drawn, err, cp.Calls())
		}
		drawn = drawn || len(u.Bitmaps) > 0
		if u.Channel == "rdpdr" {
			_ = client.Receive(u.Data)
		}
		if b, err := os.ReadFile(filepath.Join(sessionDir, "from-user.txt")); err == nil && string(b) == "to the desktop" && !wrote {
			wrote = true
			if err := os.WriteFile(filepath.Join(sessionDir, "from-desktop.txt"), []byte("to the user"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if b, err := os.ReadFile(filepath.Join(clientDir, "from-desktop.txt")); err == nil && string(b) == "to the user" && drawn {
			break
		}
	}
	// The desktop stays open, drawn, with the drive.
	if hold, _ := time.ParseDuration(os.Getenv("BASTION_TEST_RDP_HOLD")); hold > 0 {
		end := time.Now().Add(hold)
		for time.Now().Before(end) {
			u, err := c.Next(time.Until(end))
			if err != nil {
				break
			}
			if u.Channel == "rdpdr" {
				_ = client.Receive(u.Data)
			}
		}
		if r := cp.Calls(); strings.Contains(r, "end") {
			t.Fatalf("desktop ended: %s", r)
		}
	}
}
