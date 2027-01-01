// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/su2626/bastionos/libs/go/platform/recording"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/guac"
)

// fakeGuacd speaks guacd's side of the Guacamole protocol for one
// connection: the handshake, then a few instructions to the browser, and
// it reaches the target through the forward it is given.
type fakeGuacd struct {
	addr     string
	mu       sync.Mutex
	selected string
	values   map[string]string
	got      []guac.Instruction // from the gateway, after the handshake
	target   string             // what the target sent through the forward
	closing  atomic.Bool        // close once everything is sent
}

var fakeArgs = []string{"VERSION_1_5_0", "hostname", "port", "username", "password", "domain", "security", "ignore-cert",
	"cert-tofu", "cert-fingerprints",
	"disable-copy", "disable-paste", "enable-sftp", "enable-drive", "reverse-connect", "recording-path", "initial-program"}

func startGuacd(t *testing.T, toBrowser string) *fakeGuacd {
	t.Helper()
	return startGuacdArgs(t, toBrowser, fakeArgs)
}

// startGuacdArgs is startGuacd for a guacd that asks for args.
func startGuacdArgs(t *testing.T, toBrowser string, fakeArgs []string) *fakeGuacd {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeGuacd{addr: ln.Addr().String(), values: map[string]string{}}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := guac.NewReader(c, guacdLimits)
		in, _, err := r.Read()
		if err != nil || in.Opcode != "select" || len(in.Args) != 1 {
			return
		}
		f.mu.Lock()
		f.selected = in.Args[0]
		f.mu.Unlock()
		_, _ = io.WriteString(c, guac.New("args", fakeArgs...).String())
		for {
			in, _, err := r.Read()
			if err != nil {
				return
			}
			if in.Opcode == "connect" {
				f.mu.Lock()
				for i, name := range fakeArgs {
					if i < len(in.Args) {
						f.values[name] = in.Args[i]
					}
				}
				host, port := f.values["hostname"], f.values["port"]
				f.mu.Unlock()
				tc, err := net.Dial("tcp", net.JoinHostPort(host, port))
				if err != nil {
					return
				}
				_, _ = tc.Write([]byte("hello target"))
				buf := make([]byte, 64)
				n, _ := io.ReadAtLeast(tc, buf, 3)
				f.mu.Lock()
				f.target = string(buf[:n])
				f.mu.Unlock()
				defer func() { _ = tc.Close() }()
				break
			}
		}
		_, _ = io.WriteString(c, guac.New("ready", "$fake").String()+toBrowser)
		if f.closing.Load() {
			return
		}
		for {
			in, _, err := r.Read()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.got = append(f.got, in)
			f.mu.Unlock()
			if in.Opcode == "disconnect" {
				return
			}
		}
	}()
	return f
}

func (f *fakeGuacd) received() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var b strings.Builder
	for _, in := range f.got {
		in.AppendTo(&b)
	}
	return b.String()
}

func (f *fakeGuacd) waitReceived(t *testing.T, s string) {
	t.Helper()
	for range 500 {
		if strings.Contains(f.received(), s) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("guacd did not receive %q: %q", s, f.received())
}

// desktopTarget accepts one connection, answers its first bytes with
// "RFB", and keeps what it read.
func desktopTarget(t *testing.T) (string, func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var got string
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		mu.Lock()
		got = string(buf[:n])
		mu.Unlock()
		_, _ = c.Write([]byte("RFB"))
		_, _ = io.Copy(io.Discard, c)
	}()
	return ln.Addr().String(), func() string {
		mu.Lock()
		defer mu.Unlock()
		return got
	}
}

func (c *webClient) guac(s string) {
	c.t.Helper()
	if err := c.ws.Write(context.Background(), websocket.MessageBinary, []byte(s)); err != nil {
		c.t.Fatal(err)
	}
}

const fromGuacd = "4.size,1.0,4.1024,3.768;" +
	"9.clipboard,1.1,10.text/plain;4.blob,1.1,4.aGk=;3.end,1.1;" +
	"4.file,1.2,10.text/plain,5.a.txt;4.blob,1.2,4.aGk=;3.end,1.2;" +
	"4.sync,3.123;"

func TestDesktop(t *testing.T) {
	env, opt := withRecorder(t)
	taddr, targetGot := desktopTarget(t)
	gr := grantFor(t, taddr)
	gr.Mode, gr.Username = "vnc", "viewer"
	gd := startGuacd(t, fromGuacd)
	url, cp := startWeb(t, gr, opt, func(s *Server) { s.Guacd = gd.addr })
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok", Width: 1024, Height: 768, DPI: 120})
	var shown strings.Builder
	m := c.next(&shown)
	if m.Type != "ready" || m.Mode != "vnc" || m.Asset != "web-01" || m.Connection != "c1" || m.Recorded == nil || !*m.Recorded {
		t.Fatalf("ready: %+v", m)
	}
	gd.mu.Lock()
	sel, v, tgt := gd.selected, gd.values, gd.target
	gd.mu.Unlock()
	if sel != "vnc" || v["VERSION_1_5_0"] != "VERSION_1_5_0" || v["hostname"] != "127.0.0.1" || v["port"] == strconv.Itoa(gr.Port) ||
		v["password"] != "root-pw" || v["username"] != "viewer" || v["disable-copy"] != "true" || v["disable-paste"] != "true" ||
		v["enable-sftp"] != "false" || v["reverse-connect"] != "false" || v["recording-path"] != "" || v["initial-program"] != "" ||
		v["enable-drive"] != "" {
		t.Fatalf("select %q, connect %v", sel, v)
	}
	// guacd reached the target, and only it, through the forward.
	if tgt != "RFB" || targetGot() != "hello target" {
		t.Fatalf("target %q, sent %q", tgt, targetGot())
	}
	c.waitShown(&shown, "4.sync,3.123;")
	if got := shown.String(); got != "4.size,1.0,4.1024,3.768;4.sync,3.123;" {
		t.Fatalf("shown %q", got)
	}
	// What guacd held back was refused to it.
	gd.waitReceived(t, "3.ack,1.1,20.refused by BastionOS,3.771;3.ack,1.2,20.refused by BastionOS,3.771;")

	// Input, sizes and acknowledgements pass; the clipboard (no upload),
	// files, arguments and the rest are held back.
	c.guac("5.mouse,2.10,2.20,1.1;3.key,5.65307,1.1;" +
		"9.clipboard,1.5,10.text/plain;4.blob,1.5,4.eA==;3.end,1.5;" +
		"4.argv,1.6,10.text/plain,8.hostname;4.file,1.7,10.text/plain,1.x;3.put,1.0,1.8,1.x,1.y;" +
		"4.size,4.1280,3.720;4.size,1.1,1.1;3.ack,1.9,2.OK,1.0;4.sync,3.123;")
	gd.waitReceived(t, "4.sync,3.123;")
	if got, want := gd.received(), "3.ack,1.1,20.refused by BastionOS,3.771;3.ack,1.2,20.refused by BastionOS,3.771;"+
		"5.mouse,2.10,2.20,1.1;3.key,5.65307,1.1;4.size,4.1280,3.720;3.ack,1.9,2.OK,1.0;4.sync,3.123;"; got != want {
		t.Fatalf("guacd received\n got %q\nwant %q", got, want)
	}
	// Unreadable instructions end the desktop.
	c.guac("4.mouse,1")
	if r := waitEnd(t, cp); r != "client_protocol_error" {
		t.Fatalf("end reason %q", r)
	}
	gd.waitReceived(t, "10.disconnect;")
	if got, want := cp.Calls(), "terminal,start,end:client_protocol_error"; got != want {
		t.Fatalf("calls\n got %s\nwant %s", got, want)
	}
	recs := waitRecordings(t, cp, 1)
	h, events := env.replay(t, gr, recs[0])
	if h.Kind != recording.KindGuacamole || h.Width != 1024 || h.Height != 768 || h.Command != "vnc" {
		t.Fatalf("header %+v", h)
	}
	var out strings.Builder
	for _, e := range events {
		if e[1] == "o" {
			out.WriteString(e[2].(string))
		}
	}
	// The pointer the browser moved is recorded, and shown at once; keys
	// are not.
	if !regexp.MustCompile(`^4\.size,1\.0,4\.1024,3\.768;4\.sync,3\.123;5\.mouse,2\.10,2\.20,1\.1,\d+\.\d+;4\.sync,\d+\.\d+,1\.1;$`).MatchString(out.String()) {
		t.Fatalf("recorded %q", out.String())
	}
}

// The clipboard goes to the desktop with upload, and comes back with
// download.
func TestDesktopClipboard(t *testing.T) {
	taddr, fingerprint, _ := rdpTarget(t, rdpProtocolHybrid)
	gr := grantFor(t, taddr)
	gr.Mode, gr.Username = "rdp", `CORP\alice`
	gr.Actions = []string{"connect", "download", "upload"}
	gd := startGuacd(t, fromGuacd)
	url, cp := startWeb(t, gr, func(s *Server) { s.Guacd = gd.addr })
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	var shown strings.Builder
	if m := c.next(&shown); m.Type != "ready" || m.Recorded == nil || *m.Recorded {
		t.Fatalf("ready: %+v", m)
	}
	gd.mu.Lock()
	v := gd.values
	gd.mu.Unlock()
	if v["username"] != "alice" || v["domain"] != "CORP" || v["disable-copy"] != "false" || v["disable-paste"] != "false" ||
		v["security"] != "nla" || v["ignore-cert"] != "false" || v["cert-tofu"] != "false" ||
		v["cert-fingerprints"] != "sha256:"+fingerprint || v["enable-drive"] != "false" {
		t.Fatalf("connect %v", v)
	}
	if !strings.HasPrefix(cp.Calls(), "terminal,rdp-certificate,start") {
		t.Fatalf("calls %s", cp.Calls())
	}
	c.waitShown(&shown, "4.sync,3.123;")
	if got := shown.String(); got != "4.size,1.0,4.1024,3.768;9.clipboard,1.1,10.text/plain;4.blob,1.1,4.aGk=;3.end,1.1;4.sync,3.123;" {
		t.Fatalf("shown %q", got)
	}
	c.guac("9.clipboard,1.5,10.text/plain;4.blob,1.5,4.eA==;3.end,1.5;4.blob,1.5,4.eA==;4.sync,1.1;")
	gd.waitReceived(t, "4.sync,1.1;")
	if got, want := gd.received(), "3.ack,1.2,20.refused by BastionOS,3.771;"+
		"9.clipboard,1.5,10.text/plain;4.blob,1.5,4.eA==;3.end,1.5;4.sync,1.1;"; got != want {
		t.Fatalf("guacd received\n got %q\nwant %q", got, want)
	}
	_ = c.ws.Close(websocket.StatusNormalClosure, "")
	if r := waitEnd(t, cp); r != "client_disconnected" {
		t.Fatalf("end reason %q", r)
	}
}

// Without guacd, or without connect, no desktop opens.
func TestDesktopRefused(t *testing.T) {
	taddr, _ := desktopTarget(t)
	gr := grantFor(t, taddr)
	gr.Mode = "rdp"
	url, cp := startWeb(t, gr)
	c, err := dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	var shown strings.Builder
	if m := c.next(&shown); m.Type != "error" || m.Code != "UNAVAILABLE" || m.Message != msgNoDesktops {
		t.Fatalf("message: %+v", m)
	}
	if r := waitEnd(t, cp); r != "failed:desktops_unavailable" {
		t.Fatalf("end reason %q", r)
	}

	gr.Actions = []string{"download", "upload"}
	gd := startGuacd(t, "")
	url, cp = startWeb(t, gr, func(s *Server) { s.Guacd = gd.addr })
	c, err = dialWeb(t, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
	if m := c.next(&shown); m.Type != "error" || m.Code != "ACCESS_DENIED" {
		t.Fatalf("message: %+v", m)
	}
	if r := waitEnd(t, cp); r != "failed:shell_not_allowed" {
		t.Fatalf("end reason %q", r)
	}
}

// rdpTarget is an RDP server enough for the gateway's probe: it answers
// the X.224 negotiation with selected (0: standard RDP security) and
// completes a TLS handshake with a certificate of its own. A connection
// that does not start with TPKT is the fake guacd's, through the forward:
// it is answered "RFB". It returns the certificate's fingerprint.
func rdpTarget(t *testing.T, selected uint32) (addr, fingerprint string, guacdSent func() string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "WIN-DESKTOP"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var got string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 64)
				n, _ := c.Read(buf)
				if n >= 2 && buf[0] == 0x03 && buf[1] == 0x00 {
					cc := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0, rdpNegRsp, 0, 0x08, 0, 0, 0, 0, 0}
					binary.LittleEndian.PutUint32(cc[15:], selected)
					_, _ = c.Write(cc)
					tc := tls.Server(c, cfg)
					_ = tc.Handshake()
					_, _ = io.Copy(io.Discard, tc)
					return
				}
				mu.Lock()
				got = string(buf[:n])
				mu.Unlock()
				_, _ = c.Write([]byte("RFB"))
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String(), certFingerprint(der), func() string {
		mu.Lock()
		defer mu.Unlock()
		return got
	}
}

// An RDP desktop opens only with the certificate trusted, over TLS, and
// through a guacd that checks it.
func TestDesktopRDPCertificate(t *testing.T) {
	open := func(t *testing.T, gr Grant, gd *fakeGuacd, trusted string) (webMessage, *fakeCP) {
		t.Helper()
		url, cp := startWeb(t, gr, func(s *Server) { s.Guacd = gd.addr })
		cp.rdpTrusted = trusted
		c, err := dialWeb(t, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.send(webMessage{Type: "start", Ticket: "ticket-ok"})
		var shown strings.Builder
		return c.next(&shown), cp
	}
	t.Run("trusted on first use, then required", func(t *testing.T) {
		taddr, fingerprint, sent := rdpTarget(t, rdpProtocolSSL)
		gr := grantFor(t, taddr)
		gr.Mode = "rdp"
		gd := startGuacd(t, "")
		m, cp := open(t, gr, gd, "")
		if m.Type != "ready" {
			t.Fatalf("message: %+v", m)
		}
		gd.mu.Lock()
		v := gd.values
		gd.mu.Unlock()
		if v["security"] != "tls" || v["cert-fingerprints"] != "sha256:"+fingerprint || cp.rdpTrusted != fingerprint || sent() != "hello target" {
			t.Fatalf("connect %v, trusted %q, sent %q", v, cp.rdpTrusted, sent())
		}
	})
	t.Run("another certificate", func(t *testing.T) {
		taddr, _, sent := rdpTarget(t, rdpProtocolHybridEx)
		gr := grantFor(t, taddr)
		gr.Mode = "rdp"
		other := certFingerprint([]byte("another certificate"))
		m, cp := open(t, gr, startGuacd(t, ""), other)
		if m.Type != "error" || m.Code != "CERTIFICATE_MISMATCH" || m.Message != msgRDPCertificate {
			t.Fatalf("message: %+v", m)
		}
		if r := waitEnd(t, cp); r != "failed:rdp_certificate_mismatch" {
			t.Fatalf("end reason %q", r)
		}
		if cp.rdpTrusted != other || sent() != "" || strings.Contains(cp.Calls(), "start") {
			t.Fatalf("trusted %q, sent %q, calls %s", cp.rdpTrusted, sent(), cp.Calls())
		}
	})
	t.Run("standard RDP security only", func(t *testing.T) {
		taddr, _, sent := rdpTarget(t, 0)
		gr := grantFor(t, taddr)
		gr.Mode = "rdp"
		m, cp := open(t, gr, startGuacd(t, ""), "")
		if m.Type != "error" || m.Code != "TARGET_UNAVAILABLE" || m.Message != msgRDPNoTLS {
			t.Fatalf("message: %+v", m)
		}
		if r := waitEnd(t, cp); r != "failed:rdp_tls_unavailable" {
			t.Fatalf("end reason %q", r)
		}
		if cp.rdpTrusted != "" || sent() != "" {
			t.Fatalf("trusted %q, sent %q", cp.rdpTrusted, sent())
		}
	})
	t.Run("through a jump host", func(t *testing.T) {
		// The jump host's credential is single-use: the probe and the
		// desktop share one unwrap.
		taddr, fingerprint, sent := rdpTarget(t, rdpProtocolHybrid)
		var opened atomic.Int32
		gr := jumpGrant(t, taddr, jumpServer(t, signer(t), &opened))
		gr.Mode = "rdp"
		gd := startGuacd(t, "")
		m, cp := open(t, gr, gd, "")
		if m.Type != "ready" {
			t.Fatalf("message: %+v", m)
		}
		if cp.rdpTrusted != fingerprint || sent() != "hello target" || opened.Load() != 2 {
			t.Fatalf("trusted %q, sent %q, channels %d", cp.rdpTrusted, sent(), opened.Load())
		}
	})
	t.Run("a guacd that cannot check certificates", func(t *testing.T) {
		taddr, _, sent := rdpTarget(t, rdpProtocolHybrid)
		gr := grantFor(t, taddr)
		gr.Mode = "rdp"
		old := slices.DeleteFunc(slices.Clone(fakeArgs), func(a string) bool { return strings.HasPrefix(a, "cert-") })
		m, cp := open(t, gr, startGuacdArgs(t, "", old), "")
		if m.Type != "error" || m.Code != "TARGET_UNAVAILABLE" {
			t.Fatalf("message: %+v", m)
		}
		if r := waitEnd(t, cp); r != "failed:target_unavailable" {
			t.Fatalf("end reason %q", r)
		}
		if sent() != "" {
			t.Fatalf("guacd reached the target: %q", sent())
		}
	})
}

func TestProbeRDP(t *testing.T) {
	if got := certFingerprint(nil); got != "e3:b0:c4:42:98:fc:1c:14:9a:fb:f4:c8:99:6f:b9:24:27:ae:41:e4:64:9b:93:4c:a4:95:99:1b:78:52:b8:55" {
		t.Fatalf("fingerprint %q", got)
	}
	// A server that never answers, on a connection without deadlines (a
	// channel through a jump host): the probe gives up and closes it.
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	start := time.Now()
	if _, err := probeRDP(context.Background(), noDeadline{a}, 200*time.Millisecond); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("silent server: %v after %s", err, time.Since(start))
	}
	// Answers of servers that cannot give a certificate, and of what is
	// not an RDP server.
	for name, tc := range map[string]struct {
		answer []byte
		noTLS  bool
	}{
		"no negotiation": {answer: []byte{0x03, 0, 0, 0x0b, 0x06, 0xd0, 0, 0, 0x12, 0x34, 0}, noTLS: true},
		"failure":        {answer: []byte{0x03, 0, 0, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0, rdpNegFailure, 0, 0x08, 0, 0x02, 0, 0, 0}, noTLS: true},
		"not RDP":        {answer: []byte("SSH-2.0-OpenSSH_9.9\r\n")},
		"too long":       {answer: []byte{0x03, 0, 0xff, 0xff}},
		"not a confirm":  {answer: []byte{0x03, 0, 0, 0x0b, 0x06, 0xe0, 0, 0, 0, 0, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := net.Pipe()
			defer func() { _ = a.Close() }()
			go func() {
				buf := make([]byte, 19)
				_, _ = io.ReadFull(b, buf)
				_, _ = b.Write(tc.answer)
				_ = b.Close()
			}()
			_, err := probeRDP(context.Background(), a, 2*time.Second)
			if err == nil || errors.Is(err, errRDPNoTLS) != tc.noTLS {
				t.Fatalf("err %v", err)
			}
		})
	}
}

// noDeadline is a connection whose deadlines are unsupported, as an SSH
// channel's are.
type noDeadline struct{ net.Conn }

func (noDeadline) SetDeadline(time.Time) error      { return errors.New("deadline not supported") }
func (noDeadline) SetReadDeadline(time.Time) error  { return errors.New("deadline not supported") }
func (noDeadline) SetWriteDeadline(time.Time) error { return errors.New("deadline not supported") }
