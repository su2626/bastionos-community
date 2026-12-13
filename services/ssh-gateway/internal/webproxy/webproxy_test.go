// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package webproxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

// target answers one line on each connection.
func target(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				if req, err := http.ReadRequest(br); err == nil {
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
					_ = req
					return
				}
			}()
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func start(t *testing.T, o Origin, to string, peers []net.IP) string {
	t.Helper()
	p := &Proxy{Origin: o, Peers: peers, Dial: func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", to)
	}}
	addr, err := p.Listen("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return addr
}

func send(t *testing.T, proxy, req string) string {
	t.Helper()
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(io.LimitReader(c, 4096))
	return string(b)
}

func TestConnectToTheOriginOnly(t *testing.T) {
	to, stop := target(t)
	defer stop()
	p := start(t, Origin{Scheme: "https", Host: "pve.lan", Port: 8006}, to, nil)

	// The asset's origin: the tunnel opens and reaches the target.
	c, err := net.Dial("tcp", p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "CONNECT PVE.lan:8006 HTTP/1.1\r\nHost: PVE.lan:8006\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT to the origin: %v %v", resp, err)
	}
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: pve.lan\r\n\r\n")
	if b, _ := io.ReadAll(br); !strings.HasSuffix(string(b), "ok") {
		t.Fatalf("tunnel did not reach the target: %q", b)
	}

	for _, req := range []string{
		"CONNECT pve.lan:22 HTTP/1.1\r\nHost: pve.lan:22\r\n\r\n",                 // another port
		"CONNECT evil.example:8006 HTTP/1.1\r\nHost: evil.example:8006\r\n\r\n",   // another host
		"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n", // metadata
		"GET http://pve.lan:8006/ HTTP/1.1\r\nHost: pve.lan:8006\r\n\r\n",         // plain HTTP to an HTTPS asset
		"GET / HTTP/1.1\r\nHost: pve.lan:8006\r\n\r\n",                            // not a proxy request
		"CONNECT pve.lan:8006.evil HTTP/1.1\r\nHost: pve.lan:8006.evil\r\n\r\n",   // unreadable port
		"CONNECT pve.lan.evil.example:8006 HTTP/1.1\r\nHost: x\r\n\r\n",           // suffix
	} {
		// Refused with 403, or not read at all.
		if got := send(t, p, req); got != "" && !strings.HasPrefix(got, "HTTP/1.1 403") {
			t.Errorf("%q: not refused: %q", strings.SplitN(req, "\r\n", 2)[0], got)
		}
	}
}

func TestPlainHTTPOrigin(t *testing.T) {
	to, stop := target(t)
	defer stop()
	p := start(t, Origin{Scheme: "http", Host: "10.0.0.7", Port: 80}, to, nil)
	if got := send(t, p, "GET http://10.0.0.7/status HTTP/1.1\r\nHost: 10.0.0.7\r\n\r\n"); !strings.HasSuffix(got, "ok") {
		t.Fatalf("plain HTTP to the origin: %q", got)
	}
	if got := send(t, p, "GET http://10.0.0.8/ HTTP/1.1\r\nHost: 10.0.0.8\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 403") {
		t.Fatalf("another host: %q", got)
	}
	if got := send(t, p, "CONNECT 10.0.0.7:80 HTTP/1.1\r\nHost: 10.0.0.7:80\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 403") {
		t.Fatalf("CONNECT to an HTTP asset: %q", got)
	}
}

func TestPeersOnly(t *testing.T) {
	to, stop := target(t)
	defer stop()
	p := start(t, Origin{Scheme: "https", Host: "pve.lan", Port: 443}, to, []net.IP{net.ParseIP("10.9.9.9")})
	if got := send(t, p, "CONNECT pve.lan:443 HTTP/1.1\r\nHost: pve.lan:443\r\n\r\n"); got != "" {
		t.Fatalf("a connection from another address was served: %q", got)
	}
}
