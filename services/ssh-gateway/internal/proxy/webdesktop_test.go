// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestWebURL(t *testing.T) {
	for _, c := range []struct {
		addr   string
		port   int
		scheme string
		path   string
		want   string
	}{
		{"pve.lan", 8006, "https", "", "https://pve.lan:8006/"},
		{"idrac.lan", 443, "https", "/restgui/start.html", "https://idrac.lan/restgui/start.html"},
		{"10.0.0.1", 80, "http", "/", "http://10.0.0.1/"},
		{"fd00::5", 8443, "https", "/ui/", "https://[fd00::5]:8443/ui/"},
	} {
		got, err := webURL(Grant{Address: c.addr, Port: c.port, Web: &WebTarget{Scheme: c.scheme, Path: c.path}})
		if err != nil || got != c.want {
			t.Errorf("webURL(%s %d %s %s) = %q, %v; want %q", c.addr, c.port, c.scheme, c.path, got, err, c.want)
		}
	}
	for _, w := range []*WebTarget{nil, {Scheme: "ftp"}, {Scheme: "https", Path: "relative"}, {Scheme: "https", Path: "/a b"}, {Scheme: "https", Path: "/#x"}} {
		if _, err := webURL(Grant{Address: "pve.lan", Port: 443, Web: w}); err == nil {
			t.Errorf("webURL accepted %+v", w)
		}
	}
}

func TestWebCertificateTrustedOnFirstUse(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	cp := &fakeCP{}
	s := &Server{CP: cp}
	g := Grant{ID: "c1", OrgID: "o1", Address: host, Port: p, Web: &WebTarget{Scheme: "https"}}
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	spki, err := s.checkWebCertificate(context.Background(), g, dial)
	if err != nil || len(spki) != 1 || len(spki[0]) != 44 {
		t.Fatalf("self-signed certificate: %v %v", spki, err)
	}
	want, _ := spkiFingerprint(srv.Certificate())
	if cp.webTrusted != want {
		t.Fatalf("control plane told %q, want %q", cp.webTrusted, want)
	}
	// Same certificate: trusted again.
	if _, err := s.checkWebCertificate(context.Background(), g, dial); err != nil {
		t.Fatalf("same certificate refused: %v", err)
	}
	// Another one: refused with the mismatch.
	cp.webTrusted = strings.Repeat("00:", 31) + "00"
	_, err = s.checkWebCertificate(context.Background(), g, dial)
	if !errors.Is(err, errWebCertificate) {
		t.Fatalf("changed certificate: %v", err)
	}
	if reason, code, _ := webFailure(err); reason != reasonWebCertError || code != "CERTIFICATE_MISMATCH" {
		t.Fatalf("webFailure = %s %s", reason, code)
	}
}

func TestWebDesktopArgs(t *testing.T) {
	g := Grant{Mode: "web", Username: "root@pam", Actions: []string{"connect"}}
	v := desktopArgs(g, "secret", "127.0.0.1", 5000, 1280, 800, 96, rdpProbe{})
	if v["password"] != "" || v["username"] != "" {
		t.Fatalf("the account's credential went to guacd: %v", v)
	}
	if v["disable-copy"] != "true" || v["disable-paste"] != "true" {
		t.Fatalf("clipboard without download or upload: %v", v)
	}
	if guacdProtocol("web") != "vnc" || !isDesktopMode("web") {
		t.Fatal("a web session is drawn by guacd over VNC")
	}
}
