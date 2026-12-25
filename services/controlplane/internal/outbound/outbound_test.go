// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package outbound

import (
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The vendor is reached through the proxy only, with the proxy's authority.
func TestTransportThroughProxy(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer target.Close()
	var tunnels atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "example.com:443" || r.Header.Get("Proxy-Authorization") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		tunnels.Add(1)
		up, err := net.Dial("tcp", target.Listener.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
		_, _ = io.Copy(c, up)
		_ = c.Close()
	}))
	defer proxy.Close()
	addr := strings.Replace(proxy.URL, "http://", "http://user:secret@", 1)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw})

	// The certificate of httptest names example.com.
	tr, err := Transport(addr, ca)
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&http.Client{Transport: tr}).Get("https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(b) != "ok" || tunnels.Load() != 1 {
		t.Fatalf("answer %q through %d tunnels", b, tunnels.Load())
	}
	// Without the authority, the certificate is refused.
	if tr, err = Transport(addr, nil); err != nil {
		t.Fatal(err)
	}
	if res, err := (&http.Client{Transport: tr}).Get("https://example.com/"); err == nil {
		_ = res.Body.Close()
		t.Fatal("an unknown authority was accepted")
	}
}

func TestTransportRefuses(t *testing.T) {
	for _, p := range []string{"proxy:3128", "socks5://proxy:1080", "http://", "http://user:secret@proxy:x", "http://proxy/path"} {
		_, err := Transport(p, nil)
		if err == nil {
			t.Errorf("%q accepted", p)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("the error shows the password: %v", err)
		}
	}
	if _, err := Transport("", []byte("not pem")); err == nil {
		t.Error("a file without certificate was accepted")
	}
}
