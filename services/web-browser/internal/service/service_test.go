// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// wrapped is a response writer wrapper that, like the metrics one,
// implements Unwrap but not http.Hijacker.
type wrapped struct{ http.ResponseWriter }

func (w wrapped) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// TestUpgradeThroughWrapper: the VNC stream is taken through a wrapped
// writer, answered 101, then carries raw bytes both ways.
func TestUpgradeThroughWrapper(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, ok := http.ResponseWriter(wrapped{w}).(http.Hijacker); ok {
			t.Error("the wrapper must not be a Hijacker")
		}
		c, rw, err := upgrade(wrapped{w})
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer func() { _ = c.Close() }()
		b := make([]byte, 4)
		if _, err := io.ReadFull(rw, b); err != nil {
			t.Errorf("read: %v", err)
			return
		}
		_, _ = c.Write([]byte(strings.ToUpper(string(b))))
	}))
	defer srv.Close()
	c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "GET /v1/sessions/x/vnc HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: "+UpgradeVNC+"\r\n\r\nrfb!")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil) //nolint:bodyclose // an upgrade
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != UpgradeVNC {
		t.Fatalf("got %s %q", resp.Status, resp.Header.Get("Upgrade"))
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(br, b); err != nil || string(b) != "RFB!" {
		t.Fatalf("stream: %q %v", b, err)
	}
}
