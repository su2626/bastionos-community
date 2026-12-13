// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// BrowserClient calls the browser service of web sessions (ADR-0125) over
// internal mTLS: it starts a browser, takes its VNC stream, stops it.
type BrowserClient struct {
	// Addr is the service's host:port.
	Addr string
	// TLS authenticates the gateway and accepts the browser service only.
	TLS  *tls.Config
	HTTP *http.Client
}

// browserSpec is what the browser service starts (its browser.Spec).
type browserSpec struct {
	URL    string       `json:"url"`
	Proxy  string       `json:"proxy"`
	SPKI   []string     `json:"spki,omitempty"`
	Width  int          `json:"width"`
	Height int          `json:"height"`
	Login  browserLogin `json:"login"`
}

type browserLogin struct {
	Mode             string `json:"mode"`
	Username         string `json:"username,omitempty"`
	Password         string `json:"password,omitempty"`
	UsernameSelector string `json:"username_selector,omitempty"`
	PasswordSelector string `json:"password_selector,omitempty"`
	SubmitSelector   string `json:"submit_selector,omitempty"`
}

// errBrowserBusy: the browser service runs as many browsers as it may.
var errBrowserBusy = errors.New("the browser service is busy")

// browserRoute is one instance of the browser service, the one a session
// uses from start to end: its address (an IP, so that every call of the
// session reaches the same instance), the gateway's own address toward it,
// on which the session's proxy listens, and the instance's address, the
// only one the proxy accepts. Addr must resolve to the instances
// themselves (a Kubernetes headless Service, not a virtual IP): the
// browser's connections to the proxy come from the instance's address.
type browserRoute struct {
	addr   string
	local  net.IP
	remote net.IP
}

// Route picks the instance of the browser service a session uses.
func (b *BrowserClient) Route(ctx context.Context) (browserRoute, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", b.Addr)
	if err != nil {
		return browserRoute{}, err
	}
	defer func() { _ = c.Close() }()
	la, _ := c.LocalAddr().(*net.TCPAddr)
	ra, _ := c.RemoteAddr().(*net.TCPAddr)
	if la == nil || ra == nil {
		return browserRoute{}, errors.New("browser service: not a TCP address")
	}
	return browserRoute{addr: net.JoinHostPort(ra.IP.String(), strconv.Itoa(ra.Port)), local: la.IP, remote: ra.IP}, nil
}

func (r browserRoute) url(path string) string { return "https://" + r.addr + path }

// Start starts a browser and returns its ID.
func (b *BrowserClient) Start(ctx context.Context, r browserRoute, sp browserSpec) (string, error) {
	body, err := json.Marshal(sp)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url("/v1/sessions"), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		ID    string `json:"id"`
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out)
	switch {
	case resp.StatusCode == http.StatusServiceUnavailable:
		return "", errBrowserBusy
	case resp.StatusCode != http.StatusCreated || out.ID == "":
		return "", fmt.Errorf("browser service: %s: %s", resp.Status, out.Error)
	}
	return out.ID, nil
}

// Stop stops a browser; one already gone is no error.
func (b *BrowserClient) Stop(r browserRoute, id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, r.url("/v1/sessions/"+id), nil)
	if err != nil {
		return
	}
	if resp, err := b.HTTP.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

// bufferedConn is a connection whose first bytes were read ahead.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// VNC returns the VNC stream of a browser, over its own mTLS connection.
func (b *BrowserClient) VNC(ctx context.Context, r browserRoute, id string) (net.Conn, error) {
	d := tls.Dialer{Config: b.TLS.Clone()}
	c, err := d.DialContext(ctx, "tcp", r.addr)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	req := "GET /v1/sessions/" + id + "/vnc HTTP/1.1\r\nHost: web-browser\r\nConnection: Upgrade\r\nUpgrade: bastionos-vnc\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		_ = c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil) //nolint:bodyclose // an upgrade: the body is the stream, closed with the connection
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = c.Close()
		return nil, fmt.Errorf("browser service: VNC stream refused: %s", resp.Status)
	}
	_ = c.SetDeadline(time.Time{})
	return &bufferedConn{Conn: c, r: br}, nil
}
