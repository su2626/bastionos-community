// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package webproxy is the proxy of one web session (ADR-0125): the only
// way out of the isolated browser. It accepts the browser's HTTP proxy
// requests, from the browser service's addresses only, and reaches the
// asset's origin and nothing else, through the gateway's own dialer (the
// asset's route and the target address guard, ADR-0119). CONNECT carries
// HTTPS: the TLS session is the browser's, end to end with the asset.
package webproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits.
const (
	MaxConns      = 64
	headerTimeout = 30 * time.Second
	maxRefusals   = 20 // refusals logged per session
)

// Origin is what the session may reach: one scheme, host and port.
type Origin struct {
	Scheme string // https or http
	Host   string // as the browser writes it: the asset's address
	Port   int
}

func (o Origin) allows(host string, port int) bool {
	host = strings.TrimSuffix(strings.Trim(strings.ToLower(host), "[]"), ".")
	return host == strings.Trim(strings.ToLower(o.Host), "[]") && port == o.Port
}

// Proxy is the proxy of one session.
type Proxy struct {
	Origin Origin
	// Dial connects to the asset.
	Dial func(ctx context.Context) (net.Conn, error)
	// Peers are the addresses connections may come from; empty accepts
	// any (tests).
	Peers []net.IP
	Log   *slog.Logger

	ln       net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	conns    map[net.Conn]bool
	refusals int
	wg       sync.WaitGroup
}

// Listen opens the proxy on ip, on a port of the system's choice, and
// serves it until Close.
func (p *Proxy) Listen(ip string) (string, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		return "", err
	}
	p.ln = ln
	p.conns = map[net.Conn]bool{}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	if p.Log == nil {
		p.Log = slog.New(slog.DiscardHandler)
	}
	p.wg.Add(1)
	go p.serve()
	return ln.Addr().String(), nil
}

// Close stops the proxy and ends its connections.
func (p *Proxy) Close() {
	if p.ln == nil {
		return
	}
	p.cancel()
	_ = p.ln.Close()
	p.mu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *Proxy) peerAllowed(addr net.Addr) bool {
	if len(p.Peers) == 0 {
		return true
	}
	ta, ok := addr.(*net.TCPAddr)
	if !ok {
		return false
	}
	for _, ip := range p.Peers {
		if ip.Equal(ta.IP) {
			return true
		}
	}
	return false
}

func (p *Proxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		if !p.peerAllowed(c.RemoteAddr()) {
			p.refused("connection from an address that is not the browser's", c.RemoteAddr().String())
			_ = c.Close()
			continue
		}
		p.mu.Lock()
		if len(p.conns) >= MaxConns {
			p.mu.Unlock()
			_ = c.Close()
			continue
		}
		p.conns[c] = true
		p.mu.Unlock()
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.handle(c)
			p.mu.Lock()
			delete(p.conns, c)
			p.mu.Unlock()
			_ = c.Close()
		}()
	}
}

func (p *Proxy) refused(what, where string) {
	p.mu.Lock()
	p.refusals++
	n := p.refusals
	p.mu.Unlock()
	if n <= maxRefusals {
		p.Log.Info("web session: request refused", "reason", what, "to", where)
	}
}

func deny(c net.Conn, status int, msg string) {
	_, _ = io.WriteString(c, "HTTP/1.1 "+strconv.Itoa(status)+" "+http.StatusText(status)+
		"\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: "+strconv.Itoa(len(msg))+"\r\n\r\n"+msg)
}

const msgOutside = "BastionOS: this web session reaches its asset only.\n"

func (p *Proxy) handle(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(headerTimeout))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		host, port, ok := splitPort(req.Host, 443)
		if !ok || p.Origin.Scheme != "https" || !p.Origin.allows(host, port) {
			p.refused("outside the asset's origin", req.Host)
			deny(c, http.StatusForbidden, msgOutside)
			return
		}
		t, err := p.Dial(p.ctx)
		if err != nil {
			p.Log.Info("web session: asset unreachable", "error", err.Error())
			deny(c, http.StatusBadGateway, "BastionOS: the asset did not answer.\n")
			return
		}
		defer func() { _ = t.Close() }()
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		pipe(c, br, t)
		return
	}
	// Plain HTTP: an absolute URL of the asset's origin, one request per
	// connection.
	if req.URL == nil || req.URL.Scheme != "http" || p.Origin.Scheme != "http" {
		p.refused("outside the asset's origin", req.Host)
		deny(c, http.StatusForbidden, msgOutside)
		return
	}
	host, port, ok := splitPort(req.URL.Host, 80)
	if !ok || !p.Origin.allows(host, port) {
		p.refused("outside the asset's origin", req.URL.Host)
		deny(c, http.StatusForbidden, msgOutside)
		return
	}
	t, err := p.Dial(p.ctx)
	if err != nil {
		p.Log.Info("web session: asset unreachable", "error", err.Error())
		deny(c, http.StatusBadGateway, "BastionOS: the asset did not answer.\n")
		return
	}
	defer func() { _ = t.Close() }()
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Close = true
	req.RequestURI = ""
	if err := req.Write(t); err != nil {
		return
	}
	_, _ = io.Copy(c, t)
}

// pipe joins the browser (its buffered reader first) and the asset.
func pipe(c net.Conn, br *bufio.Reader, t net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(t, br)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, t)
		done <- struct{}{}
	}()
	// One side ended: so does the other.
	<-done
	_ = c.Close()
	_ = t.Close()
	<-done
}

// splitPort splits host[:port], with def when there is none.
func splitPort(hostport string, def int) (string, int, bool) {
	if hostport == "" {
		return "", 0, false
	}
	h, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		var ae *net.AddrError
		if errors.As(err, &ae) && strings.Contains(ae.Err, "missing port") {
			return hostport, def, true
		}
		return "", 0, false
	}
	n, err := strconv.Atoi(ps)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, false
	}
	return h, n, true
}
