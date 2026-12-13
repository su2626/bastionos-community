// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package service wires the browser service of web sessions (ADR-0125).
package service

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/services/web-browser/internal/browser"
)

// Name is the service name used in logs, metrics and /version.
const Name = "web-browser"

// UpgradeVNC is the protocol a VNC stream is upgraded to.
const UpgradeVNC = "bastionos-vnc"

// Configuration:
//   - BASTION_BROWSER_ADDR (":4823"): the mTLS listener the SSH gateway
//     calls, the only peer allowed (spiffe://<domain>/gateway/ssh). It
//     needs BASTION_INTERNAL_TLS_*: without them the service does not
//     start.
//   - BASTION_BROWSER_MAX_SESSIONS (8): browsers running at once; each
//     takes 300 to 500 MB of memory.
//   - BASTION_BROWSER_SANDBOX (false): keep Chromium's sandbox, which
//     needs user namespaces in the container.
//   - BASTION_BROWSER_CHROMIUM, BASTION_BROWSER_XVNC, BASTION_BROWSER_DIR:
//     the binaries and the directory of the sessions' files.

const (
	maxSpec      = 64 << 10
	vncWait      = 30 * time.Second
	startTimeout = 30 * time.Second
)

// Setup wires the service.
func Setup(a *app.App) error {
	cfg := browser.Config{
		Chromium:    a.Config.String("BROWSER_CHROMIUM", "/usr/bin/chromium"),
		Xvnc:        a.Config.String("BROWSER_XVNC", "/usr/bin/Xvnc"),
		Dir:         a.Config.String("BROWSER_DIR", "/tmp/bastionos-browser"),
		MaxSessions: a.Config.Int("BROWSER_MAX_SESSIONS", 8),
		Sandbox:     a.Config.Bool("BROWSER_SANDBOX", false),
	}
	addr := a.Config.String("BROWSER_ADDR", ":4823")
	if cfg.MaxSessions < 1 || cfg.MaxSessions > 64 {
		a.Config.Fail("BASTION_BROWSER_MAX_SESSIONS: 1 to 64")
	}
	src, err := mtls.Setup(a)
	if err != nil {
		return err
	}
	if a.Config.Err() != nil {
		return a.Config.Err()
	}
	if src == nil {
		return errors.New("BASTION_INTERNAL_TLS_CERT_FILE, _KEY_FILE and _CA_FILE are required: the SSH gateway is the only caller, over mTLS")
	}
	m := browser.NewManager(cfg, a.Logger)
	a.OnDrain(func(context.Context) { m.StopAll() })
	h := &handler{m: m, app: a}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sessions", h.start)
	mux.HandleFunc("GET /v1/sessions/{id}/vnc", h.vncStream)
	mux.HandleFunc("DELETE /v1/sessions/{id}", h.stop)
	return mtls.ServeInternal(a, src, addr, mux, mtls.SSHGateway)
}

type handler struct {
	m     *browser.Manager
	app   *app.App
	mu    sync.Mutex
	taken map[string]bool
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *handler) start(w http.ResponseWriter, r *http.Request) {
	var sp browser.Spec
	dec := json.NewDecoder(io.LimitReader(r.Body, maxSpec))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sp); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unreadable spec"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), startTimeout)
	defer cancel()
	s, err := h.m.Start(ctx, sp)
	switch {
	case errors.Is(err, browser.ErrInvalid):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	case errors.Is(err, browser.ErrBusy):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error(), "code": "BUSY"})
		return
	case err != nil:
		h.app.Logger.Error("browser did not start", "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "the browser did not start"})
		return
	}
	// A browser lives for one desktop: stopped if nobody comes for it.
	go func() {
		select {
		case <-s.Done():
		case <-time.After(vncWait):
			h.mu.Lock()
			taken := h.taken[s.ID]
			h.mu.Unlock()
			if !taken {
				h.app.Logger.Warn("browser not connected in time: stopped")
				s.Stop()
			}
		}
	}()
	writeJSON(w, http.StatusCreated, map[string]string{"id": s.ID})
}

func (h *handler) stop(w http.ResponseWriter, r *http.Request) {
	if s := h.m.Get(r.PathValue("id")); s != nil {
		s.Stop()
	}
	w.WriteHeader(http.StatusNoContent)
}

// vnc hands the browser's VNC stream over this connection, once.
func (h *handler) vncStream(w http.ResponseWriter, r *http.Request) {
	s := h.m.Get(r.PathValue("id"))
	if s == nil {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("Upgrade") != UpgradeVNC {
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
		return
	}
	h.mu.Lock()
	if h.taken == nil {
		h.taken = map[string]bool{}
	}
	taken := h.taken[s.ID]
	h.taken[s.ID] = true
	h.mu.Unlock()
	if taken {
		http.Error(w, "already connected", http.StatusConflict)
		return
	}
	defer func() {
		h.mu.Lock()
		delete(h.taken, s.ID)
		h.mu.Unlock()
		s.Stop() // the desktop is over
	}()
	vc, err := s.DialVNC(r.Context())
	if err != nil {
		http.Error(w, "browser display unavailable", http.StatusBadGateway)
		return
	}
	defer func() { _ = vc.Close() }()
	c, rw, err := upgrade(w)
	if err != nil {
		return
	}
	defer func() { _ = c.Close() }()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if n := rw.Reader.Buffered(); n > 0 {
			b, _ := rw.Peek(n)
			_, _ = vc.Write(b)
		}
		_, _ = io.Copy(vc, c)
		if uc, ok := vc.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, vc)
		_ = c.Close()
	}()
	select {
	case <-s.Done():
		_ = c.Close()
		_ = vc.Close()
	case <-func() chan struct{} {
		ch := make(chan struct{})
		go func() { wg.Wait(); close(ch) }()
		return ch
	}():
	}
	wg.Wait()
}

// upgrade takes the connection of an upgrade request and answers 101 on
// it. The writer is wrapped (metrics): the controller finds the
// connection through Unwrap.
func upgrade(w http.ResponseWriter) (net.Conn, *bufio.ReadWriter, error) {
	c, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "no upgrade", http.StatusInternalServerError)
		return nil, nil, err
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+UpgradeVNC+"\r\n\r\n"); err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, rw, nil
}
