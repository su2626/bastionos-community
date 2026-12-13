// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package browser runs the isolated browsers of web sessions (ADR-0125):
// for each session, an X server with a VNC server built in (TigerVNC's
// Xvnc) listening on a Unix socket only, and a Chromium in kiosk mode on
// that display, with a profile of its own deleted at the end, every
// request sent through the session's proxy at the SSH gateway, and driven
// through its DevTools pipe to sign in.
package browser

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/su2626/bastionos/services/web-browser/internal/cdp"
)

// Config is how browsers are run.
type Config struct {
	Chromium string // the Chromium binary
	Xvnc     string // the Xvnc binary
	Dir      string // where sessions keep their files (a tmpfs)
	// MaxSessions bounds the browsers that run at once.
	MaxSessions int
	// Sandbox keeps Chromium's sandbox, which needs user namespaces in the
	// container; without it the container is the boundary.
	Sandbox bool
	// FirstDisplay is the first X display number used.
	FirstDisplay int
}

// Spec is a browser to start.
type Spec struct {
	// URL is the page opened first: the asset's scheme, address, port and
	// path.
	URL string `json:"url"`
	// Proxy is the session's proxy at the gateway, host:port; every request
	// goes there.
	Proxy string `json:"proxy"`
	// SPKI lists the SHA-256 hashes, base64, of the public keys accepted
	// whatever their certificate chain: the asset's pinned certificate.
	SPKI   []string `json:"spki,omitempty"`
	Width  int      `json:"width"`
	Height int      `json:"height"`
	Login  Login    `json:"login"`
}

// Limits of a browser.
const (
	minSize      = 320
	maxSize      = 4096
	startTimeout = 20 * time.Second
	maxSelector  = 512
)

var spkiRE = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

// ErrInvalid means a spec is refused.
var ErrInvalid = errors.New("invalid browser spec")

// ErrBusy means MaxSessions browsers run.
var ErrBusy = errors.New("too many web sessions on this browser service")

// Check validates a spec.
func (sp *Spec) Check() error {
	u, err := url.Parse(sp.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: url", ErrInvalid)
	}
	if h, p, err := net.SplitHostPort(sp.Proxy); err != nil || net.ParseIP(h) == nil || p == "" {
		return fmt.Errorf("%w: proxy must be an IP address and a port", ErrInvalid)
	}
	for _, k := range sp.SPKI {
		if !spkiRE.MatchString(k) {
			return fmt.Errorf("%w: spki", ErrInvalid)
		}
	}
	if sp.Width < minSize || sp.Width > maxSize || sp.Height < minSize || sp.Height > maxSize {
		return fmt.Errorf("%w: size", ErrInvalid)
	}
	switch sp.Login.Mode {
	case "form", "basic", "none":
	default:
		return fmt.Errorf("%w: login mode", ErrInvalid)
	}
	for _, s := range []string{sp.Login.UsernameSelector, sp.Login.PasswordSelector, sp.Login.SubmitSelector} {
		if len(s) > maxSelector || strings.ContainsAny(s, "\x00\n\r") {
			return fmt.Errorf("%w: selector", ErrInvalid)
		}
	}
	return nil
}

// Manager runs the browsers.
type Manager struct {
	cfg Config
	log *slog.Logger

	mu       sync.Mutex
	sessions map[string]*Session
	displays map[int]bool
}

// NewManager returns a manager.
func NewManager(cfg Config, log *slog.Logger) *Manager {
	if cfg.FirstDisplay == 0 {
		cfg.FirstDisplay = 10
	}
	return &Manager{cfg: cfg, log: log, sessions: map[string]*Session{}, displays: map[int]bool{}}
}

// Session is one running browser.
type Session struct {
	ID      string
	display int
	dir     string
	socket  string
	cancel  context.CancelFunc
	xvnc    *exec.Cmd
	chrome  *exec.Cmd
	done    chan struct{}
	stop    sync.Once
	m       *Manager
	// Filled is closed at the first sign-in made.
	Filled chan struct{}
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Len is the number of running browsers.
func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// Get returns a running browser.
func (m *Manager) Get(id string) *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[id]
}

// Start starts a browser for sp. ctx bounds the start only.
func (m *Manager) Start(ctx context.Context, sp Spec) (*Session, error) {
	if err := sp.Check(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if len(m.sessions) >= m.cfg.MaxSessions {
		m.mu.Unlock()
		return nil, ErrBusy
	}
	display := 0
	for d := m.cfg.FirstDisplay; ; d++ {
		// A display left locked (an X server that did not stop) is skipped.
		if _, err := os.Stat(fmt.Sprintf("/tmp/.X%d-lock", d)); !m.displays[d] && err != nil {
			display = d
			break
		}
	}
	m.displays[display] = true
	s := &Session{ID: newID(), display: display, m: m, done: make(chan struct{}), Filled: make(chan struct{})}
	m.sessions[s.ID] = s
	m.mu.Unlock()
	if err := s.start(ctx, sp); err != nil {
		s.Stop()
		return nil, err
	}
	return s, nil
}

func (s *Session) start(ctx context.Context, sp Spec) error {
	cfg, log := s.m.cfg, s.m.log.With("browser", s.ID[:8])
	s.dir = filepath.Join(cfg.Dir, s.ID)
	if err := os.MkdirAll(filepath.Join(s.dir, "home"), 0o700); err != nil {
		return err
	}
	s.socket = filepath.Join(s.dir, "vnc.sock")
	life, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	geometry := fmt.Sprintf("%dx%d", sp.Width, sp.Height)
	// The VNC server answers on its Unix socket only, which the service
	// hands to the gateway over mTLS; X has no TCP listener.
	s.xvnc = exec.CommandContext(life, cfg.Xvnc, ":"+strconv.Itoa(s.display), // #nosec G204 -- configured binary, arguments built here from checked values
		"-geometry", geometry, "-depth", "24",
		"-rfbport", "-1", "-rfbunixpath", s.socket, "-rfbunixmode", "0600",
		"-SecurityTypes", "None", "-nolisten", "tcp", "-AlwaysShared=0", "-NeverShared=1",
		"-AcceptSetDesktopSize=0", "-auth", filepath.Join(s.dir, "Xauthority"))
	s.xvnc.Env = []string{"HOME=" + filepath.Join(s.dir, "home")}
	s.xvnc.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := s.xvnc.Start(); err != nil {
		return fmt.Errorf("xvnc: %w", err)
	}
	if err := waitFor(ctx, s.socket); err != nil {
		return fmt.Errorf("xvnc: %w", err)
	}

	// The DevTools pipe: Chromium reads on its descriptor 3, writes on 4.
	toChrome, chromeIn, err := os.Pipe()
	if err != nil {
		return err
	}
	chromeOut, fromChrome, err := os.Pipe()
	if err != nil {
		_ = toChrome.Close()
		_ = chromeIn.Close()
		return err
	}
	s.chrome = exec.CommandContext(life, cfg.Chromium, chromiumArgs(cfg, sp, filepath.Join(s.dir, "profile"))...) // #nosec G204 -- configured binary, Spec.Check validated the values
	s.chrome.Env = []string{
		"DISPLAY=:" + strconv.Itoa(s.display),
		"HOME=" + filepath.Join(s.dir, "home"),
		"XAUTHORITY=" + filepath.Join(s.dir, "Xauthority"),
		"TZ=UTC",
	}
	s.chrome.ExtraFiles = []*os.File{toChrome, fromChrome}
	s.chrome.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	s.chrome.Cancel = func() error { return syscall.Kill(-s.chrome.Process.Pid, syscall.SIGKILL) }
	if err := s.chrome.Start(); err != nil {
		return fmt.Errorf("chromium: %w", err)
	}
	_ = toChrome.Close()
	_ = fromChrome.Close()
	conn := cdp.New(chromeOut, chromeIn)
	vctx, vcancel := context.WithTimeout(ctx, startTimeout)
	err = conn.Call(vctx, "", "Browser.getVersion", nil, nil)
	vcancel()
	if err != nil {
		return fmt.Errorf("chromium did not answer: %w", err)
	}
	sg := newSigner(conn, sp.URL, sp.Login, log)
	var once sync.Once
	sg.onFilled = func() { once.Do(func() { close(s.Filled) }) }
	go sg.run(life)
	go func() {
		_ = s.chrome.Wait()
		_ = chromeIn.Close()
		_ = chromeOut.Close()
		log.Info("browser ended")
		s.Stop()
	}()
	log.Info("browser started", "display", s.display, "size", geometry, "login", sp.Login.Mode)
	return nil
}

// chromiumArgs are Chromium's flags for sp. The managed policies of the
// image (policies/bastionos.json) add what flags cannot say.
func chromiumArgs(cfg Config, sp Spec, profile string) []string {
	args := []string{
		"--user-data-dir=" + profile,
		"--remote-debugging-pipe",
		"--kiosk",
		"--test-type", // no banner about the flags below
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--disable-default-apps",
		"--disable-extensions",
		"--disable-breakpad",
		"--disable-dev-shm-usage",
		"--disable-gpu",
		"--password-store=basic",
		"--disable-features=Translate,MediaRouter,DialMediaRouteProvider,OptimizationHints,AutofillServerCommunication,PasswordManagerOnboarding",
		"--window-position=0,0",
		fmt.Sprintf("--window-size=%d,%d", sp.Width, sp.Height),
		// Every request, the loopback's included, goes to the session's
		// proxy, which reaches the asset's origin only; no name is resolved
		// in the container.
		"--proxy-server=http://" + sp.Proxy,
		"--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE " + proxyHost(sp.Proxy),
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	}
	if len(sp.SPKI) > 0 {
		args = append(args, "--ignore-certificate-errors-spki-list="+strings.Join(sp.SPKI, ","))
	}
	if !cfg.Sandbox {
		args = append(args, "--no-sandbox")
	}
	// The asset's page is opened once the browser is followed (fill.go).
	return append(args, "about:blank")
}

func proxyHost(hostport string) string {
	h, _, _ := net.SplitHostPort(hostport)
	return h
}

// waitFor waits for a file to appear.
func waitFor(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s did not appear", filepath.Base(path))
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// DialVNC connects to the browser's VNC server.
func (s *Session) DialVNC(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", s.socket)
}

// Done is closed once the browser has stopped.
func (s *Session) Done() <-chan struct{} { return s.done }

// Stop stops the browser and deletes its files.
func (s *Session) Stop() {
	s.stop.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		for _, c := range []*exec.Cmd{s.chrome, s.xvnc} {
			if c != nil && c.Process != nil {
				_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
			}
		}
		if s.xvnc != nil && s.xvnc.Process != nil {
			_, _ = s.xvnc.Process.Wait()
		}
		if s.dir != "" {
			_ = os.RemoveAll(s.dir)
		}
		_ = os.Remove(fmt.Sprintf("/tmp/.X11-unix/X%d", s.display))
		_ = os.Remove(fmt.Sprintf("/tmp/.X%d-lock", s.display))
		s.m.mu.Lock()
		delete(s.m.sessions, s.ID)
		delete(s.m.displays, s.display)
		s.m.mu.Unlock()
		close(s.done)
	})
}

// StopAll stops every browser.
func (m *Manager) StopAll() {
	m.mu.Lock()
	all := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		s.Stop()
	}
}
