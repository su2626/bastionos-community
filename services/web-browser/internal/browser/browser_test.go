// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package browser

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSpecCheck(t *testing.T) {
	ok := Spec{URL: "https://10.0.0.5:8006/", Proxy: "172.20.0.2:40000", Width: 1280, Height: 800, Login: Login{Mode: "form"},
		SPKI: []string{base64.StdEncoding.EncodeToString(make([]byte, 32))}}
	if err := ok.Check(); err != nil {
		t.Fatalf("valid spec refused: %v", err)
	}
	bad := []func(*Spec){
		func(s *Spec) { s.URL = "file:///etc/passwd" },
		func(s *Spec) { s.URL = "https://user:pw@host/" },
		func(s *Spec) { s.Proxy = "gateway:3128" },
		func(s *Spec) { s.SPKI = []string{"x,--no-sandbox"} },
		func(s *Spec) { s.Width = 100000 },
		func(s *Spec) { s.Login.Mode = "auto" },
		func(s *Spec) { s.Login.SubmitSelector = "a\nb" },
	}
	for i, f := range bad {
		s := ok
		f(&s)
		if s.Check() == nil {
			t.Errorf("case %d: invalid spec accepted", i)
		}
	}
}

func TestSameOrigin(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"https://pve.lan:8006", "https://pve.lan:8006", true},
		{"https://idrac.lan", "https://idrac.lan:443", true},
		{"http://nas.lan", "http://nas.lan:80", true},
		{"https://evil.lan:8006", "https://pve.lan:8006", false},
		{"http://pve.lan:8006", "https://pve.lan:8006", false},
		{"", "https://pve.lan", false},
	} {
		if got := sameOrigin(c.a, c.b); got != c.want {
			t.Errorf("sameOrigin(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestScriptQuotesSelectors(t *testing.T) {
	s := script(selectors{U: `input[name="u"]'});alert(1);//`}, bodyDetect)
	if strings.Contains(s, `'});alert(1)`) && !strings.Contains(s, `"input[name=\"u\"]'});alert(1);//"`) {
		t.Fatalf("selector not JSON-quoted: %s", s)
	}
}

// TestBrowserSignsIn runs a real Chromium and Xvnc (BASTION_TEST_CHROMIUM
// names the binary) against a sign-in page drawn by a script, behind a
// self-signed certificate accepted by its pinned key, through a proxy that
// reaches that origin only.
func TestBrowserSignsIn(t *testing.T) {
	chromium := os.Getenv("BASTION_TEST_CHROMIUM")
	xvnc, _ := exec.LookPath("Xvnc")
	if chromium == "" || xvnc == "" {
		t.Skip("BASTION_TEST_CHROMIUM and Xvnc are needed")
	}
	var ok, refused, basic atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `<!doctype html><body><div id=app></div><script>
setTimeout(() => { const st = {};
document.getElementById('app').innerHTML = '<form id=f><input id=u><input id=p type=password><button>Go</button></form>';
u.oninput = e => st.u = e.target.value; p.oninput = e => st.p = e.target.value;
f.onsubmit = e => { e.preventDefault(); fetch('/api/login', {method: 'POST', body: JSON.stringify(st)}).then(r => { if (r.ok) location.href = '/home'; }); };
}, 500);</script></body>`)
	})
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ U, P string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.U == "admin" && in.P == "s3cret pass" {
			ok.Add(1)
			return
		}
		refused.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("GET /home", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<h1>signed in</h1>") })
	mux.HandleFunc("GET /basic/", func(w http.ResponseWriter, r *http.Request) {
		if u, p, has := r.BasicAuth(); has && u == "admin" && p == "s3cret pass" {
			basic.Add(1)
			_, _ = io.WriteString(w, "<h1>basic ok</h1>")
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="lab"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	cert := srv.Certificate()
	pub, _ := x509.MarshalPKIXPublicKey(cert.PublicKey)
	sum := sha256.Sum256(pub)
	spki := base64.StdEncoding.EncodeToString(sum[:])
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	origin := "https://lab-web.test:" + port

	// The proxy: CONNECT to the origin only, to the test server.
	var outside atomic.Int32
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pl.Close() }()
	go func() {
		for {
			c, err := pl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect || req.Host != "lab-web.test:"+port {
					outside.Add(1)
					_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
					return
				}
				tc, err := net.Dial("tcp", srv.Listener.Addr().String())
				if err != nil {
					return
				}
				defer func() { _ = tc.Close() }()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go func() { _, _ = io.Copy(tc, br) }()
				_, _ = io.Copy(c, tc)
			}()
		}
	}()

	m := NewManager(Config{Chromium: chromium, Xvnc: xvnc, Dir: t.TempDir(), MaxSessions: 2, FirstDisplay: 40}, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer m.StopAll()
	run := func(path, mode string, count *atomic.Int32) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		s, err := m.Start(ctx, Spec{URL: origin + path, Proxy: pl.Addr().String(), SPKI: []string{spki}, Width: 1024, Height: 768,
			Login: Login{Mode: mode, Username: "admin", Password: "s3cret pass"}})
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		defer s.Stop()
		vc, err := s.DialVNC(ctx)
		if err != nil {
			t.Fatalf("vnc: %v", err)
		}
		hello := make([]byte, 12)
		if _, err := io.ReadFull(vc, hello); err != nil || !strings.HasPrefix(string(hello), "RFB ") {
			t.Fatalf("no VNC server: %q %v", hello, err)
		}
		_ = vc.Close()
		for count.Load() == 0 {
			select {
			case <-ctx.Done():
				t.Fatalf("%s: no sign-in (refused %d)", mode, refused.Load())
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	run("/login", "form", &ok)
	if refused.Load() != 0 {
		t.Errorf("sign-ins refused: %d", refused.Load())
	}
	run("/basic/", "basic", &basic)
}
