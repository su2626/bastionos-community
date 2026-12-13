// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Command webadmin is the web administration interface of the test lab
// of web sessions (ADR-0125), in the manner of a hypervisor's or a
// firewall's: HTTPS with a self-signed certificate, a sign-in page drawn
// by a script after a delay and sent with fetch (as single-page
// interfaces do), and an area behind HTTP basic authentication. It counts
// the sign-ins it accepted and refused at /lab/state, for the lab script.
//
//	LAB_USER, LAB_PASSWORD  the credential accepted (admin / lab-password)
//	LAB_ADDR                the listener (:8443)
//	LAB_TLS=off             plain HTTP
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"sync"
	"time"
)

var (
	user     = env("LAB_USER", "admin")
	password = env("LAB_PASSWORD", "lab-password")

	mu       sync.Mutex
	sessions = map[string]string{}
	state    = map[string]int{"form_ok": 0, "form_refused": 0, "basic_ok": 0, "basic_refused": 0}
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func count(k string) {
	mu.Lock()
	state[k]++
	mu.Unlock()
}

const loginPage = `<!doctype html><html><head><meta charset="utf-8"><title>Lab appliance</title>
<style>body{font-family:sans-serif;background:#1d2733;color:#eee;display:grid;place-items:center;height:100vh;margin:0}
form{background:#2b3a4a;padding:2em;border-radius:6px;display:grid;gap:.8em;min-width:18em}input,button{font-size:1em;padding:.4em}</style></head>
<body><div id="app">Loading…</div><script>
// The form appears after a delay and keeps its values in script state,
// as framework-driven sign-in pages do.
setTimeout(() => {
  const st = {u: '', p: ''};
  document.getElementById('app').innerHTML = '<form id="f"><h2>Lab appliance</h2>' +
    '<label>User name <input id="user" autocomplete="username"></label>' +
    '<label>Password <input id="pass" type="password" autocomplete="current-password"></label>' +
    '<button type="submit">Sign in</button><p id="msg"></p></form>';
  document.getElementById('user').addEventListener('input', e => st.u = e.target.value);
  document.getElementById('pass').addEventListener('input', e => st.p = e.target.value);
  document.getElementById('f').addEventListener('submit', async e => {
    e.preventDefault();
    const r = await fetch('/api/login', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({username: st.u, password: st.p})});
    if (r.ok) location.href = '/'; else document.getElementById('msg').textContent = 'Sign-in refused';
  });
}, 1200);
</script></body></html>`

func signedIn(r *http.Request) string {
	c, err := r.Cookie("lab_session")
	if err != nil {
		return ""
	}
	mu.Lock()
	defer mu.Unlock()
	return sessions[c.Value]
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		u := signedIn(r)
		if u == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body style="font-family:sans-serif;background:#123;color:#eee;padding:2em"><h1>Lab appliance dashboard</h1><p>Signed in as <b>%s</b>.</p><p><a style="color:#9cf" href="/settings">Settings</a></p></body></html>`, u)
	})
	mux.HandleFunc("GET /settings", func(w http.ResponseWriter, r *http.Request) {
		if signedIn(r) == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, `<!doctype html><html><body style="font-family:sans-serif;padding:2em"><h1>Settings</h1><p>Nothing to change in a lab.</p><a href="/">Back</a></body></html>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, loginPage)
	})
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Username, Password string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil || !same(in.Username, user) || !same(in.Password, password) {
			count("form_refused")
			http.Error(w, "refused", http.StatusUnauthorized)
			return
		}
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		id := hex.EncodeToString(b)
		mu.Lock()
		sessions[id] = in.Username
		mu.Unlock()
		count("form_ok")
		http.SetCookie(w, &http.Cookie{Name: "lab_session", Value: id, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /basic/", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || !same(u, user) || !same(p, password) {
			if ok {
				count("basic_refused")
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="Lab appliance"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		count("basic_ok")
		fmt.Fprintf(w, `<!doctype html><html><body style="font-family:sans-serif;padding:2em"><h1>Lab switch</h1><p>Basic authentication accepted for <b>%s</b>.</p></body></html>`, u)
	})
	mux.HandleFunc("GET /lab/state", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(state)
	})
	srv := &http.Server{Addr: env("LAB_ADDR", ":8443"), Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if os.Getenv("LAB_TLS") == "off" {
		log.Printf("lab web interface on http://%s", srv.Addr)
		log.Fatal(srv.ListenAndServe())
	}
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{selfSigned()}}
	log.Printf("lab web interface on https://%s (self-signed)", srv.Addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "lab-web"},
		DNSNames:     []string{"lab-web", "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
