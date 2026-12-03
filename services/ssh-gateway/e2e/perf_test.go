// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"
)

// TestPerformanceBaseline measures what users see on a Compose stack
// with two control planes and two gateways under load (the performance
// baseline of P3, docs/quality/PERFORMANCE-BASELINE.md): sign-ins, many
// interactive sessions typing at once, output throughput through the
// recording gateway, database statements through the database gateway,
// and API reads. It runs only through scripts/perf-baseline.sh; each
// measure is logged with the prefix "measured:".
//
// BASTION_PERF_SESSIONS sets the number of concurrent sessions (40), and
// BASTION_PERF_SECONDS the length of each load phase (20).
func TestPerformanceBaseline(t *testing.T) {
	if os.Getenv("BASTION_E2E_PERF") == "" {
		t.Skip("performance baseline: run scripts/perf-baseline.sh")
	}
	d := newDrill(t)
	sessions, seconds := envInt("BASTION_PERF_SESSIONS", 40), envInt("BASTION_PERF_SECONDS", 20)
	phase := time.Duration(seconds) * time.Second
	users := d.perfUsers(sessions)

	t.Run("api", func(t *testing.T) { d.perfAPI(phase) })
	shells := d.perfSignIns(users)
	t.Run("typing", func(t *testing.T) { d.perfTyping(shells, phase) })
	t.Run("throughput", func(t *testing.T) { d.perfThroughput(users) })
	t.Run("database", func(t *testing.T) { d.perfDatabase(phase) })
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
		return n
	}
	return def
}

// perfUser is a member without a second factor (not an administrator),
// allowed to the drill's asset.
type perfUser struct {
	login, password string
}

func (d *drill) perfUsers(n int) []perfUser {
	d.t.Helper()
	asset := d.login[strings.LastIndex(d.login, "@")+1:]
	var ids []string
	users := make([]perfUser, n)
	suffix := random(d.t, 3)
	for i := range users {
		name := fmt.Sprintf("perf-%s-%02d", suffix, i)
		var u created
		d.c.call(http.MethodPost, d.base+"/members", map[string]string{"username": name, "display_name": "Perf " + name},
			http.StatusCreated, &u)
		pw := "Perf-" + random(d.t, 16)
		d.c.call(http.MethodPut, d.base+"/members/"+u.ID+"/password", map[string]string{"password": pw}, http.StatusNoContent, nil)
		ids = append(ids, u.ID)
		users[i] = perfUser{login: name + "#" + d.e.targetUser + "@" + asset, password: pw}
	}
	var assets struct {
		Items []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"items"`
	}
	d.c.call(http.MethodGet, d.base+"/assets?limit=100", nil, http.StatusOK, &assets)
	i := slices.IndexFunc(assets.Items, func(a struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}) bool {
		return a.Name == asset
	})
	if i < 0 {
		d.t.Fatalf("asset %s not listed", asset)
	}
	d.c.call(http.MethodPost, d.base+"/access-policies", map[string]any{"name": "perf " + suffix, "effect": "allow", "protocols": []string{"ssh"},
		"subjects": map[string]any{"users": ids}, "targets": map[string]any{"assets": []string{assets.Items[i].ID}}},
		http.StatusCreated, nil)
	return users
}

// dialUser signs in as u through the gateway at addr.
func dialUser(addr string, u perfUser) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: u.login,
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			out := make([]string, len(qs))
			for i := range qs {
				out[i] = u.password
			}
			return out, nil
		})},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test of a local stack
		Timeout:         60 * time.Second,
	})
}

// perfShell is an interactive shell whose output wakes a waiting reader
// at once, so that a round trip is timed to the byte, not to a polling
// interval.
type perfShell struct {
	in     io.Writer
	mu     sync.Mutex
	buf    []byte
	wake   chan struct{}
	closed chan struct{}
}

func (s *perfShell) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.buf = append(s.buf, p...)
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return len(p), nil
}

// waitFor waits until what appears times times in the output after from.
func (s *perfShell) waitFor(from int, what string, times int, within time.Duration) bool {
	deadline := time.NewTimer(within)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		n := strings.Count(string(s.buf[min(from, len(s.buf)):]), what)
		s.mu.Unlock()
		if n >= times {
			return true
		}
		select {
		case <-s.wake:
		case <-s.closed:
			return false
		case <-deadline.C:
			return false
		}
	}
}

// echo types a command and reports how long its output took, or false.
func (s *perfShell) echo(word string) (time.Duration, bool) {
	s.mu.Lock()
	from := len(s.buf)
	s.mu.Unlock()
	start := time.Now()
	if _, err := s.in.Write([]byte("echo " + word + "\r")); err != nil {
		return 0, false
	}
	ok := s.waitFor(from, word, 2, 20*time.Second) // echoed, then printed
	return time.Since(start), ok
}

// openShell opens an interactive shell on cl and waits for its prompt.
func openShell(cl *ssh.Client) (*perfShell, error) {
	sess, err := cl.NewSession()
	if err != nil {
		return nil, err
	}
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		return nil, err
	}
	in, err := sess.StdinPipe()
	if err != nil {
		return nil, err
	}
	s := &perfShell{in: in, wake: make(chan struct{}, 1), closed: make(chan struct{})}
	sess.Stdout = s
	if err := sess.Shell(); err != nil {
		return nil, err
	}
	go func() {
		_ = sess.Wait()
		close(s.closed)
	}()
	if !s.waitFor(0, "$ ", 1, 30*time.Second) {
		return nil, errors.New("no prompt")
	}
	return s, nil
}

// perfSignIns signs every user in, alternating between the gateways, and
// opens a shell: the time to the prompt is what a user waits. Sign-ins
// from one address are limited (20 a minute, auth.Config), so they come
// in waves of 15 a minute, the users of a wave at once.
func (d *drill) perfSignIns(users []perfUser) []*perfShell {
	d.t.Helper()
	const wave = 15
	shells := make([]*perfShell, len(users))
	var signIn, prompt []time.Duration
	var mu sync.Mutex
	for from := 0; from < len(users); from += wave {
		started := time.Now()
		var wg sync.WaitGroup
		for i := from; i < min(from+wave, len(users)); i++ {
			wg.Go(func() {
				addr := d.e.gateway
				if i%2 == 1 {
					addr = d.gw2
				}
				start := time.Now()
				cl, err := dialUser(addr, users[i])
				if err != nil {
					d.t.Errorf("sign-in %d: %v", i, err)
					return
				}
				signed := time.Since(start)
				s, err := openShell(cl)
				if err != nil {
					d.t.Errorf("shell %d: %v", i, err)
					_ = cl.Close()
					return
				}
				d.t.Cleanup(func() { _ = cl.Close() })
				mu.Lock()
				shells[i], signIn, prompt = s, append(signIn, signed), append(prompt, time.Since(start))
				mu.Unlock()
			})
		}
		wg.Wait()
		if from+wave < len(users) {
			time.Sleep(time.Until(started.Add(61 * time.Second)))
		}
	}
	d.measured("SSH sign-in (password, policy, target connection) in waves of %d: %s", wave, stats(signIn))
	d.measured("SSH sign-in to shell prompt: %s", stats(prompt))
	return slices.DeleteFunc(shells, func(s *perfShell) bool { return s == nil })
}

// perfTyping has every shell type a short command each second, all at
// once, and measures the time to its output: keystroke latency through
// the gateway with recording and command capture.
func (d *drill) perfTyping(shells []*perfShell, phase time.Duration) {
	d.t.Helper()
	var lat []time.Duration
	var failed int
	var mu sync.Mutex
	var wg sync.WaitGroup
	end := time.Now().Add(phase)
	for i, s := range shells {
		wg.Go(func() {
			for n := 0; time.Now().Before(end); n++ {
				took, ok := s.echo(fmt.Sprintf("k%dx%d", i, n))
				mu.Lock()
				if ok {
					lat = append(lat, took)
				} else {
					failed++
				}
				mu.Unlock()
				time.Sleep(time.Second - min(took, time.Second))
			}
		})
	}
	wg.Wait()
	d.measured("%d sessions typing a command a second for %s: round trip %s, %d without an answer within 20 s",
		len(shells), phase, stats(lat), failed)
	if failed > 0 {
		d.t.Errorf("%d operations failed under load", failed)
	}
}

// perfThroughput reads 64 MiB of output from one session, then from four
// at once: the gateway records every byte.
func (d *drill) perfThroughput(users []perfUser) {
	d.t.Helper()
	const size = 64 << 20
	read := func(u perfUser) (time.Duration, error) {
		cl, err := dialUser(d.e.gateway, u)
		if err != nil {
			return 0, err
		}
		defer func() { _ = cl.Close() }()
		sess, err := cl.NewSession()
		if err != nil {
			return 0, err
		}
		start := time.Now()
		out, err := sess.Output(fmt.Sprintf("head -c %d /dev/urandom", size))
		if err != nil {
			return 0, err
		}
		if len(out) != size {
			return 0, fmt.Errorf("read %d bytes", len(out))
		}
		return time.Since(start), nil
	}
	mbps := func(n int, took time.Duration) float64 { return float64(n*size) / (1 << 20) / took.Seconds() }
	took, err := read(users[0])
	if err != nil {
		d.t.Fatalf("throughput: %v", err)
	}
	d.measured("output of one session (64 MiB, recorded): %.0f MiB/s", mbps(1, took))
	var wg sync.WaitGroup
	start := time.Now()
	errs := make([]error, 4)
	for i := range 4 {
		wg.Go(func() { _, errs[i] = read(users[1+i]) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			d.t.Fatalf("throughput: %v", err)
		}
	}
	d.measured("output of 4 sessions at once (4 x 64 MiB, recorded, one gateway): %.0f MiB/s in all", mbps(4, time.Since(start)))
}

// perfDatabase runs SELECT 1 on 8 connections through each database
// gateway for the phase, then one query of 10,000 rows.
func (d *drill) perfDatabase(phase time.Duration) {
	d.t.Helper()
	dsn := d.database()
	gws := []string{os.Getenv("BASTION_E2E_PG"), os.Getenv("BASTION_E2E_PG2")}
	start := time.Now()
	c := d.pgConnect(dsn(gws[0]))
	d.measured("database sign-in through the gateway (token, TLS, server sign-in): %s", time.Since(start).Round(time.Millisecond))

	// The simple protocol sends every statement as a Query; the extended
	// one prepares SELECT 1 once per connection and executes it again
	// (Bind, Execute). The gateway records each statement and each
	// execution (ADR-0068).
	for _, m := range []struct {
		mode pgx.QueryExecMode
		what string
	}{
		{pgx.QueryExecModeSimpleProtocol, "each statement recorded"},
		{pgx.QueryExecModeCacheStatement, "a prepared statement, each execution recorded"},
	} {
		lat, failed := d.pgLoad(dsn, gws, phase, m.mode)
		d.measured("SELECT 1 on 16 connections (8 per gateway, %s) for %s: %.0f statements/s, %s, %d failed",
			m.what, phase, float64(len(lat))/phase.Seconds(), stats(lat), failed)
		if failed > 0 {
			d.t.Errorf("%d operations failed under load", failed)
		}
	}

	start = time.Now()
	rows, err := c.Query(d.t.Context(), "SELECT g, md5(g::text) FROM generate_series(1, 10000) g")
	if err != nil {
		d.t.Fatal(err)
	}
	n := 0
	for rows.Next() {
		n++
	}
	if rows.Err() != nil || n != 10000 {
		d.t.Fatalf("rows %d: %v", n, rows.Err())
	}
	d.measured("10,000 rows through the gateway: %s", time.Since(start).Round(time.Millisecond))
}

// pgLoad runs SELECT 1 in mode on 8 connections through each gateway for
// the phase.
func (d *drill) pgLoad(dsn func(string) string, gws []string, phase time.Duration, mode pgx.QueryExecMode) ([]time.Duration, int) {
	var lat []time.Duration
	var failed int
	var mu sync.Mutex
	var wg sync.WaitGroup
	end := time.Now().Add(phase)
	for i := range 16 {
		conn := d.pgConnect(dsn(gws[i%2]))
		wg.Go(func() {
			for time.Now().Before(end) {
				start := time.Now()
				var n int
				err := conn.QueryRow(d.t.Context(), "SELECT 1", mode).Scan(&n)
				took := time.Since(start)
				mu.Lock()
				if err == nil {
					lat = append(lat, took)
				} else {
					failed++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return lat, failed
}

// perfAPI reads a page of assets from the console on 8 connections for the
// phase, through the web front end that spreads them on both control
// planes.
func (d *drill) perfAPI(phase time.Duration) {
	d.t.Helper()
	// A full page: the drill's organization starts with one asset.
	var page struct {
		Items []struct{} `json:"items"`
	}
	d.c.call(http.MethodGet, d.base+"/assets?limit=50", nil, http.StatusOK, &page)
	for i := len(page.Items); i < 50; i++ {
		d.c.call(http.MethodPost, d.base+"/assets", map[string]any{"name": fmt.Sprintf("perf-%02d", i), "address": "192.0.2.10",
			"platform": "linux", "protocols": []map[string]any{{"name": "ssh", "port": 22}}}, http.StatusCreated, nil)
	}
	d.c.call(http.MethodGet, d.base+"/assets?limit=50", nil, http.StatusOK, &page)
	if len(page.Items) != 50 {
		d.t.Fatalf("a page of assets holds %d, want 50", len(page.Items))
	}
	var lat []time.Duration
	var failed int
	var mu sync.Mutex
	var wg sync.WaitGroup
	end := time.Now().Add(phase)
	for range 8 {
		wg.Go(func() {
			for time.Now().Before(end) {
				req, _ := http.NewRequestWithContext(d.t.Context(), http.MethodGet, d.c.base+"/api/v1"+d.base+"/assets?limit=50", nil)
				req.Header.Set("Cookie", d.c.cookie)
				start := time.Now()
				resp, err := http.DefaultClient.Do(req)
				took := time.Since(start)
				mu.Lock()
				if err == nil && resp.StatusCode == http.StatusOK {
					lat = append(lat, took)
				} else {
					failed++
				}
				mu.Unlock()
				if err == nil {
					_ = resp.Body.Close()
				}
			}
		})
	}
	wg.Wait()
	d.measured("API, a page of 50 assets on 8 connections for %s: %.0f requests/s, %s, %d failed",
		phase, float64(len(lat))/phase.Seconds(), stats(lat), failed)
	if failed > 0 {
		d.t.Errorf("%d operations failed under load", failed)
	}
}

// stats gives the median, 95th and 99th percentiles and the maximum.
func stats(ds []time.Duration) string {
	if len(ds) == 0 {
		return "no sample"
	}
	s := slices.Clone(ds)
	slices.Sort(s)
	at := func(p float64) time.Duration {
		return s[min(len(s)-1, int(p*float64(len(s))))].Round(100 * time.Microsecond)
	}
	return fmt.Sprintf("n=%d p50=%s p95=%s p99=%s max=%s", len(s), at(0.50), at(0.95), at(0.99), s[len(s)-1].Round(100*time.Microsecond))
}
