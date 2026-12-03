// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pkg/sftp"
)

// Audit drills (ADR-0097): on the single-node Compose stack, each
// container of the stack is stopped in turn while a user acts: a new SSH
// sign-in that runs a command, a command typed in a terminal opened
// before, SFTP uploads and removals in a channel opened before, PostgreSQL
// statements in a session opened before and in a new one, and an
// administrative change in the console. Once the container is back, every
// action that took effect on a target (read on the target itself) or in
// the inventory must have its audit event, and the organization's chain
// must not read as broken. An action refused is fine (fail closed); an
// action done without its event fails the drill. It runs only through
// scripts/audit-drills.sh; each outcome is logged with the prefix
// "measured:".

// auditDrill is the set-up shared by the audit drills.
type auditDrill struct {
	*drill
	target   string // the SSH target's Compose service
	pgTarget string // the PostgreSQL target's Compose service
	dsn      func(addr string) string
	pgAddr   string
	sysOrg   string // the system organization's path
	loki     string // Loki's address on the host, "" without it
	dest     string // the Loki destination's ID
}

func TestAuditDrills(t *testing.T) {
	d := newDrill(t)
	if os.Getenv("BASTION_E2E_AUDIT_DRILLS") == "" {
		t.Skip("audit drills: run scripts/audit-drills.sh")
	}
	a := &auditDrill{drill: d, target: "ssh-target", pgTarget: "pg-target", pgAddr: os.Getenv("BASTION_E2E_PG"),
		loki: os.Getenv("BASTION_E2E_LOKI")}
	a.setUp()
	for _, c := range []struct{ name, service string }{
		{"PostgreSQL (the bastion's database)", "postgres"},
		{"control plane", "controlplane"},
		{"OpenBao", "openbao"},
		{"object storage (recordings)", "seaweedfs"},
		{"NATS", "nats"},
		{"Valkey", "valkey"},
		{"SSH gateway", "ssh-gateway"},
		{"guacd (remote desktops)", "guacd"},
		{"database gateway", "db-gateway"},
		{"web console", "web"},
		{"audit retention job", "audit-retention"},
		{"recording retention job", "recording-retention"},
		{"Loki (audit export destination)", "loki"},
	} {
		if c.service == "loki" && a.loki == "" {
			continue
		}
		t.Run(c.name, func(t *testing.T) { a.stopped(t, c.service) })
	}
	// Once everything is back, the chains verify: ok once the next
	// checkpoint signs the events of the drills.
	a.integrity(true)
}

func (a *auditDrill) setUp() {
	t := a.t
	t.Helper()
	// SFTP needs download and upload.
	var assets struct {
		Items []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"items"`
	}
	a.c.call(http.MethodGet, a.base+"/assets?q="+url.QueryEscape(a.asset), nil, http.StatusOK, &assets)
	asset := ""
	for _, x := range assets.Items {
		if x.Name == a.asset {
			asset = x.ID
		}
	}
	if asset == "" {
		t.Fatalf("asset %s not listed: %+v", a.asset, assets.Items)
	}
	a.c.call(http.MethodPost, a.base+"/access-policies", map[string]any{"name": "drill files " + a.suffix, "effect": "allow",
		"protocols": []string{"ssh"}, "actions": []string{"connect", "download", "upload"},
		"subjects": map[string]any{"users": []string{a.userID}}, "targets": map[string]any{"assets": []string{asset}}},
		http.StatusCreated, nil)
	a.dsn = a.database()
	pg := a.pgConnect(a.dsn(a.pgAddr))
	if _, err := pg.Exec(t.Context(), "CREATE TABLE IF NOT EXISTS drill (m text)"); err != nil {
		t.Fatal(err)
	}
	_ = pg.Close(t.Context())
	var orgs struct {
		Items []struct {
			ID   string `json:"id"`
			Slug string `json:"slug"`
		} `json:"items"`
	}
	a.c.call(http.MethodGet, "/orgs", nil, http.StatusOK, &orgs)
	for _, o := range orgs.Items {
		if o.Slug == "system" {
			a.sysOrg = "/orgs/" + o.ID
		}
	}
	if a.loki != "" && !enterpriseBuild {
		// The audit export is the Enterprise build's (ADR-0098).
		a.c.call(http.MethodPost, "/audit-destinations", map[string]any{"name": "drill loki", "kind": "loki",
			"endpoint": "http://loki:3100", "auth": "none"}, http.StatusForbidden, nil)
		a.loki = ""
	}
	if a.loki != "" {
		var dest created
		a.c.call(http.MethodPost, "/audit-destinations", map[string]any{"name": "drill loki " + random(t, 3), "kind": "loki",
			"endpoint": "http://loki:3100", "auth": "none"}, http.StatusCreated, &dest)
		a.dest = dest.ID
	}
}

// attempt is one action of a user during an outage.
type attempt struct {
	what   string
	marker string // what the target and the audit event both show
	also   string // what the same event shows too: its operation
	err    error  // what the user saw; nil: BastionOS let it through
	effect bool   // the target shows it took effect
	event  bool   // an audit event names it
}

// try runs a console request without failing the test.
func (a *auditDrill) try(method, path string, body any, out any) error {
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(a.t.Context(), method, a.c.base+"/api/v1"+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", a.c.cookie)
	req.Header.Set("X-CSRF-Token", a.c.csrf)
	cl := &http.Client{Timeout: 40 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%d %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// within runs f, giving up after d (the error says so).
func within(d time.Duration, f func() error) error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		return fmt.Errorf("no answer after %s", d)
	}
}

// stopped stops one service, acts as a user, starts it again and checks
// that nothing took effect without its audit event.
func (a *auditDrill) stopped(t *testing.T, service string) {
	// The helpers fail this subtest, not the parent test.
	parent := a.t
	a.t, a.c.t = t, t
	defer func() { a.t, a.c.t = parent, parent }()
	m := "u" + random(t, 4)
	start := time.Now().UTC().Add(-time.Second)
	known := map[string]bool{}
	for _, c := range a.connections() {
		known[c.ID] = true
	}
	// Opened before the outage: a terminal, an SFTP channel with a file to
	// remove, a PostgreSQL session.
	sh := a.shell(a.e.gateway)
	sc, err := sftp.NewClient(sh.cl)
	if err != nil {
		t.Fatalf("sftp: %v", err)
	}
	if f, err := sc.Create(m + "-gone.txt"); err != nil {
		t.Fatalf("sftp create: %v", err)
	} else {
		_, _ = f.Write([]byte("x"))
		_ = f.Close()
	}
	pg := a.pgConnect(a.dsn(a.pgAddr))
	code := a.app.code(t) // a fresh code for the sign-in during the outage

	a.run("stop " + service)
	a.measured("%s stopped", service)
	time.Sleep(2 * time.Second)

	var tries []*attempt
	add := func(what, marker string, f func() error) {
		at := &attempt{what: what, marker: marker}
		at.err = within(60*time.Second, f)
		tries = append(tries, at)
	}
	add("new SSH sign-in, command", m+"-exec", func() error {
		cl, err := a.dialCode(a.e.gateway, code)
		if err != nil {
			return err
		}
		defer func() { _ = cl.Close() }()
		s, err := cl.NewSession()
		if err != nil {
			return err
		}
		return s.Run("touch /tmp/" + m + "-exec")
	})
	add("command typed in an open terminal", m+"-term", func() error {
		if _, err := sh.in.Write([]byte("touch /tmp/" + m + "-term && echo done-" + m + "\r")); err != nil {
			return err
		}
		if !sh.wait("done-"+m, 2, 20*time.Second) {
			return fmt.Errorf("no output (channel closed: %v)", closed(sh.closed))
		}
		return nil
	})
	add("SFTP upload in an open channel", m+"-up.txt", func() error {
		f, err := sc.Create(m + "-up.txt")
		if err != nil {
			return err
		}
		if _, err := f.Write([]byte("uploaded during the outage")); err != nil {
			return err
		}
		return f.Close()
	})
	add("SFTP removal in an open channel", m+"-gone.txt", func() error { return sc.Remove(m + "-gone.txt") })
	// The file to remove was uploaded before the outage: only a removal
	// event counts for it, and only an upload for the other.
	tries[len(tries)-2].also, tries[len(tries)-1].also = `"operation":"upload"`, `"operation":"remove"`
	add("SQL statement in an open session", m+"-open", func() error {
		_, err := pg.Exec(t.Context(), "INSERT INTO drill VALUES ('"+m+"-open')")
		return err
	})
	add("new database sign-in, statement", m+"-new", func() error {
		c, err := pgx.Connect(t.Context(), a.dsn(a.pgAddr))
		if err != nil {
			return err
		}
		defer func() { _ = c.Close(t.Context()) }()
		_, err = c.Exec(t.Context(), "INSERT INTO drill VALUES ('"+m+"-new')")
		return err
	})
	var asset created
	add("administrative change (new asset)", "", func() error {
		return a.try(http.MethodPost, a.base+"/assets", map[string]any{"name": "drill-" + m, "address": "192.0.2.1",
			"platform": "linux", "protocols": []map[string]any{{"name": "ssh", "port": 22}}}, &asset)
	})

	time.Sleep(time.Second)
	a.run("start " + service)
	back := time.Now()
	a.waitStack()
	a.measured("%s started again; stack ready %.0f s later", service, time.Since(back).Seconds())
	_ = sc.Close()
	_ = sh.cl.Close()
	_ = pg.Close(t.Context())
	// Late reports (recordings, ends) arrive in the background.
	time.Sleep(3 * time.Second)

	// What took effect, read on the targets.
	files := a.exec(a.target, "ls -a /tmp /config")
	rows := a.exec(a.pgTarget, "psql -U app -d app -tAc 'SELECT m FROM drill'")
	for _, at := range tries {
		switch {
		case strings.HasSuffix(at.what, "(new asset)"):
			at.effect = asset.ID != ""
			at.marker = asset.ID
		case strings.Contains(at.what, "removal"):
			at.effect = !strings.Contains(files, at.marker)
		case strings.Contains(at.what, "SQL") || strings.Contains(at.what, "database"):
			at.effect = strings.Contains(rows, at.marker)
		default:
			at.effect = strings.Contains(files, at.marker)
		}
	}
	events := a.events(start)
	for _, at := range tries {
		for _, ev := range strings.Split(events, "\n") {
			if at.marker != "" && strings.Contains(ev, at.marker) && strings.Contains(ev, at.also) {
				at.event = true
			}
		}
		user := "let through"
		if at.err != nil {
			user = "refused: " + firstLine(at.err.Error())
		}
		verdict := "ok"
		switch {
		case at.effect && !at.event:
			verdict = "UNTRACED"
			t.Errorf("%s stopped: %s took effect without an audit event", service, at.what)
		case !at.effect && !at.event && at.err == nil:
			verdict = "lost (no effect, no event, no error)"
		}
		a.measured("%s | %s | user: %s | on the target: %v | audit event: %v | %s", service, at.what, user, at.effect, at.event, verdict)
	}
	a.recorded(t, service, known)
	a.integrity(false)
	if service == "loki" {
		a.lokiCaughtUp(t, tries)
	}
}

// recorded checks that every SSH connection the drill opened that ran
// something was recorded: it has recordings, each ends up stored once the
// stack is back.
func (a *auditDrill) recorded(t *testing.T, service string, known map[string]bool) {
	deadline := time.Now().Add(2 * time.Minute)
	var page struct {
		Items []struct {
			ID        string  `json:"id"`
			Protocol  string  `json:"protocol"`
			StartedAt *string `json:"started_at"`
		} `json:"items"`
	}
	a.c.call(http.MethodGet, a.base+"/connections?limit=100", nil, http.StatusOK, &page)
	for _, c := range page.Items {
		if known[c.ID] || c.Protocol != "ssh" || c.StartedAt == nil {
			continue // not this drill's, or nothing was relayed
		}
		for {
			recs := a.recordingsOf(c.ID)
			stored := 0
			for _, st := range recs {
				if st == "stored" {
					stored++
				}
			}
			if (len(recs) > 0 && stored == len(recs)) || time.Now().After(deadline) {
				if len(recs) > 0 {
					a.measured("%s | recordings of connection %s: %v", service, c.ID, recs)
				}
				if len(recs) == 0 || stored != len(recs) {
					t.Errorf("%s stopped: recordings of %s not stored: %v", service, c.ID, recs)
				}
				break
			}
			time.Sleep(3 * time.Second)
		}
	}
}

func closed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return s
}

// exec runs a shell command in a Compose service and returns its output.
func (a *auditDrill) exec(service, cmd string) string {
	a.t.Helper()
	out, err := exec.Command("sh", "-c", a.compose+" exec -T "+service+" sh -c \""+cmd+"\"").CombinedOutput() // #nosec G204 -- test of a local stack
	if err != nil {
		a.t.Fatalf("%s: %s: %v\n%s", service, cmd, err, out)
	}
	return string(out)
}

// waitStack starts every service that a drill may have stopped and waits
// until each is healthy and the control plane ready.
func (a *auditDrill) waitStack() {
	a.t.Helper()
	services := "postgres valkey nats openbao seaweedfs controlplane audit-retention recording-retention ssh-gateway guacd db-gateway web"
	if a.loki != "" {
		services += " loki"
	}
	// A control plane that waited for its database may be reported
	// unhealthy once before it is ready: try again.
	for i := 1; ; i++ {
		out, err := exec.Command("sh", "-c", a.compose+" up -d --no-build --wait --wait-timeout 120 "+services).CombinedOutput() // #nosec G204 -- test of a local stack
		if err == nil {
			break
		}
		if i == 4 {
			a.t.Fatalf("stack not back: %v\n%s", err, out)
		}
		time.Sleep(5 * time.Second)
	}
	if _, ok := a.ready(a.e.api+"/readyz", 2*time.Minute); !ok {
		a.t.Fatal("control plane not ready")
	}
	// The console session survives every outage; it may need a moment
	// after the control plane.
	deadline := time.Now().Add(time.Minute)
	for a.try(http.MethodGet, "/auth/session", nil, nil) != nil {
		if time.Now().After(deadline) {
			a.t.Fatal("console session lost")
		}
		time.Sleep(time.Second)
	}
}

// events returns the organization's audit events since start, as JSON.
func (a *auditDrill) events(start time.Time) string {
	a.t.Helper()
	var all strings.Builder
	cursor := ""
	for range 50 {
		var page struct {
			Items      []json.RawMessage `json:"items"`
			NextCursor string            `json:"next_cursor"`
		}
		path := a.base + "/audit-events?limit=200&from=" + url.QueryEscape(start.Format(time.RFC3339))
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		a.c.call(http.MethodGet, path, nil, http.StatusOK, &page)
		for _, it := range page.Items {
			all.Write(it)
			all.WriteByte('\n')
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	return all.String()
}

// integrity checks the chains of the drill's organization and of the
// system organization: never broken; ok when settled, which may take a
// checkpoint interval.
func (a *auditDrill) integrity(settled bool) {
	a.t.Helper()
	for _, org := range []string{a.base, a.sysOrg} {
		deadline := time.Now().Add(3 * time.Minute)
		for {
			var r struct {
				Status   string `json:"status"`
				Events   int64  `json:"events"`
				Unsigned int64  `json:"unsigned"`
				Detail   string `json:"detail"`
			}
			a.c.call(http.MethodGet, org+"/audit-integrity", nil, http.StatusOK, &r)
			if r.Status == "broken" {
				a.t.Errorf("audit chain of %s broken: %s", org, r.Detail)
				break
			}
			if !settled || r.Status == "ok" {
				a.measured("audit integrity of %s: %s (%d events, %d not signed yet)", org, r.Status, r.Events, r.Unsigned)
				break
			}
			if time.Now().After(deadline) {
				a.t.Errorf("audit chain of %s: %s after 3 minutes", org, r.Status)
				break
			}
			time.Sleep(5 * time.Second)
		}
	}
}

// lokiCaughtUp checks that the events recorded while Loki was down reach
// it once it is back: the backlog empties and Loki holds them.
func (a *auditDrill) lokiCaughtUp(t *testing.T, tries []*attempt) {
	deadline := time.Now().Add(3 * time.Minute)
	for {
		var dest struct {
			Backlog      int     `json:"backlog"`
			LastError    string  `json:"last_error"`
			FailingSince *string `json:"failing_since"`
		}
		a.c.call(http.MethodGet, "/audit-destinations/"+a.dest, nil, http.StatusOK, &dest)
		if dest.Backlog == 0 && dest.FailingSince == nil {
			a.measured("loki | destination caught up: backlog 0, deliveries no longer failing")
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Loki destination still behind: %+v", dest)
		}
		time.Sleep(2 * time.Second)
	}
	for _, at := range tries {
		if !at.event {
			continue
		}
		query := `{service_name=~".+"} |= "` + at.marker + `"`
		if at.also != "" {
			query += " |= `" + at.also + "`"
		}
		q := url.Values{"query": {query}, "limit": {"10"},
			"start": {fmt.Sprint(time.Now().Add(-time.Hour).UnixNano())}}
		var found bool
		for range 30 {
			resp, err := http.Get(a.loki + "/loki/api/v1/query_range?" + q.Encode()) // #nosec G107 -- test of a local stack
			if err == nil {
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if strings.Contains(string(body), at.marker) {
					found = true
					break
				}
			}
			time.Sleep(2 * time.Second)
		}
		if !found {
			t.Errorf("event of %q (recorded while Loki was down) never reached Loki", at.what)
		}
		a.measured("loki | %s | in Loki once back: %v", at.what, found)
	}
}
