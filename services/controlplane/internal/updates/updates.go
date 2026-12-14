// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package updates tells the administrators of an installation that a newer
// BastionOS release is out (ADR-0107). The control plane, never the
// browser, reads the latest release where `bastionos upgrade` with no
// version reads it: BASTION_LATEST of the public installer, install.sh of
// bastionos-install, the script `curl … | sudo bash` runs. It moves at each
// release once its images and archive are out (docs/deployment/RELEASING.md),
// so the console never names a version that cannot be installed yet. The request carries nothing about
// the installation: no identifier, no version, no license, no query; the
// answer is only compared with the running version.
//
// The check is off for installations without Internet access
// (BASTION_UPDATE_CHECK=false, written by the air-gapped installer): no
// outbound call is then made at all. Development builds never check.
//
// What it finds is a hint, not a trust decision: `bastionos upgrade`
// verifies the signatures of what it installs whatever this says, and the
// version is validated strictly before anyone sees it.
package updates

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// DefaultURL is the public installer, whose BASTION_LATEST is the latest
// release; BASTION_LATEST_URL replaces it, for the CLI too.
const DefaultURL = "https://raw.githubusercontent.com/su2626/bastionos-install/main/install.sh"

// Status of the check.
type Status string

const (
	// Disabled means BASTION_UPDATE_CHECK is off; nothing is ever fetched.
	Disabled Status = "disabled"
	// Development means the running build is not a release; nothing is fetched.
	Development Status = "development"
	// Pending means enabled, not checked yet.
	Pending Status = "pending"
	// Current means the running version is the latest one, or newer.
	Current Status = "current"
	// Available means a newer release is out.
	Available Status = "available"
	// Failed means the last check failed (no network, bad answer); the last
	// release found, if any, is kept.
	Failed Status = "failed"
)

// Report is what the console shows.
type Report struct {
	Status  Status
	Current string
	// Latest is the latest release found; "" before a check succeeded.
	Latest string
	// CheckedAt is the time of the last successful check.
	CheckedAt time.Time
}

const (
	maxDocument = 256 << 10
	// Every is how often the control plane checks: twice a day, with some
	// jitter so that installations do not all ask at once.
	Every = 12 * time.Hour
	// RetryAfter a failed check.
	RetryAfter = time.Hour
)

var latestRE = regexp.MustCompile(`(?m)^BASTION_LATEST=([^\s]*)\r?$`)

var releaseRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$`)

// parse reads a release version X.Y.Z (an optional v first); ok is false
// for anything else, pre-releases and development builds included.
func parse(v string) (n [3]int, ok bool) {
	m := releaseRE.FindStringSubmatch(strings.TrimPrefix(v, "v"))
	if m == nil {
		return n, false
	}
	for i := range 3 {
		n[i], _ = strconv.Atoi(m[i+1])
	}
	return n, true
}

// Newer reports whether release b is newer than release a; false when
// either is not a release.
func Newer(a, b string) bool {
	x, okA := parse(a)
	y, okB := parse(b)
	if !okA || !okB {
		return false
	}
	for i := range 3 {
		if x[i] != y[i] {
			return y[i] > x[i]
		}
	}
	return false
}

// CheckURL validates the document's address: https only.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("an https:// address is needed")
	}
	return nil
}

// Checker checks for a newer release in the background.
type Checker struct {
	current string
	url     string
	enabled bool
	// Client does the request; its timeout bounds a check.
	Client *http.Client
	Log    *slog.Logger
	// Tasks records the checks (ADR-0128).
	Tasks *tasks.Recorder

	mu   sync.Mutex
	last Report
}

// New returns the checker of the running version. With enabled false, or
// a running version that is not a release, Run does nothing.
func New(current, docURL string, enabled bool) *Checker {
	c := &Checker{current: current, url: docURL, enabled: enabled,
		Client: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}},
		Log:    slog.Default()}
	c.last = Report{Status: Pending, Current: current}
	switch {
	case !enabled:
		c.last.Status = Disabled
	case !release(current):
		c.last.Status = Development
	}
	return c
}

func release(v string) bool { _, ok := parse(v); return ok }

// Report is the state of the last check.
func (c *Checker) Report() Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last
}

// Run checks a few minutes after start, then every Every (RetryAfter after
// a failure), until ctx ends.
func (c *Checker) Run(ctx context.Context) {
	if c.Report().Status == Disabled || c.Report().Status == Development {
		return
	}
	wait := time.Minute + jitter(4*time.Minute)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		started := time.Now()
		err := c.Check(ctx)
		c.Tasks.Done(ctx, tasks.UpdateCheck, started, 0, err)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.Log.Info("update check failed; BASTION_UPDATE_CHECK=false turns it off", "error", err.Error())
			wait = RetryAfter + jitter(10*time.Minute)
			continue
		}
		wait = Every + jitter(time.Hour)
	}
}

func jitter(d time.Duration) time.Duration { return rand.N(d) } // #nosec G404 -- spreading requests, not a secret

// Check fetches the document once and updates the report.
func (c *Checker) Check(ctx context.Context) error {
	latest, err := c.fetch(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.last.Status = Failed
		return err
	}
	c.last.Latest, c.last.CheckedAt = latest, time.Now().UTC()
	c.last.Status = Current
	if Newer(c.current, latest) {
		c.last.Status = Available
	}
	return nil
}

func (c *Checker) fetch(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return "", err
	}
	// Nothing that tells which installation, or which version, asks.
	req.Header.Set("User-Agent", "BastionOS")
	res, err := c.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered %d", req.URL.Host, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxDocument+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxDocument {
		return "", errors.New("the document is too large")
	}
	return Latest(b)
}

// Latest reads BASTION_LATEST of an installer script: its first line of
// that name, a release version X.Y.Z.
func Latest(script []byte) (string, error) {
	m := latestRE.FindSubmatch(script)
	if m == nil {
		return "", errors.New("no BASTION_LATEST in the installer")
	}
	v := string(m[1])
	if !release(v) {
		return "", fmt.Errorf("BASTION_LATEST=%.40q is not a release version", v)
	}
	return strings.TrimPrefix(v, "v"), nil
}
