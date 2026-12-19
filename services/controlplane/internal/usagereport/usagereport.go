// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package usagereport sends the Control Center, once a day, what an
// Enterprise installation counts (ADR-0133): its privileged users, its
// assets and its organizations, with the license it holds, which names the
// installation. Nothing else leaves: no name, address, host, command or
// secret. An installation without a license (Community) never sends
// anything, and BASTION_USAGE_REPORT=false, or an air-gapped installation
// (BASTION_UPDATE_CHECK=false), turns it off: `bastionos usage export`
// then writes the same report to a file that the customer uploads in the
// portal.
//
// A report changes nothing here: the license, verified offline, decides
// what the installation may do. A failure to report is retried and logged,
// never more.
package usagereport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// DefaultControlCenter is the vendor's Control Center, as for
// `bastionos upgrade --edition`; BASTION_CONTROL_CENTER_URL replaces it.
const DefaultControlCenter = "https://control.bastion-os.com"

// Format is the version of the report document.
const Format = 1

const (
	// Every is how often an installation reports, with jitter so that
	// installations do not all send at once.
	Every = 24 * time.Hour
	// RetryAfter a failed report.
	RetryAfter = time.Hour
	maxAnswer  = 64 << 10
)

// Report is the document sent, and the file `bastionos usage export`
// writes. The Control Center refuses any other field.
type Report struct {
	Format int `json:"format"`
	// License is the stored license document, byte for byte: the
	// Control Center finds it by its digest, and it names the
	// installation.
	License         string    `json:"license"`
	InstallationID  string    `json:"installation_id"`
	MeasuredAt      time.Time `json:"measured_at"`
	Version         string    `json:"version"`
	PrivilegedUsers int       `json:"privileged_users"`
	Assets          int       `json:"assets"`
	Organizations   int       `json:"organizations"`
}

// Measure returns the report of now, or nil when there is nothing to
// report: no license stored, or a Community one.
type Measure func(ctx context.Context) (*Report, error)

// Status of the reporter.
type Status string

const (
	// Disabled means BASTION_USAGE_REPORT is off; nothing is ever sent.
	Disabled Status = "disabled"
	// Pending means enabled, not reported yet.
	Pending Status = "pending"
	// Idle means there was nothing to report: no Enterprise license.
	Idle Status = "idle"
	// Sent means the last report was received.
	Sent Status = "sent"
	// Failed means the last report failed; it is retried.
	Failed Status = "failed"
)

// State is what the reporter last did.
type State struct {
	Status Status
	// SentAt is the time of the last report received.
	SentAt time.Time
	// LicenseStatus is what the Control Center answered of the license
	// (valid, superseded, revoked, expired, not_yet_valid).
	LicenseStatus string
	Error         string
}

// Reporter sends the report in the background.
type Reporter struct {
	url     string
	enabled bool
	measure Measure
	// Client does the request; its timeout bounds a report.
	Client *http.Client
	Log    *slog.Logger
	// Tasks records the runs (ADR-0128).
	Tasks *tasks.Recorder

	mu   sync.Mutex
	last State
}

// CheckURL validates the Control Center's address: https only.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("an https:// address is needed")
	}
	return nil
}

// New returns the reporter to the Control Center at controlCenter. With
// enabled false, Run does nothing.
func New(controlCenter string, enabled bool, measure Measure) *Reporter {
	r := &Reporter{url: strings.TrimRight(controlCenter, "/") + "/usage/v1/reports", enabled: enabled, measure: measure,
		Client: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}},
		Log:    slog.Default()}
	r.last = State{Status: Pending}
	if !enabled {
		r.last.Status = Disabled
	}
	return r
}

// State returns what the reporter last did.
func (r *Reporter) State() State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

// Run reports some minutes after start, then every Every (RetryAfter after
// a failure), until ctx ends.
func (r *Reporter) Run(ctx context.Context) {
	if !r.enabled {
		return
	}
	wait := 5*time.Minute + jitter(10*time.Minute)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		started := time.Now()
		sent, err := r.Once(ctx)
		r.Tasks.Done(ctx, tasks.UsageReport, started, sent, err)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			r.Log.Info("usage report failed; BASTION_USAGE_REPORT=false turns it off", "error", err.Error())
			wait = RetryAfter + jitter(10*time.Minute)
			continue
		}
		wait = Every + jitter(time.Hour)
	}
}

func jitter(d time.Duration) time.Duration { return rand.N(d) } // #nosec G404 -- spreading requests, not a secret

// Once measures and sends one report; it returns 1 when one was sent, 0
// when there was nothing to report.
func (r *Reporter) Once(ctx context.Context) (int, error) {
	rep, err := r.measure(ctx)
	if err != nil {
		r.set(func(s *State) { s.Status, s.Error = Failed, err.Error() })
		return 0, fmt.Errorf("measure: %w", err)
	}
	if rep == nil {
		r.set(func(s *State) { s.Status, s.Error = Idle, "" })
		return 0, nil
	}
	status, err := r.send(ctx, rep)
	if err != nil {
		r.set(func(s *State) { s.Status, s.Error = Failed, err.Error() })
		return 0, err
	}
	r.set(func(s *State) {
		s.Status, s.Error, s.SentAt, s.LicenseStatus = Sent, "", time.Now().UTC(), status
	})
	if status != "" && status != "valid" {
		r.Log.Warn("the Control Center reports the license as "+status, "license_status", status)
	}
	return 1, nil
}

func (r *Reporter) set(f func(*State)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(&r.last)
}

func (r *Reporter) send(ctx context.Context, rep *Report) (string, error) {
	body, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "BastionOS")
	res, err := r.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		var p struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(b, &p)
		msg := fmt.Sprintf("%s answered %d", req.URL.Host, res.StatusCode)
		if p.Code != "" {
			msg += " " + p.Code
		}
		if p.Detail != "" {
			msg += ": " + p.Detail
		}
		return "", errors.New(truncate(msg, 300))
	}
	var receipt struct {
		LicenseStatus string `json:"license_status"`
	}
	if err := json.Unmarshal(b, &receipt); err != nil {
		return "", fmt.Errorf("%s: unreadable answer", req.URL.Host)
	}
	switch receipt.LicenseStatus {
	case "valid", "superseded", "revoked", "expired", "not_yet_valid":
		return receipt.LicenseStatus, nil
	}
	return "", nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
