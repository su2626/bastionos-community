// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// Account scans (ADR-0140). Infrastructure Discovery asks the control
// plane to list the local accounts of a host; a gateway claims the scan,
// a grant of mode scan decided for the member it runs as, signs in, reads
// the host's account database with a fixed command (never one a module or
// a browser sends) and reports what it found: names, IDs, home, shell and
// groups. Nothing else the host prints leaves the gateway, and nothing is
// recorded: there is nothing a person typed.

// ScanGrant is the scan a grant of mode scan makes.
type ScanGrant struct {
	ID string `json:"id"`
}

// FoundAccount is an account a host lists.
type FoundAccount struct {
	Username   string   `json:"username"`
	UID        int64    `json:"uid"`
	GID        int64    `json:"gid"`
	Home       string   `json:"home"`
	Shell      string   `json:"shell"`
	Groups     []string `json:"groups"`
	Login      bool     `json:"login"`
	Privileged bool     `json:"privileged"`
	System     bool     `json:"system"`
}

// AccountScanner is a control plane that hands out account scans and
// takes their results.
type AccountScanner interface {
	ClaimAccountScan(ctx context.Context, wait time.Duration) (Grant, bool, error)
	AccountScan(ctx context.Context, g Grant, outcome, reason string, accounts []FoundAccount) error
}

// Limits of a scan.
const (
	scanTimeout = 90 * time.Second
	// scanCommandTimeout bounds the command on the target.
	scanCommandTimeout = 60 * time.Second
	// maxScanOutput bounds what the command may print.
	maxScanOutput = 4 << 20
	// maxScanAccounts is the most accounts a scan reports (the control
	// plane's MaxFoundAccounts).
	maxScanAccounts = 5000
)

// scanCommand prints the local account and group databases. One command
// any login shell runs (sh, bash, zsh, fish, csh), without redirection or
// pipes; the two files are told apart by their number of fields.
const scanCommand = "cat /etc/passwd /etc/group"

// Scan reasons (codes, not output).
const (
	reasonScanRefused = "scan_refused"
	reasonScanFailed  = "scan_failed"
	reasonScanTimeout = "scan_timeout"
	reasonScanTooBig  = "scan_output_too_large"
	reasonScanEmpty   = "scan_nothing_found"
)

// privilegedGroups are the groups whose members may become root.
var privilegedGroups = []string{"root", "sudo", "wheel", "admin"}

// noLoginShells end the shells that refuse a sign-in.
var noLoginShells = []string{"nologin", "false", "sync", "halt", "shutdown"}

var accountName = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._@$-]{0,63}$`)

// RunAccountScans makes the scans modules asked for, workers at a time,
// until ctx ends. A control plane that cannot hand them out makes it
// return at once.
func (s *Server) RunAccountScans(ctx context.Context, workers int) {
	scanner, ok := s.CP.(AccountScanner)
	if !ok || workers <= 0 {
		return
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.claimAccountScans(ctx, scanner)
		}()
	}
	wg.Wait()
}

func (s *Server) claimAccountScans(ctx context.Context, scanner AccountScanner) {
	pause := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		cctx, cancel := context.WithTimeout(ctx, rotationClaimWait+10*time.Second)
		g, found, err := scanner.ClaimAccountScan(cctx, rotationClaimWait)
		cancel()
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return
			}
			pause = min(max(2*pause, time.Second), rotationClaimMax)
			s.Log.Warn("account scan claim failed", "error", err.Error(), "retry_in", pause.String())
			continue
		case !found:
			pause = 0
			continue
		}
		pause = 0
		scanID := ""
		if g.AccountScan != nil {
			scanID = g.AccountScan.ID
		}
		s.accountScan(ctx, scanner, g, s.Log.With("connection_id", g.ID, "scan_id", scanID))
	}
}

// accountScan makes the scan of g and reports it.
func (s *Server) accountScan(ctx context.Context, scanner AccountScanner, g Grant, log *slog.Logger) {
	report := func(outcome, reason string, accounts []FoundAccount) {
		var err error
		for i := range rotationReportTry {
			cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			err = scanner.AccountScan(cctx, g, outcome, reason, accounts)
			cancel()
			if err == nil || Code(err) != "" {
				break
			}
			time.Sleep(time.Duration(i+1) * time.Second)
		}
		if err != nil {
			// The control plane fails it when nobody reports.
			log.Error("account scan not reported", "outcome", outcome, "reason", reason, "error", err.Error())
		}
	}
	if g.Mode != "scan" || g.AccountScan == nil || !g.May("connect") || g.Protocol == ProtocolTelnet {
		log.Warn("claimed account scan refused: not a scan grant")
		report("failed", "control_plane_refused", nil)
		s.end(g, true, "control_plane_refused")
		return
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), scanTimeout)
	defer cancel()
	t, err := s.connect(sctx, g)
	if err != nil {
		reason, _, _ := connectFailure(err)
		log.Warn("account scan: ssh target connection failed", "error", err.Error())
		report("failed", reason, nil)
		s.end(g, true, reason)
		return
	}
	defer func() { _ = t.Close() }()
	if err := s.CP.Start(sctx, g); err != nil {
		log.Warn("account scan: connection start refused", "error", err.Error())
		report("failed", "control_plane_refused", nil)
		s.end(g, true, "control_plane_refused")
		return
	}
	out, reason := runScanCommand(sctx, t.Client)
	if reason != "" {
		report("failed", reason, nil)
		s.end(g, true, reason)
		log.Info("account scan ended", "outcome", "failed", "reason", reason)
		return
	}
	accounts := parseAccounts(out)
	if len(accounts) == 0 {
		report("failed", reasonScanEmpty, nil)
		s.end(g, true, reasonScanEmpty)
		return
	}
	if len(accounts) > maxScanAccounts {
		report("failed", reasonScanTooBig, nil)
		s.end(g, true, reasonScanTooBig)
		return
	}
	report("succeeded", "", accounts)
	s.end(g, false, "account_scan_succeeded")
	log.Info("account scan ended", "outcome", "succeeded", "found", len(accounts))
}

// runScanCommand runs scanCommand on c and returns what it printed, or
// the reason it failed.
func runScanCommand(ctx context.Context, c *ssh.Client) ([]byte, string) {
	ctx, cancel := context.WithTimeout(ctx, scanCommandTimeout)
	defer cancel()
	// A target that never answers the session's opening would hold the
	// worker: the timeout closes the whole connection, which ends it.
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	sess, err := c.NewSession()
	if err != nil {
		if ctx.Err() != nil {
			return nil, reasonScanTimeout
		}
		return nil, reasonScanRefused
	}
	defer func() { _ = sess.Close() }()
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return nil, reasonScanRefused
	}
	if err := sess.Start(scanCommand); err != nil {
		return nil, reasonScanRefused
	}
	var buf bytes.Buffer
	_, rerr := io.Copy(&buf, io.LimitReader(stdout, maxScanOutput+1))
	if buf.Len() > maxScanOutput {
		return nil, reasonScanTooBig
	}
	werr := sess.Wait()
	switch {
	case ctx.Err() != nil:
		return nil, reasonScanTimeout
	case rerr != nil:
		return nil, reasonScanFailed
	case werr != nil:
		// cat may fail on one file and print the other: what it printed
		// is used when it holds accounts.
		var exit *ssh.ExitError
		if !errors.As(werr, &exit) {
			return nil, reasonScanFailed
		}
	}
	return buf.Bytes(), ""
}

// parseAccounts reads the lines of /etc/passwd (7 fields) and /etc/group
// (4 fields) and returns the accounts, in the order listed, with their
// groups. Lines of another shape (comments, NIS +/- entries) are skipped.
func parseAccounts(out []byte) []FoundAccount {
	type group struct {
		name    string
		members []string
	}
	var accounts []FoundAccount
	seen := map[string]bool{}
	groupsByGID := map[int64]string{}
	var groups []group
	for line := range strings.SplitSeq(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") ||
			strings.ContainsFunc(line, unicode.IsControl) {
			continue
		}
		f := strings.Split(line, ":")
		switch len(f) {
		case 7:
			uid, err1 := strconv.ParseInt(f[2], 10, 64)
			gid, err2 := strconv.ParseInt(f[3], 10, 64)
			if err1 != nil || err2 != nil || uid < 0 || gid < 0 || uid > 1<<32 || gid > 1<<32 || !accountName.MatchString(f[0]) ||
				seen[f[0]] || len(f[5]) > 256 || len(f[6]) > 256 {
				continue
			}
			seen[f[0]] = true
			shell := f[6]
			base := shell[strings.LastIndex(shell, "/")+1:]
			accounts = append(accounts, FoundAccount{Username: f[0], UID: uid, GID: gid, Home: f[5], Shell: shell,
				Groups: []string{}, Login: !slices.Contains(noLoginShells, base), System: uid != 0 && uid < 1000})
		case 4:
			gid, err := strconv.ParseInt(f[2], 10, 64)
			if err != nil || gid < 0 || !accountName.MatchString(f[0]) {
				continue
			}
			if _, ok := groupsByGID[gid]; !ok {
				groupsByGID[gid] = f[0]
			}
			g := group{name: f[0]}
			for m := range strings.SplitSeq(f[3], ",") {
				if m = strings.TrimSpace(m); accountName.MatchString(m) {
					g.members = append(g.members, m)
				}
			}
			groups = append(groups, g)
		}
	}
	index := make(map[string]int, len(accounts))
	for i, a := range accounts {
		index[a.Username] = i
		if name, ok := groupsByGID[a.GID]; ok {
			accounts[i].Groups = append(accounts[i].Groups, name)
		}
	}
	for i, a := range accounts {
		accounts[i].Privileged = a.UID == 0 || slices.Contains(privilegedGroups, groupsByGID[a.GID])
	}
	// Privilege is decided on every membership; the list kept is bounded.
	for _, g := range groups {
		for _, m := range g.members {
			i, ok := index[m]
			if !ok {
				continue
			}
			if slices.Contains(privilegedGroups, g.name) {
				accounts[i].Privileged = true
			}
			if !slices.Contains(accounts[i].Groups, g.name) && len(accounts[i].Groups) < 64 {
				accounts[i].Groups = append(accounts[i].Groups, g.name)
			}
		}
	}
	return accounts
}
