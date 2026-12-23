// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package timesync keeps the hosts' time synchronization chosen in the
// console (ADR-0156): which NTP sources every host of the installation
// uses, and what each host last reported about its clock. The control
// plane never changes the host itself: the `bastionos` command on each
// host reads Desired, applies it to chrony or systemd-timesyncd, and
// calls Report.
package timesync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// SettingsChanged is the audit schema of a change of the settings.
const SettingsChanged = "bastionos.audit.installation.time_sync_changed/v1"

// Modes.
const (
	// ModeHost leaves each host's time synchronization as it is.
	ModeHost = "host"
	// ModePools uses public NTP pools ("pool" in chrony).
	ModePools = "pools"
	// ModeServers uses the customer's own NTP servers.
	ModeServers = "servers"
)

// Daemons a host may report.
const (
	DaemonChrony    = "chrony"
	DaemonTimesyncd = "timesyncd"
	DaemonNone      = "none"
)

// Bounds, matching the API contract and the migration.
const (
	MaxSources = 10
	maxName    = 253
	maxSource  = 255
	maxError   = 500
)

// Stale is how long a host's report stays current: the command runs every
// minute, so a host silent for longer no longer applies the settings.
const Stale = 5 * time.Minute

// DefaultPools are offered when switching to public pools.
var DefaultPools = []string{"0.pool.ntp.org", "1.pool.ntp.org", "2.pool.ntp.org", "3.pool.ntp.org"}

// ErrInvalidSettings is a mode or source out of bounds.
var ErrInvalidSettings = errors.New("timesync: invalid settings")

// ErrInvalidReport is a host report out of bounds.
var ErrInvalidReport = errors.New("timesync: invalid report")

// Settings are the time synchronization of the installation.
type Settings struct {
	Mode          string
	Sources       []string
	UpdatedAt     *time.Time
	UpdatedByName string
}

// Host is what a host last reported.
type Host struct {
	Node         string
	ReportedAt   time.Time
	Daemon       string
	Managed      bool // the host applies the console's settings
	Synchronized bool
	Source       string
	OffsetMS     *float64
	Error        string
}

// Current reports whether the host reported within Stale of now.
func (h Host) Current(now time.Time) bool { return now.Sub(h.ReportedAt) <= Stale }

// Store keeps the settings and the host reports.
type Store struct {
	db  *store.DB
	now func() time.Time
}

// New returns a store.
func New(db *store.DB) *Store {
	return &Store{db: db, now: func() time.Time { return time.Now().UTC() }}
}

// dnsName is a host name: labels of letters, digits and hyphens.
var dnsName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$`)

// NormalizeSource returns a source as kept: an IPv4 or IPv6 address (no
// zone, no port) or a DNS name in lower case. Anything else is refused:
// the value ends up in a root-owned configuration file on every host.
func NormalizeSource(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > maxName {
		return "", ErrInvalidSettings
	}
	if a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")); err == nil {
		if a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return "", ErrInvalidSettings
		}
		return a.Unmap().String(), nil
	}
	if !dnsName.MatchString(v) {
		return "", ErrInvalidSettings
	}
	// A name of digits and dots only is an address that did not parse.
	if strings.Trim(v, "0123456789.") == "" {
		return "", ErrInvalidSettings
	}
	return strings.ToLower(strings.TrimSuffix(v, ".")), nil
}

// normalize checks a change and returns its sources as kept.
func normalize(mode string, sources []string) ([]string, error) {
	switch mode {
	case ModeHost:
		if len(sources) != 0 {
			return nil, ErrInvalidSettings
		}
		return []string{}, nil
	case ModePools, ModeServers:
	default:
		return nil, ErrInvalidSettings
	}
	if len(sources) == 0 || len(sources) > MaxSources {
		return nil, ErrInvalidSettings
	}
	out := make([]string, 0, len(sources))
	for _, v := range sources {
		n, err := NormalizeSource(v)
		if err != nil || slices.Contains(out, n) {
			return nil, ErrInvalidSettings
		}
		out = append(out, n)
	}
	return out, nil
}

// Settings returns the settings.
func (s *Store) Settings(ctx context.Context) (Settings, error) {
	var out Settings
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = settingsTx(ctx, tx)
		return err
	})
	return out, err
}

func settingsTx(ctx context.Context, tx pgx.Tx) (Settings, error) {
	var out Settings
	var by *string
	err := tx.QueryRow(ctx, `SELECT t.mode, t.sources, t.updated_at, u.username
		FROM time_sync_settings t LEFT JOIN users u ON u.id = t.updated_by`).Scan(&out.Mode, &out.Sources, &out.UpdatedAt, &by)
	if errors.Is(err, pgx.ErrNoRows) {
		return Settings{Mode: ModeHost, Sources: []string{}}, nil
	}
	if by != nil {
		out.UpdatedByName = *by
	}
	if out.Sources == nil {
		out.Sources = []string{}
	}
	return out, err
}

// Set changes the settings; by is the administrator. A change is audited.
func (s *Store) Set(ctx context.Context, mode string, sources []string, by iam.User) (Settings, error) {
	kept, err := normalize(mode, sources)
	if err != nil {
		return Settings{}, err
	}
	var out Settings
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT 1 FROM time_sync_settings FOR UPDATE"); err != nil {
			return err
		}
		prev, err := settingsTx(ctx, tx)
		if err != nil {
			return err
		}
		if prev.Mode == mode && slices.Equal(prev.Sources, kept) {
			out = prev
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE time_sync_settings SET mode = $1, sources = $2, updated_by = $3, updated_at = $4`,
			mode, kept, by.ID, s.now()); err != nil {
			return err
		}
		actor := audit.UserActor(by.ID, by.Username)
		data := map[string]any{
			"mode":    map[string]any{"from": prev.Mode, "to": mode},
			"sources": map[string]any{"from": prev.Sources, "to": kept},
		}
		if err := audit.Append(ctx, tx, audit.Event{Schema: SettingsChanged, Org: store.SystemOrgID, Actor: &actor,
			Target: map[string]string{"settings": "time_sync"}, Outcome: audit.Success, Data: data}); err != nil {
			return err
		}
		out, err = settingsTx(ctx, tx)
		return err
	})
	return out, err
}

// nodeName matches the migration's check.
var nodeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ValidNode reports whether n is a host name a report may carry.
func ValidNode(n string) bool { return nodeName.MatchString(n) }

func printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// Report keeps what a host says about its clock, replacing its last one.
func (s *Store) Report(ctx context.Context, h Host) error {
	if !ValidNode(h.Node) || !slices.Contains([]string{DaemonChrony, DaemonTimesyncd, DaemonNone}, h.Daemon) ||
		len(h.Source) > maxSource || !printable(h.Source) || !printable(h.Error) ||
		(h.OffsetMS != nil && (math.IsNaN(*h.OffsetMS) || math.IsInf(*h.OffsetMS, 0))) {
		return ErrInvalidReport
	}
	if len(h.Error) > maxError {
		h.Error = h.Error[:maxError]
		for !utf8.ValidString(h.Error) {
			h.Error = h.Error[:len(h.Error)-1]
		}
	}
	return s.db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO time_sync_hosts (node, reported_at, daemon, managed, synchronized, source, offset_ms, error)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (node) DO UPDATE SET reported_at = EXCLUDED.reported_at, daemon = EXCLUDED.daemon, managed = EXCLUDED.managed,
				synchronized = EXCLUDED.synchronized, source = EXCLUDED.source, offset_ms = EXCLUDED.offset_ms, error = EXCLUDED.error`,
			h.Node, s.now(), h.Daemon, h.Managed, h.Synchronized, h.Source, h.OffsetMS, h.Error)
		return err
	})
}

// Hosts returns the hosts' last reports, by name.
func (s *Store) Hosts(ctx context.Context) ([]Host, error) {
	var out []Host
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT node, reported_at, daemon, managed, synchronized, source, offset_ms, error
			FROM time_sync_hosts ORDER BY node`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Host, error) {
			var h Host
			err := r.Scan(&h.Node, &h.ReportedAt, &h.Daemon, &h.Managed, &h.Synchronized, &h.Source, &h.OffsetMS, &h.Error)
			return h, err
		})
		return err
	})
	if out == nil {
		out = []Host{}
	}
	return out, err
}

// Forget removes a host's report (a host taken out of the installation).
func (s *Store) Forget(ctx context.Context, node string) (bool, error) {
	var n int64
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM time_sync_hosts WHERE node = $1`, node)
		n = tag.RowsAffected()
		return err
	})
	return n > 0, err
}

// WriteDesired writes the settings in the line format the `bastionos`
// command reads on the host: "mode <mode>", then one "source <name>" per
// source. Nothing else: the host checks every line again before use.
func WriteDesired(w io.Writer, st Settings) error {
	if _, err := fmt.Fprintf(w, "mode %s\n", st.Mode); err != nil {
		return err
	}
	for _, v := range st.Sources {
		if _, err := fmt.Fprintf(w, "source %s\n", v); err != nil {
			return err
		}
	}
	return nil
}
