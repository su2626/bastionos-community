// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/casttext"
	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// Search in session recordings (ADR-0122). The control plane extracts
// the text lines of each stored terminal recording into recording_text,
// then an auditor finds the sessions that displayed or ran a word, with
// the moment of each hit in the replay.

// RecordingSearched is audited for every search.
const RecordingSearched = "bastionos.audit.recording.searched/v1"

// RecordingTextForgotten is audited when the text of an organization's
// recordings is deleted (`controlplane recordings forget-text`).
const RecordingTextForgotten = "bastionos.audit.admin.recording_text.forgotten/v1"

// States of a recording's text.
const (
	TextIndexing = "indexing"
	TextIndexed  = "indexed"
	TextSkipped  = "skipped" // no text: a remote desktop
	TextFailed   = "failed"  // does not decrypt or is altered
)

// Hit kinds.
const (
	HitOutput  = "output"  // a line the terminal displayed
	HitCommand = "command" // a command record
)

const (
	// MinTextQuery is the shortest text searched, in characters.
	MinTextQuery = 3
	// MaxTextQuery is the longest text searched, in characters.
	MaxTextQuery = 200
	// MaxTextSessions is the most sessions a search counts.
	MaxTextSessions = 1000
	// TextHitsPerSession is how many hits a session of the results shows.
	TextHitsPerSession = 20
	// textBatch is how many recordings the indexer takes per organization
	// and round.
	textBatch = 20
	// textTick is how often the indexer looks for new recordings.
	textTick = 30 * time.Second
)

var (
	// ErrRecordingSearchOff means search in recordings is turned off
	// (BASTION_RECORDING_SEARCH=off) or recordings cannot be read.
	ErrRecordingSearchOff = errors.New("recording search is off")
	// ErrTextFilter means a search is not usable.
	ErrTextFilter = errors.New("invalid recording search")
)

// KickTextIndex asks the indexer to look for new recordings now.
func (s *Service) KickTextIndex() {
	if s.textKick == nil {
		return
	}
	select {
	case s.textKick <- struct{}{}:
	default:
	}
}

// searchable reports whether recordings are indexed and searched.
func (s *Service) searchable() bool {
	return s.RecordingSearch && s.Replayer != nil && s.Replayer.Objects != nil && s.Replayer.Keys != nil
}

// IndexTextEvery indexes new recordings every textTick, at once when a
// recording is reported, and without pause while a backlog remains.
func (s *Service) IndexTextEvery(ctx context.Context, log *slog.Logger) {
	if !s.searchable() {
		return
	}
	var trgm bool
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm')").Scan(&trgm)
	}); err == nil && !trgm {
		log.WarnContext(ctx, "recording search without the pg_trgm extension: searches scan every line of the organization; "+
			"see docs/features/RECORDING-SEARCH.md to add the extension and its indexes")
	}
	t := time.NewTicker(textTick)
	defer t.Stop()
	for {
		started := time.Now()
		n, err := s.IndexText(ctx)
		s.Tasks.Done(ctx, tasks.RecordingText, started, n, err)
		if err != nil && ctx.Err() == nil {
			log.WarnContext(ctx, "recording text not indexed", "error", err.Error())
		}
		if n > 0 {
			log.InfoContext(ctx, "recording text indexed", "recordings", n)
		}
		if err == nil && n >= textBatch {
			if ctx.Err() != nil {
				return
			}
			continue // a backlog: go on
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.textKick:
		}
	}
}

// IndexText indexes the stored recordings whose text has no state yet,
// newest first, at most textBatch per organization, and returns how many
// it took.
func (s *Service) IndexText(ctx context.Context) (int, error) {
	if !s.searchable() {
		return 0, nil
	}
	var orgs []uuid.UUID
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	}); err != nil {
		return 0, err
	}
	total := 0
	var errs []error
	for _, org := range orgs {
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		recs, err := s.claimText(ctx, org)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, rec := range recs {
			if err := s.indexRecording(ctx, rec); err != nil {
				errs = append(errs, err)
				continue
			}
			total++
		}
	}
	return total, errors.Join(errs...)
}

// claimText marks up to textBatch recordings of org as being indexed and
// returns them: stored recordings with no state, a claim older than ten
// minutes (an indexer that stopped), or a failure older than a day (a
// fault of storage, tried again).
func (s *Service) claimText(ctx context.Context, org uuid.UUID) ([]Recording, error) {
	var out []Recording
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+recColumns+` r WHERE r.org_id = $1 AND r.status = 'stored' AND NOT EXISTS (
			SELECT 1 FROM recording_text_state t WHERE t.org_id = r.org_id AND t.recording_id = r.id
			AND NOT (t.status = 'indexing' AND t.claimed_at < now() - interval '10 minutes')
			AND NOT (t.status = 'failed' AND t.indexed_at < now() - interval '1 day'))
			ORDER BY r.ended_at DESC, r.id LIMIT $2`, org, textBatch)
		if err != nil {
			return err
		}
		recs, err := pgx.CollectRows(rows, scanRecording)
		if err != nil {
			return err
		}
		for _, r := range recs {
			// Another instance may have claimed it since: only one gets
			// the row back.
			tag, err := tx.Exec(ctx, `INSERT INTO recording_text_state (org_id, recording_id, status, claimed_at)
				VALUES ($1, $2, 'indexing', now())
				ON CONFLICT (org_id, recording_id) DO UPDATE SET status = 'indexing', claimed_at = now(), indexed_at = NULL
				WHERE (recording_text_state.status = 'indexing' AND recording_text_state.claimed_at < now() - interval '10 minutes')
				OR (recording_text_state.status = 'failed' AND recording_text_state.indexed_at < now() - interval '1 day')`, org, r.ID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				out = append(out, r)
			}
		}
		return nil
	})
	return out, err
}

// redactLine is the cleaning of a recorded line: the command-line rules,
// within the bounds of a stored line.
func redactLine(line string) string {
	out, _ := cmdpolicy.Redact(line)
	if utf8.RuneCountInString(out) > casttext.MaxLineRunes {
		out = string([]rune(out)[:casttext.MaxLineRunes])
	}
	return out
}

// indexRecording extracts the text of a claimed recording and stores it.
// Storage or OpenBao not answering leaves the claim, taken again later.
func (s *Service) indexRecording(ctx context.Context, rec Recording) error {
	status := TextIndexed
	var res casttext.Result
	// A storage that stops in the middle of an object holds this loop back
	// no longer than that.
	rctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	stream, err := s.openRecording(rctx, rec)
	switch {
	case errors.Is(err, ErrRecordingStorage):
		return err
	case err != nil:
		status = TextFailed
	default:
		res, err = casttext.Extract(stream, redactLine)
		_ = stream.Close()
		switch {
		case errors.Is(err, casttext.ErrNotText):
			status = TextSkipped
		case err != nil:
			status, res = TextFailed, casttext.Result{}
		}
	}
	return s.db.InOrg(ctx, rec.Org, func(tx pgx.Tx) error {
		// COPY is refused under row-level security: arrays, a batch at a time.
		for from := 0; from < len(res.Lines); from += 5000 {
			part := res.Lines[from:min(from+5000, len(res.Lines))]
			nums, ats, texts := make([]int32, len(part)), make([]int64, len(part)), make([]string, len(part))
			for i, l := range part {
				nums[i], ats[i], texts[i] = int32(from+i+1), l.AtMS, l.Text // #nosec G115 -- at most casttext.MaxLines
			}
			if _, err := tx.Exec(ctx, `INSERT INTO recording_text (org_id, recording_id, line, at_ms, text)
				SELECT $1, $2, x.line, x.at_ms, x.text FROM unnest($3::integer[], $4::bigint[], $5::text[]) AS x(line, at_ms, text)`,
				rec.Org, rec.ID, nums, ats, texts); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE recording_text_state SET status = $3, lines = $4, truncated = $5, indexed_at = now()
			WHERE org_id = $1 AND recording_id = $2`, rec.Org, rec.ID, status, len(res.Lines), res.Truncated)
		return err
	})
}

// TextFilter narrows a search in recordings.
type TextFilter struct {
	Query    string // required: a substring of a line or command, ignoring case
	User     string // of the username or display name of the session's user
	Asset    string // of the asset's name or address
	Protocol string // exact, "" for any
	From     time.Time
	Until    time.Time
	// Within, when not nil, keeps the sessions of these users: the
	// supervision scope of who asks (ADR-0069).
	Within []uuid.UUID
}

func (f TextFilter) valid() bool {
	n := utf8.RuneCountInString(strings.TrimSpace(f.Query))
	if n < MinTextQuery || utf8.RuneCountInString(f.Query) > MaxTextQuery {
		return false
	}
	for _, s := range []string{f.Query, f.User, f.Asset} {
		if len(s) > MaxCommandFilter*4 || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
			return false
		}
	}
	if len(f.Protocol) > 20 || strings.ContainsRune(f.Protocol, 0) {
		return false
	}
	return f.From.IsZero() || f.Until.IsZero() || f.From.Before(f.Until)
}

// TextHit is one match in a session.
type TextHit struct {
	Kind    string // HitOutput or HitCommand
	Channel int
	At      time.Time
	// OffsetMS is where the replay of the channel shows the hit, nil when
	// the channel has no stored recording.
	OffsetMS *int64
	Text     string
}

// SessionMatch is a session (connection) with hits.
type SessionMatch struct {
	Connection   uuid.UUID
	User         uuid.UUID
	Username     string
	UserDisplay  string
	AssetName    string
	AssetAddress string
	AccountName  string
	Protocol     string
	AuthorizedAt time.Time
	StartedAt    *time.Time
	EndedAt      *time.Time
	// Hits counts every match of the session; Items holds the first
	// TextHitsPerSession in time order.
	Hits  int
	Items []TextHit
}

// TextSearch is one page of a search.
type TextSearch struct {
	Items []SessionMatch
	Next  string
	// Total counts the sessions found, up to MaxTextSessions.
	Total      int
	TotalExact bool
	// Pending counts the stored recordings not indexed yet.
	Pending int
}

// likePattern is f's query as an ILIKE pattern.
func likePattern(q string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(q) + "%"
}

const textHitsCTE = `WITH hits AS (
	SELECT r.connection_id, r.channel, 'output' AS kind, r.started_at + rt.at_ms * interval '1 millisecond' AS at,
		rt.at_ms, rt.text, rt.line AS seq
	FROM recording_text rt JOIN recordings r ON r.org_id = rt.org_id AND r.id = rt.recording_id
	WHERE rt.org_id = $1 AND rt.text ILIKE $2 ESCAPE '\'
	UNION ALL
	SELECT cm.connection_id, cm.channel, 'command', cm.started_at, NULL::bigint, cm.command, 0
	FROM commands cm WHERE cm.org_id = $1 AND cm.command ILIKE $2 ESCAPE '\')`

const textSessionFrom = ` FROM hits h
	JOIN connections c ON c.org_id = $1 AND c.id = h.connection_id
	LEFT JOIN users u ON u.id = c.user_id
	LEFT JOIN history_assets a ON a.org_id = c.org_id AND a.id = c.asset_id`

func textWhere(f TextFilter, args []any) (string, []any) {
	where := "TRUE"
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	has := func(column, p string) string { return "strpos(lower(" + column + "), lower(" + p + ")) > 0" }
	if f.User != "" {
		p := arg(f.User)
		where += " AND (" + has("u.username", p) + " OR " + has("u.display_name", p) + ")"
	}
	if f.Asset != "" {
		p := arg(f.Asset)
		where += " AND (" + has("a.name", p) + " OR " + has("a.address", p) + ")"
	}
	if f.Protocol != "" {
		where += " AND c.protocol = " + arg(f.Protocol)
	}
	if !f.From.IsZero() {
		where += " AND c.authorized_at >= " + arg(f.From)
	}
	if !f.Until.IsZero() {
		where += " AND c.authorized_at < " + arg(f.Until)
	}
	if f.Within != nil {
		where += " AND c.user_id = ANY(" + arg(f.Within) + ")"
	}
	return where, args
}

// SearchRecordings returns one page of the sessions of org whose recorded
// lines or commands contain f.Query, newest first, after the session at
// (zero: from the start), and audits the search as by's.
func (s *Service) SearchRecordings(ctx context.Context, org uuid.UUID, f TextFilter, by iam.User, session uuid.UUID,
	at CommandCursor, limit int) (TextSearch, error) {
	var out TextSearch
	if !s.searchable() {
		return out, ErrRecordingSearchOff
	}
	if !f.valid() {
		return out, ErrTextFilter
	}
	if limit <= 0 {
		limit = 20
	}
	limit = min(limit, 100)
	where, args := textWhere(f, []any{org, likePattern(f.Query)})
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, textHitsCTE+" SELECT count(*) FROM (SELECT DISTINCT c.id"+textSessionFrom+ // #nosec G202 -- constant fragments of textWhere, values bound
			" WHERE "+where+fmt.Sprintf(" LIMIT %d) n", MaxTextSessions+1), args...).Scan(&out.Total); err != nil {
			return err
		}
		if out.TotalExact = out.Total <= MaxTextSessions; !out.TotalExact {
			out.Total = MaxTextSessions
		}
		page, pargs := where, args
		if at.ID != uuid.Nil {
			pargs = append(append([]any(nil), args...), at.At, at.ID)
			page += fmt.Sprintf(" AND (c.authorized_at, c.id) < ($%d, $%d)", len(pargs)-1, len(pargs))
		}
		rows, err := tx.Query(ctx, textHitsCTE+` SELECT c.id, c.user_id, coalesce(u.username, ''), coalesce(u.display_name, ''),
			coalesce(a.name, ''), coalesce(a.address, ''),
			coalesce((SELECT ac.username FROM history_accounts ac WHERE ac.org_id = c.org_id AND ac.id = c.account_id), ''),
			c.protocol, c.authorized_at, c.started_at, c.ended_at, count(*)`+textSessionFrom+ // #nosec G202 -- constant fragments of textWhere, values bound
			" WHERE "+page+" GROUP BY c.id, u.username, u.display_name, a.name, a.address"+
			fmt.Sprintf(" ORDER BY c.authorized_at DESC, c.id DESC LIMIT %d", limit+1), pargs...)
		if err != nil {
			return err
		}
		out.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (SessionMatch, error) {
			var m SessionMatch
			return m, row.Scan(&m.Connection, &m.User, &m.Username, &m.UserDisplay, &m.AssetName, &m.AssetAddress,
				&m.AccountName, &m.Protocol, &m.AuthorizedAt, &m.StartedAt, &m.EndedAt, &m.Hits)
		})
		if err != nil {
			return err
		}
		if len(out.Items) > limit {
			out.Items = out.Items[:limit]
			last := out.Items[limit-1]
			out.Next = CommandCursor{At: last.AuthorizedAt, ID: last.Connection}.Encode()
		}
		if len(out.Items) > 0 {
			if err := s.textHits(ctx, tx, org, f, out.Items); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM recordings r WHERE r.org_id = $1 AND r.status = 'stored'
			AND NOT EXISTS (SELECT 1 FROM recording_text_state t WHERE t.org_id = r.org_id AND t.recording_id = r.id
			AND t.status <> 'indexing')`, org).Scan(&out.Pending); err != nil {
			return err
		}
		actor := audit.UserActor(by.ID, by.Username)
		data := map[string]any{"q": f.Query, "sessions": out.Total}
		for k, v := range map[string]string{"user": f.User, "asset": f.Asset, "protocol": f.Protocol} {
			if v != "" {
				data[k] = v
			}
		}
		if !f.From.IsZero() {
			data["from"] = f.From.UTC().Format(time.RFC3339)
		}
		if !f.Until.IsZero() {
			data["until"] = f.Until.UTC().Format(time.RFC3339)
		}
		ev := audit.Event{Schema: RecordingSearched, Org: org, Actor: &actor, Outcome: audit.Success, Data: data}
		if session != uuid.Nil {
			ev.SessionID = session.String()
		}
		return audit.Append(ctx, tx, ev)
	})
	return out, err
}

// textHits fills the first hits of each session of items.
func (s *Service) textHits(ctx context.Context, tx pgx.Tx, org uuid.UUID, f TextFilter, items []SessionMatch) error {
	ids := make([]uuid.UUID, len(items))
	for i, m := range items {
		ids[i] = m.Connection
	}
	rows, err := tx.Query(ctx, textHitsCTE+`, ranked AS (
		SELECT h.*, row_number() OVER (PARTITION BY h.connection_id ORDER BY h.at, h.kind DESC, h.seq) AS n
		FROM hits h WHERE h.connection_id = ANY($3))
		SELECT h.connection_id, h.kind, h.channel, h.at, h.text,
			CASE WHEN h.at_ms IS NOT NULL THEN h.at_ms
			WHEN rr.id IS NOT NULL THEN greatest(0, floor(extract(epoch FROM h.at - rr.started_at) * 1000))::bigint END
		FROM ranked h LEFT JOIN recordings rr ON rr.org_id = $1 AND rr.connection_id = h.connection_id
			AND rr.channel = h.channel AND rr.status = 'stored'
		WHERE h.n <= $4 ORDER BY h.connection_id, h.n`, org, likePattern(f.Query), ids, TextHitsPerSession)
	if err != nil {
		return err
	}
	defer rows.Close()
	at := make(map[uuid.UUID]int, len(items))
	for i, m := range items {
		at[m.Connection] = i
	}
	for rows.Next() {
		var conn uuid.UUID
		var h TextHit
		if err := rows.Scan(&conn, &h.Kind, &h.Channel, &h.At, &h.Text, &h.OffsetMS); err != nil {
			return err
		}
		if i, ok := at[conn]; ok {
			items[i].Items = append(items[i].Items, h)
		}
	}
	return rows.Err()
}

// ForgetText deletes the text of every recording of org and its states,
// so that nothing is searchable (and, with search on, everything is
// indexed again). It needs the login that owns the schema.
func ForgetText(ctx context.Context, db interface {
	InOrgAsOwner(ctx context.Context, org uuid.UUID, fn func(pgx.Tx) error) error
}, org uuid.UUID) (lines int64, err error) {
	err = db.InOrgAsOwner(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM recording_text WHERE org_id = $1", org)
		if err != nil {
			return purgeError(err)
		}
		lines = tag.RowsAffected()
		if _, err := tx.Exec(ctx, "DELETE FROM recording_text_state WHERE org_id = $1", org); err != nil {
			return purgeError(err)
		}
		return audit.Append(ctx, tx, audit.Event{
			Schema: RecordingTextForgotten, Org: org, Outcome: audit.Success,
			Actor: &audit.Actor{Type: audit.ActorSystem, Display: "recording search"},
			Data:  map[string]any{"text_lines_deleted": lines},
		})
	})
	return lines, err
}
