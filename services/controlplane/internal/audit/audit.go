// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package audit records audit events (EP-AUD-01, ADR-0021).
//
// An event is written in the same transaction as the change it describes,
// so a change is never committed without its event, nor an event without
// its change. Events are kept per organization in a hash chain: each
// envelope carries its sequence number and the SHA-256 of the previous
// envelope, and the stored hash is the SHA-256 of the exact envelope
// bytes. Rewriting, removing or reordering a stored event breaks the
// chain, which Verify detects. Installation-level events (logins, users,
// organizations) belong to the system organization.
//
// The application role may only insert and read events; nothing updates or
// deletes them. Events never carry credentials, tokens or secrets.
package audit

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Schemas emitted by the control plane (docs/architecture/API-AND-EVENTS.md).
const (
	LoginSucceeded = "bastionos.audit.auth.login.succeeded/v1"
	LoginFailed    = "bastionos.audit.auth.login.failed/v1"
	Logout         = "bastionos.audit.auth.logout/v1"
	AdminChange    = "bastionos.audit.admin.change/v1"
)

// Outcomes.
const (
	Success = "success"
	Failure = "failure"
)

// Actor types.
const (
	ActorUser      = "user"
	ActorAnonymous = "anonymous"
	ActorSystem    = "system"
	// ActorGuest is someone without an account who joined a shared
	// session through a link (ADR-0123): ID is the invitation's.
	ActorGuest = "guest"
)

// Actor is who caused an event.
type Actor struct {
	Type    string `json:"type"`
	ID      string `json:"id,omitempty"`
	Display string `json:"display,omitempty"`
}

// UserActor is the actor for a user.
func UserActor(id uuid.UUID, username string) Actor {
	return Actor{Type: ActorUser, ID: id.String(), Display: username}
}

type ctxKey int

const (
	actorKey ctxKey = iota
	correlationKey
)

// WithActor returns ctx carrying the actor of the changes made with it.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorKey, a)
}

// ActorFrom returns the actor carried by ctx; without one, changes are
// attributed to the system.
func ActorFrom(ctx context.Context) Actor {
	if a, ok := ctx.Value(actorKey).(Actor); ok {
		return a
	}
	return Actor{Type: ActorSystem, Display: "controlplane"}
}

// WithCorrelation returns ctx carrying a correlation identifier, such as
// the request ID, copied into each event.
func WithCorrelation(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, correlationKey, id)
}

// CorrelationFrom returns the correlation ID of ctx, "" when none.
func CorrelationFrom(ctx context.Context) string {
	id, _ := ctx.Value(correlationKey).(string)
	return id
}

// Event is what a producer records. Actor and correlation come from the
// context unless Actor is set.
type Event struct {
	Schema    string
	Org       uuid.UUID // store.SystemOrgID for installation-level events
	Actor     *Actor
	SessionID string
	Target    map[string]string
	Outcome   string
	Data      map[string]any
	// CorrelationID, when set, is recorded instead of the context's.
	CorrelationID string
}

// Change is the Data of an AdminChange event: the resource, the action and
// the names of the fields that changed (never their values when they may
// be personal or secret).
func Change(resource, action string, id any, extra map[string]any) map[string]any {
	d := map[string]any{"resource": resource, "action": action, "resource_id": fmt.Sprint(id)}
	for k, v := range extra {
		d[k] = v
	}
	return d
}

// Chain links an event to its predecessor in the organization's chain.
type Chain struct {
	Seq      int64  `json:"seq"`
	PrevHash string `json:"prev_hash"`
}

// Envelope is the stored and exported form of an event. Field order is
// fixed; the stored bytes are what the chain hashes.
type Envelope struct {
	ID            uuid.UUID         `json:"id"`
	Schema        string            `json:"schema"`
	Time          string            `json:"time"`
	OrgID         uuid.UUID         `json:"org_id"`
	Source        string            `json:"source"`
	CorrelationID string            `json:"correlation_id,omitempty"`
	SessionID     string            `json:"session_id,omitempty"`
	Actor         Actor             `json:"actor"`
	Target        map[string]string `json:"target,omitempty"`
	Outcome       string            `json:"outcome"`
	Data          map[string]any    `json:"data,omitempty"`
	Chain         Chain             `json:"chain"`
}

// Source is the producer named in envelopes.
const Source = "controlplane"

// MaxEnvelope bounds one event (the column has the same check).
const MaxEnvelope = 64 << 10

var schemaRE = regexp.MustCompile(`^bastionos\.audit\.[a-z0-9_]+(\.[a-z0-9_]+)+/v[0-9]+$`)

// GenesisHash is the prev_hash of the first event of a chain.
var GenesisHash = "sha256:" + hex.EncodeToString(make([]byte, sha256.Size))

func hashString(h []byte) string { return "sha256:" + hex.EncodeToString(h) }

// now is replaced in tests.
var now = time.Now

// Append records ev in tx, which must be a store transaction (any scope).
// Call it last in the transaction: it serializes the organization's
// chain until commit.
func Append(ctx context.Context, tx pgx.Tx, ev Event) error {
	return AppendAll(ctx, tx, []Event{ev})
}

// AppendAll records evs, all of one organization, in tx as consecutive
// events of its chain, in their order: the same events Append would
// record one by one, with one turn of the chain's lock and one insert.
// Call it last in the transaction, like Append.
func AppendAll(ctx context.Context, tx pgx.Tx, evs []Event) error {
	if len(evs) == 0 {
		return nil
	}
	org := evs[0].Org
	for _, ev := range evs {
		if !schemaRE.MatchString(ev.Schema) || ev.Org == uuid.Nil || (ev.Outcome != Success && ev.Outcome != Failure) {
			return fmt.Errorf("audit: invalid event %q", ev.Schema)
		}
		if ev.Org != org {
			return fmt.Errorf("audit: events of several organizations in one append")
		}
	}
	ctxActor := ActorFrom(ctx)
	correlation, _ := ctx.Value(correlationKey).(string)

	// Events live in their organization's scope (row-level security). The
	// transaction may run in another scope: switch for the insert only.
	var prevScope string
	if err := tx.QueryRow(ctx, "SELECT coalesce(current_setting('bastionos.org_id', true), '')").Scan(&prevScope); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('bastionos.org_id', $1, true)", org.String()); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "bastionos:audit:"+org.String()); err != nil {
		return err
	}
	seq, prevHash := int64(0), GenesisHash
	var prev []byte
	err := tx.QueryRow(ctx, "SELECT seq, hash FROM audit_events WHERE org_id = $1 ORDER BY seq DESC LIMIT 1", org).
		Scan(&seq, &prev)
	switch {
	case err == nil:
		prevHash = hashString(prev)
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	rows := make([][]any, 0, len(evs))
	for _, ev := range evs {
		actor := ctxActor
		if ev.Actor != nil {
			actor = *ev.Actor
		}
		seq++
		env := Envelope{
			ID: uuid.Must(uuid.NewV7()), Schema: ev.Schema, Time: now().UTC().Format("2006-01-02T15:04:05.000Z07:00"),
			OrgID: ev.Org, Source: Source, SessionID: ev.SessionID, Actor: actor,
			Target: ev.Target, Outcome: ev.Outcome, Data: ev.Data, CorrelationID: cmp.Or(ev.CorrelationID, correlation),
			Chain: Chain{Seq: seq, PrevHash: prevHash},
		}
		raw, err := json.Marshal(env)
		if err != nil {
			return err
		}
		if len(raw) > MaxEnvelope {
			return fmt.Errorf("audit: %s event of %d bytes exceeds %d", ev.Schema, len(raw), MaxEnvelope)
		}
		sum := sha256.Sum256(raw)
		prevHash = hashString(sum[:])
		rows = append(rows, []any{ev.Org, seq, env.ID, ev.Schema, env.Time, raw, sum[:]})
	}
	// One statement for many rows (COPY is refused on a table with
	// row-level security), in chunks well under the parameter limit.
	for len(rows) > 0 {
		chunk := rows[:min(len(rows), 1000)]
		rows = rows[len(chunk):]
		var q strings.Builder
		q.WriteString("INSERT INTO audit_events (org_id, seq, id, schema, time, envelope, hash) VALUES ")
		args := make([]any, 0, 7*len(chunk))
		for i, r := range chunk {
			if i > 0 {
				q.WriteString(", ")
			}
			n := 7 * i
			fmt.Fprintf(&q, "($%d, $%d, $%d, $%d, $%d, $%d, $%d)", n+1, n+2, n+3, n+4, n+5, n+6, n+7)
			args = append(args, r...)
		}
		if _, err := tx.Exec(ctx, q.String(), args...); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, "SELECT set_config('bastionos.org_id', $1, true)", prevScope)
	return err
}

// Write records ev in its own transaction, for events that accompany no
// change, such as a refused login.
func Write(ctx context.Context, db *store.DB, ev Event) error {
	return db.InOrg(ctx, ev.Org, func(tx pgx.Tx) error { return Append(ctx, tx, ev) })
}

// Store reads an installation's audit events.
type Store struct{ db *store.DB }

// NewStore returns a store on db.
func NewStore(db *store.DB) *Store { return &Store{db: db} }

// List is List on the store's database.
func (s *Store) List(ctx context.Context, org uuid.UUID, before int64, limit int) ([]Record, int64, error) {
	return List(ctx, s.db, org, before, limit)
}

// Search is Search on the store's database.
func (s *Store) Search(ctx context.Context, org uuid.UUID, f Filter, before int64, limit int) ([]Record, int64, error) {
	return Search(ctx, s.db, org, f, before, limit)
}

// Summarize is Summarize on the store's database.
func (s *Store) Summarize(ctx context.Context, org uuid.UUID, days int, loc *time.Location, now time.Time) (Summary, error) {
	return Summarize(ctx, s.db, org, days, loc, now)
}

// Verify is Verify on the store's database.
func (s *Store) Verify(ctx context.Context, org uuid.UUID) (int64, error) {
	return Verify(ctx, s.db, org)
}

// Record is a stored event.
type Record struct {
	Seq      int64
	Envelope json.RawMessage
	Hash     string
}

// Categories of events, for searches (EP-AUD-02): each is a set of
// schema patterns.
var categories = map[string][]string{
	"auth": {"bastionos.audit.auth.%"},
	// admin: changes, and the sources and syncs of Infrastructure
	// Discovery (ADR-0078).
	"admin": {"bastionos.audit.admin.%", "bastionos.audit.infrastructure_discovery.%"},
	// access: connection decisions, and what grants access (the requests
	// and approvals of Access Workflow, ADR-0075) or reviews it (the
	// recertifications of Compliance Center, ADR-0079), and the findings
	// on it of Security Intelligence (ADR-0087).
	"access": {"bastionos.audit.access.%", "bastionos.audit.access_workflow.%", "bastionos.audit.compliance_center.%",
		"bastionos.audit.security_intelligence.%"},
	"session":   {"bastionos.audit.session.started/%", "bastionos.audit.session.ended/%", "bastionos.audit.session.terminated/%"},
	"command":   {"bastionos.audit.session.command/%", "bastionos.audit.session.commands.exported/%", "bastionos.audit.session.command_review/%"},
	"transfer":  {"bastionos.audit.transfer.%"},
	"recording": {"bastionos.audit.recording.%"},
}

// ValidCategory reports whether c is a search category.
func ValidCategory(c string) bool { _, ok := categories[c]; return ok }

// Categories lists the search categories, sorted.
func Categories() []string {
	out := make([]string, 0, len(categories))
	for c := range categories {
		out = append(out, c)
	}
	slices.Sort(out)
	return out
}

// InCategory reports whether an event of schema belongs to category c.
func InCategory(schema, c string) bool {
	for _, p := range categories[c] {
		if strings.HasPrefix(schema, strings.TrimSuffix(p, "%")) {
			return true
		}
	}
	return false
}

// Filter narrows a search; the zero value matches every event.
type Filter struct {
	Category string    // a key of categories, "" for all
	Outcome  string    // Success, Failure or ""
	ActorID  string    // the actor's id, "" for any
	From     time.Time // inclusive, zero for no bound
	Until    time.Time // exclusive, zero for no bound
}

// List returns up to limit events of org, newest first, older than the
// sequence number before (0: from the newest). next is the cursor of the
// following page, 0 when there is none.
func List(ctx context.Context, db *store.DB, org uuid.UUID, before int64, limit int) (out []Record, next int64, err error) {
	return Search(ctx, db, org, Filter{}, before, limit)
}

// Search is List narrowed by f. Category and time use the table's columns;
// outcome and actor are read from the stored envelope.
func Search(ctx context.Context, db *store.DB, org uuid.UUID, f Filter, before int64, limit int) (out []Record, next int64, err error) {
	if before <= 0 {
		before = 1<<63 - 1
	}
	where := "org_id = $1 AND seq < $2"
	args := []any{org, before}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if f.Category != "" {
		pats, ok := categories[f.Category]
		if !ok {
			return nil, 0, fmt.Errorf("audit: unknown category %q", f.Category)
		}
		where += " AND schema LIKE ANY(" + arg(pats) + ")"
	}
	if !f.From.IsZero() {
		where += " AND time >= " + arg(f.From)
	}
	if !f.Until.IsZero() {
		where += " AND time < " + arg(f.Until)
	}
	if f.Outcome != "" {
		where += " AND convert_from(envelope, 'UTF8')::jsonb->>'outcome' = " + arg(f.Outcome)
	}
	if f.ActorID != "" {
		where += " AND convert_from(envelope, 'UTF8')::jsonb->'actor'->>'id' = " + arg(f.ActorID)
	}
	err = db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT seq, envelope, hash FROM audit_events
			WHERE `+where+` ORDER BY seq DESC LIMIT `+arg(limit+1), args...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Record, error) {
			var r Record
			var raw, h []byte
			err := row.Scan(&r.Seq, &raw, &h)
			r.Envelope, r.Hash = raw, hashString(h)
			return r, err
		})
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].Seq
	}
	return out, next, nil
}

// columnsMatch reports whether an event's schema and time columns hold
// the envelope's schema and time. The envelope's time has milliseconds and
// the column microseconds: they are compared as instants, whatever the
// time zone either is written in.
func columnsMatch(env Envelope, schema string, at time.Time) bool {
	t, err := time.Parse(time.RFC3339Nano, env.Time)
	return err == nil && env.Schema == schema && t.Equal(at)
}

// ErrBroken is returned by Verify when the chain was tampered with.
var ErrBroken = errors.New("audit chain broken")

// Verify walks org's chain from the first event and returns the number of
// events checked. It fails with ErrBroken at the first event whose bytes,
// hash, sequence number or link does not match, and when the chain no
// longer starts at 1: a prefix removed by retention (ADR-0063) is only
// accepted by VerifyIntegrity, against a signed checkpoint.
func Verify(ctx context.Context, db *store.DB, org uuid.UUID) (int64, error) {
	first, last, err := verifyChain(ctx, db, org)
	if err == nil && first > 1 {
		return last, fmt.Errorf("%w: events before %d are missing (retention is verified with the checkpoint keys)", ErrBroken, first)
	}
	return last, err
}

// verifyChain walks org's chain from its first stored event and returns
// the sequence numbers of the first and last events (0, 0 when there are
// none). When the first is not 1, a prefix was purged: its link to the
// purged event cannot be checked, the rest of the chain is.
func verifyChain(ctx context.Context, db *store.DB, org uuid.UUID) (first, last int64, err error) {
	err = db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT seq, id, schema, time, envelope, hash FROM audit_events WHERE org_id = $1 ORDER BY seq", org)
		if err != nil {
			return err
		}
		defer rows.Close()
		prev := GenesisHash
		for rows.Next() {
			var seq int64
			var id uuid.UUID
			var schema string
			var at time.Time
			var raw, h []byte
			if err := rows.Scan(&seq, &id, &schema, &at, &raw, &h); err != nil {
				return err
			}
			sum := sha256.Sum256(raw)
			var env Envelope
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if first == 0 && seq >= 1 {
				first, last = seq, seq-1
			}
			switch {
			case seq != last+1:
				return fmt.Errorf("%w: sequence %d follows %d", ErrBroken, seq, last)
			case !bytes.Equal(sum[:], h):
				return fmt.Errorf("%w: event %d does not match its hash", ErrBroken, seq)
			case dec.Decode(&env) != nil:
				return fmt.Errorf("%w: event %d is not an envelope", ErrBroken, seq)
			}
			if seq == first && seq > 1 {
				prev = env.Chain.PrevHash // the purged event's hash
			}
			if env.Chain.Seq != seq || env.Chain.PrevHash != prev || env.ID != id || env.OrgID != org {
				return fmt.Errorf("%w: event %d is not linked to its predecessor", ErrBroken, seq)
			}
			// The schema and time columns are what searches, exports and
			// retention select on: they must say what the signed envelope
			// says, or an event could be hidden or purged early by editing
			// them alone.
			if !columnsMatch(env, schema, at) {
				return fmt.Errorf("%w: event %d's schema or time column differs from its envelope", ErrBroken, seq)
			}
			prev, last = hashString(h), seq
		}
		return rows.Err()
	})
	return first, last, err
}
