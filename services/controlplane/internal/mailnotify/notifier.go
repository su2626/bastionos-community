// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mailnotify

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/auditexport"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
)

// The Access Workflow module's events (premium), read when it runs.
const (
	workflowCreated = "bastionos.audit.access_workflow.request.created/v1"
	workflowGranted = "bastionos.audit.access_workflow.request.granted/v1"
	workflowDenied  = "bastionos.audit.access_workflow.request.denied/v1"
)

// schemas are the audit events read.
var schemas = []string{connect.SessionCommand, connect.SessionTerminated, audit.LoginFailed, panicmode.Frozen,
	auditexport.ExportFailing, connect.CommandReviewEvent, connect.ConnectionReviewEvent, access.PolicyEnding,
	workflowCreated, workflowGranted, workflowDenied}

// Pace and limits.
const (
	// Tick is how often the events are read and the outbox sent.
	Tick = 15 * time.Second
	// leaseFor is how long a control plane holds the sending.
	leaseFor = 2 * time.Minute
	// LoginWindow and LoginThreshold make a burst of failed sign-ins:
	// one e-mail per burst.
	LoginWindow    = 10 * time.Minute
	LoginThreshold = 5
	// pendingWindow: a pending review older than this when first seen
	// (the relay was off) is not announced.
	pendingWindow = time.Hour
	// grantedSlack lets a policy created in a transaction that committed
	// late still be seen.
	grantedSlack = 10 * time.Minute
	batch        = 200
	// maxRecipients bounds the e-mails of one event.
	maxRecipients = 200
	keepSent      = 7 * 24 * time.Hour
)

// Run reads the events and sends the e-mails every Tick until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(Tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := s.Pass(ctx); err != nil && ctx.Err() == nil {
			s.log(ctx, "e-mail notifications pass failed", "error", err)
		}
	}
}

func (s *Service) claim(ctx context.Context) (bool, error) {
	ok := false
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE smtp_settings SET lease_owner = $1, lease_until = $2
			WHERE lease_until IS NULL OR lease_until < $3 OR lease_owner = $1`, s.Instance, s.now().Add(leaseFor), s.now())
		ok = err == nil && tag.RowsAffected() == 1
		return err
	})
	return ok, err
}

func (s *Service) release(ctx context.Context) {
	_ = s.db.InSystem(context.WithoutCancel(ctx), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE smtp_settings SET lease_owner = NULL, lease_until = NULL WHERE lease_owner = $1", s.Instance)
		return err
	})
}

type org struct {
	id   uuid.UUID
	name string
}

func (s *Service) orgs(ctx context.Context) ([]org, error) {
	var out []org
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id, display_name FROM organizations WHERE status = 'active' ORDER BY id")
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (org, error) {
			var o org
			return o, r.Scan(&o.id, &o.name)
		})
		return err
	})
	return out, err
}

// Pass reads what happened since the last pass and sends what is due.
// With the relay off, nothing is queued and the cursors keep up, so that
// turning it on does not send the past.
func (s *Service) Pass(ctx context.Context) error {
	ok, err := s.claim(ctx)
	if err != nil || !ok {
		return err
	}
	defer s.release(ctx)
	st, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	orgs, err := s.orgs(ctx)
	if err != nil {
		return err
	}
	for _, o := range orgs {
		if err := s.notifyOrg(ctx, o, st); err != nil {
			return err
		}
	}
	if !st.Enabled {
		return nil
	}
	return s.deliver(ctx, st, orgs)
}

type cursor struct {
	seq        int64
	policiesAt time.Time
	loginAt    *time.Time
}

// notifyOrg queues the e-mails of o's events after its cursor.
func (s *Service) notifyOrg(ctx context.Context, o org, st Settings) error {
	return s.db.InOrg(ctx, o.id, func(tx pgx.Tx) error {
		now := s.now()
		var last int64
		if err := tx.QueryRow(ctx, "SELECT coalesce(max(seq), 0) FROM audit_events WHERE org_id = $1", o.id).Scan(&last); err != nil {
			return err
		}
		var c cursor
		err := tx.QueryRow(ctx, "SELECT audit_seq, policies_at, login_alert_at FROM notification_cursors WHERE org_id = $1 FOR UPDATE",
			o.id).Scan(&c.seq, &c.policiesAt, &c.loginAt)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !st.Enabled) {
			// First pass, or the relay is off: from now on.
			_, err := tx.Exec(ctx, `INSERT INTO notification_cursors (org_id, audit_seq, policies_at) VALUES ($1, $2, $3)
				ON CONFLICT (org_id) DO UPDATE SET audit_seq = EXCLUDED.audit_seq, policies_at = EXCLUDED.policies_at`, o.id, last, now)
			return err
		}
		if err != nil {
			return err
		}
		rules, err := rulesTx(ctx, tx, o.id)
		if err != nil {
			return err
		}
		p := &orgPass{s: s, tx: tx, org: o, st: st, rules: rules, now: now, cur: c, names: map[string]string{}}
		evs, err := p.events(ctx, c.seq, last)
		if err != nil {
			return err
		}
		seq := last
		if len(evs) == batch {
			seq = evs[len(evs)-1].seq // the rest at the next pass
		}
		for _, e := range evs {
			if err := p.event(ctx, e); err != nil {
				return err
			}
		}
		if err := p.pendingReviews(ctx); err != nil {
			return err
		}
		if err := p.policies(ctx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM notification_sent WHERE org_id = $1 AND at < $2", o.id, now.Add(-keepSent)); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE notification_cursors SET audit_seq = $2, policies_at = $3, login_alert_at = $4 WHERE org_id = $1`,
			o.id, seq, now, p.cur.loginAt)
		return err
	})
}

type orgPass struct {
	s     *Service
	tx    pgx.Tx
	org   org
	st    Settings
	rules []Rule
	now   time.Time
	cur   cursor
	names map[string]string
}

type event struct {
	seq    int64
	schema string
	time   time.Time
	env    struct {
		Actor struct {
			Type    string `json:"type"`
			ID      string `json:"id"`
			Display string `json:"display"`
		} `json:"actor"`
		Target  map[string]string `json:"target"`
		Outcome string            `json:"outcome"`
		Data    map[string]any    `json:"data"`
	}
}

func (p *orgPass) events(ctx context.Context, after, last int64) ([]event, error) {
	rows, err := p.tx.Query(ctx, `SELECT seq, schema, time, envelope FROM audit_events
		WHERE org_id = $1 AND seq > $2 AND seq <= $3 AND schema = ANY($4) ORDER BY seq LIMIT $5`, p.org.id, after, last, schemas, batch)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (event, error) {
		var e event
		var raw []byte
		if err := r.Scan(&e.seq, &e.schema, &e.time, &raw); err != nil {
			return e, err
		}
		return e, json.Unmarshal(raw, &e.env)
	})
}

func str(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

func strs(m map[string]any, k string) []string {
	list, _ := m[k].([]any)
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// event turns one audit event into its notice, if any, and queues it.
func (p *orgPass) event(ctx context.Context, e event) error {
	env := e.env
	n := notice{at: e.time, org: p.org.name, actorID: env.Actor.ID}
	user := func(id string) string { return p.userName(ctx, id) }
	switch e.schema {
	case connect.SessionCommand:
		switch str(env.Data, "policy_action") {
		case "deny":
			n.event = EventCommandDenied
		case "alert":
			n.event = EventCommandAlert
		default:
			return nil
		}
		n.person = user(env.Actor.ID)
		n.command, n.policy, n.path = oneLine(str(env.Data, "command"), 200), str(env.Data, "policy_name"), "/admin/commands"
		p.target(ctx, &n, env.Target)
	case connect.SessionTerminated:
		n.event, n.actor, n.path = EventSessionTerminated, env.Actor.Display, "/admin/sessions"
		if id := str(env.Data, "user_id"); id != "" {
			n.person, n.subjects = user(id), []string{id}
		}
		p.target(ctx, &n, env.Target)
	case audit.LoginFailed:
		return p.logins(ctx, e)
	case panicmode.Frozen:
		n.event, n.actor, n.path = EventPanic, env.Actor.Display, "/panic"
		p.target(ctx, &n, env.Target)
	case auditexport.ExportFailing:
		n.event, n.name, n.path = EventAuditExportFailing, str(env.Data, "name"), "/admin/audit-export"
	case connect.CommandReviewEvent, connect.ConnectionReviewEvent:
		status := str(env.Data, "status")
		if status != "approved" && status != "denied" && status != "expired" {
			return nil
		}
		n.event, n.status, n.comment = EventReviewDecided, status, str(env.Data, "comment")
		requester := str(env.Data, "requester_id")
		if requester != "" {
			n.actor = env.Actor.Display // the reviewer
		} else if env.Actor.Type == audit.ActorUser {
			requester = env.Actor.ID
		}
		if requester == "" {
			return nil
		}
		n.subjects, n.person = []string{requester}, user(requester)
		n.command, n.policy = oneLine(str(env.Data, "command"), 200), str(env.Data, "policy_name")
		p.target(ctx, &n, env.Target)
	case access.PolicyEnding:
		n.event, n.name, n.path = EventAccessEnding, str(env.Data, "name"), "/"
		n.subjects, n.groups = strs(env.Data, "users"), strs(env.Data, "groups")
		if t, err := time.Parse(time.RFC3339, str(env.Data, "valid_until")); err == nil {
			n.until = &t
		}
	case workflowCreated:
		n.event, n.person, n.path = EventAccessRequest, env.Actor.Display, "/requests"
		n.asset, n.account, n.comment = str(env.Data, "asset"), str(env.Data, "account"), str(env.Data, "reason")
	case workflowGranted, workflowDenied:
		n.event, n.path = EventAccessGranted, "/"
		if e.schema == workflowDenied {
			n.event, n.comment, n.path = EventAccessDenied, str(env.Data, "comment"), "/requests"
		}
		requester := str(env.Data, "requester_id")
		if requester == "" {
			return nil
		}
		n.subjects, n.person, n.actor = []string{requester}, user(requester), env.Actor.Display
		if t, err := time.Parse(time.RFC3339, str(env.Data, "valid_until")); err == nil {
			n.until = &t
		}
		p.target(ctx, &n, env.Target)
	default:
		return nil
	}
	return p.queue(ctx, n)
}

// target names the asset and the account an event's target holds.
func (p *orgPass) target(ctx context.Context, n *notice, t map[string]string) {
	if id, err := uuid.Parse(t["account_id"]); err == nil {
		var acc, asset string
		if err := p.tx.QueryRow(ctx, `SELECT a.username, s.name FROM history_accounts a JOIN history_assets s ON s.org_id = a.org_id AND s.id = a.asset_id
			WHERE a.org_id = $1 AND a.id = $2`, p.org.id, id).Scan(&acc, &asset); err == nil {
			n.account, n.asset = acc, asset
			return
		}
	}
	if id, err := uuid.Parse(t["asset_id"]); err == nil {
		var asset string
		if err := p.tx.QueryRow(ctx, "SELECT name FROM history_assets WHERE org_id = $1 AND id = $2", p.org.id, id).Scan(&asset); err == nil {
			n.asset = asset
		}
	}
}

// userName is a user's display name and user name.
func (p *orgPass) userName(ctx context.Context, id string) string {
	if v, ok := p.names[id]; ok {
		return v
	}
	uid, err := uuid.Parse(id)
	if err != nil {
		return ""
	}
	var display, username string
	if err := p.tx.QueryRow(ctx, "SELECT display_name, username FROM users WHERE id = $1", uid).Scan(&display, &username); err != nil {
		return ""
	}
	v := display + " (" + username + ")"
	p.names[id] = v
	return v
}

// logins tells of a burst of failed sign-ins once: at least
// LoginThreshold in LoginWindow up to e, none told in the window before.
func (p *orgPass) logins(ctx context.Context, e event) error {
	if p.cur.loginAt != nil && e.time.Sub(*p.cur.loginAt) < LoginWindow {
		return nil
	}
	var count int
	if err := p.tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE org_id = $1 AND schema = $2 AND time > $3 AND seq <= $4`,
		p.org.id, audit.LoginFailed, e.time.Add(-LoginWindow), e.seq).Scan(&count); err != nil {
		return err
	}
	if count < LoginThreshold {
		return nil
	}
	at := e.time
	p.cur.loginAt = &at
	return p.queue(ctx, notice{event: EventLoginFailures, at: e.time, org: p.org.name, count: count, path: "/admin/audit/logins"})
}

// announced records that kind/ref is told; false when it already was.
func (p *orgPass) announced(ctx context.Context, kind string, ref uuid.UUID) (bool, error) {
	tag, err := p.tx.Exec(ctx, `INSERT INTO notification_sent (org_id, kind, ref, at) VALUES ($1, $2, $3, $4)
		ON CONFLICT DO NOTHING`, p.org.id, kind, ref, p.now)
	return err == nil && tag.RowsAffected() == 1, err
}

func ids(list []uuid.UUID) []string {
	out := make([]string, len(list))
	for i, id := range list {
		out[i] = id.String()
	}
	return out
}

type pending struct {
	id         uuid.UUID
	user       uuid.UUID
	command    string
	policy     string
	account    uuid.UUID
	users      []uuid.UUID
	groups     []uuid.UUID
	created    time.Time
	connection bool
}

func (p *orgPass) pendingOf(ctx context.Context, sql string, connection bool) ([]pending, error) {
	rows, err := p.tx.Query(ctx, sql, p.org.id, p.now, p.now.Add(-pendingWindow), batch)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (pending, error) {
		x := pending{connection: connection}
		return x, r.Scan(&x.id, &x.user, &x.command, &x.policy, &x.account, &x.users, &x.groups, &x.created)
	})
}

// pendingReviews tells the reviewers of the commands and connections
// waiting for them, once each.
func (p *orgPass) pendingReviews(ctx context.Context) error {
	list, err := p.pendingOf(ctx, `SELECT r.id, r.user_id, r.command, r.policy_name, c.account_id, r.review_users, r.review_groups,
			r.created_at
		FROM command_reviews r JOIN connections c ON c.org_id = r.org_id AND c.id = r.connection_id
		WHERE r.org_id = $1 AND r.status = 'pending' AND r.expires_at > $2 AND r.created_at > $3
		  AND NOT EXISTS (SELECT 1 FROM notification_sent n WHERE n.org_id = r.org_id AND n.kind = 'command_review' AND n.ref = r.id)
		ORDER BY r.created_at LIMIT $4`, false)
	if err != nil {
		return err
	}
	conns, err := p.pendingOf(ctx, `SELECT r.id, r.user_id, '', '', r.account_id, r.review_users, r.review_groups, r.created_at
		FROM connection_reviews r
		WHERE r.org_id = $1 AND r.status = 'pending' AND r.expires_at > $2 AND r.created_at > $3
		  AND NOT EXISTS (SELECT 1 FROM notification_sent n WHERE n.org_id = r.org_id AND n.kind = 'connection_review' AND n.ref = r.id)
		ORDER BY r.created_at LIMIT $4`, true)
	if err != nil {
		return err
	}
	for _, x := range append(list, conns...) {
		kind, n := "command_review", notice{event: EventCommandReview, path: "/command-reviews"}
		if x.connection {
			kind, n = "connection_review", notice{event: EventConnectionReview, path: "/approvals"}
		}
		if ok, err := p.announced(ctx, kind, x.id); err != nil || !ok {
			if err != nil {
				return err
			}
			continue
		}
		n.at, n.org, n.actorID = x.created, p.org.name, x.user.String()
		n.person, n.command, n.policy = p.userName(ctx, x.user.String()), oneLine(x.command, 200), x.policy
		n.reviewers, n.revGroups = ids(x.users), ids(x.groups)
		p.target(ctx, &n, map[string]string{"account_id": x.account.String()})
		if err := p.queue(ctx, n); err != nil {
			return err
		}
	}
	return nil
}

// policies tells the members of the access policies granted or ended
// since the last pass. Policies of a premium module (managed_by) are
// granted by their module, which tells of them; their end is told here.
func (p *orgPass) policies(ctx context.Context) error {
	type pol struct {
		id      uuid.UUID
		name    string
		until   *time.Time
		granted bool
	}
	rows, err := p.tx.Query(ctx, `SELECT id, name, valid_until, true FROM access_policies
		WHERE org_id = $1 AND effect = 'allow' AND status = 'active' AND managed_by IS NULL
		  AND created_at > $2 AND (valid_until IS NULL OR valid_until > $3)
		  AND NOT EXISTS (SELECT 1 FROM notification_sent n WHERE n.org_id = $1 AND n.kind = 'access_granted' AND n.ref = access_policies.id)
		UNION ALL
		SELECT id, name, valid_until, false FROM access_policies
		WHERE org_id = $1 AND effect = 'allow' AND status = 'active' AND valid_until > $4 AND valid_until <= $3
		LIMIT $5`, p.org.id, p.cur.policiesAt.Add(-grantedSlack), p.now, p.cur.policiesAt, batch)
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pol, error) {
		var x pol
		return x, r.Scan(&x.id, &x.name, &x.until, &x.granted)
	})
	if err != nil {
		return err
	}
	for _, x := range list {
		n := notice{event: EventAccessExpired, at: p.now, org: p.org.name, name: x.name, until: x.until, path: "/"}
		if x.granted {
			ok, err := p.announced(ctx, "access_granted", x.id)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			n.event = EventAccessGranted
		}
		rows, err := p.tx.Query(ctx, `SELECT user_id, group_id FROM access_policy_subjects WHERE org_id = $1 AND policy_id = $2`,
			p.org.id, x.id)
		if err != nil {
			return err
		}
		subjects, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) ([2]*uuid.UUID, error) {
			var u, g *uuid.UUID
			err := r.Scan(&u, &g)
			return [2]*uuid.UUID{u, g}, err
		})
		if err != nil {
			return err
		}
		for _, sg := range subjects {
			if sg[0] != nil {
				n.subjects = append(n.subjects, sg[0].String())
			}
			if sg[1] != nil {
				n.groups = append(n.groups, sg[1].String())
			}
		}
		if err := p.queue(ctx, n); err != nil {
			return err
		}
	}
	return nil
}

type recipient struct {
	address string
	lang    string
}

// recipients resolves who n goes to under rule r.
func (p *orgPass) recipients(ctx context.Context, r Rule, n notice) ([]recipient, error) {
	var users, groups []string
	if r.ToSubject {
		users, groups = append(users, n.subjects...), append(groups, n.groups...)
	}
	if r.ToReviewers {
		users, groups = append(users, n.reviewers...), append(groups, n.revGroups...)
	}
	users = append(users, ids(r.Users)...)
	groups = append(groups, ids(r.Groups)...)
	if r.ToAdmins {
		rows, err := p.tx.Query(ctx, `SELECT user_id FROM role_bindings WHERE org_id = $1 AND role = 'org_admin' AND user_id IS NOT NULL
			UNION SELECT m.user_id FROM role_bindings b JOIN group_members m ON m.org_id = b.org_id AND m.group_id = b.group_id
			WHERE b.org_id = $1 AND b.role = 'org_admin'`, p.org.id)
		if err != nil {
			return nil, err
		}
		admins, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return nil, err
		}
		for _, id := range ids(admins) {
			// An administrator is not told of their own act.
			if id != n.actorID {
				users = append(users, id)
			}
		}
	}
	var out []recipient
	seen := map[string]bool{}
	add := func(addr, lang string) {
		addr = strings.ToLower(addr)
		if !seen[addr] && ValidAddress(addr) && len(out) < maxRecipients {
			seen[addr] = true
			out = append(out, recipient{addr, lang})
		}
	}
	rows, err := p.tx.Query(ctx, `SELECT u.email, coalesce(pr.locale, '') FROM users u
		JOIN org_members m ON m.org_id = $1 AND m.user_id = u.id
		LEFT JOIN user_preferences pr ON pr.user_id = u.id
		WHERE u.status = 'active' AND u.email IS NOT NULL
		  AND (u.id::text = ANY($2) OR u.id IN (SELECT user_id FROM group_members WHERE org_id = $1 AND group_id::text = ANY($3)))
		ORDER BY u.username`, p.org.id, uniqStrings(users), uniqStrings(groups))
	if err != nil {
		return nil, err
	}
	type found struct{ email, locale string }
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (found, error) {
		var f found
		return f, r.Scan(&f.email, &f.locale)
	})
	if err != nil {
		return nil, err
	}
	for _, f := range list {
		add(f.email, language(f.locale, p.st.Language))
	}
	for _, a := range r.Addresses {
		add(a, p.st.Language)
	}
	return out, nil
}

func uniqStrings(v []string) []string {
	out := make([]string, 0, len(v))
	for _, x := range v {
		if x != "" && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// queue puts n in the outbox, one message per recipient, in their
// language.
func (p *orgPass) queue(ctx context.Context, n notice) error {
	i := slices.IndexFunc(p.rules, func(r Rule) bool { return r.Event == n.event })
	if i < 0 || !p.rules[i].Enabled {
		return nil
	}
	list, err := p.recipients(ctx, p.rules[i], n)
	if err != nil {
		return err
	}
	for _, rc := range list {
		subject, body := p.s.render(n, rc.lang)
		if _, err := p.tx.Exec(ctx, `INSERT INTO mail_outbox (id, org_id, event, recipient, subject, body, next_at, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $7)`, uuid.New(), p.org.id, n.event, rc.address, subject, body, p.now); err != nil {
			return err
		}
	}
	return nil
}
