// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mailnotify

import (
	"context"
	"errors"
	"net/textproto"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Audit schemas of the relay's outages.
const (
	Failing   = "bastionos.audit.installation.smtp_failing/v1"
	Recovered = "bastionos.audit.installation.smtp_recovered/v1"
)

// Statuses of a message.
const (
	StatusPending = "pending"
	StatusSent    = "sent"
	StatusFailed  = "failed"
)

const (
	// maxAttempts: a message still refused after this many is given up.
	maxAttempts = 6
	// maxWait: a message not sent within it is given up.
	maxWait = 24 * time.Hour
	// sendBatch bounds the messages sent per pass.
	sendBatch  = 100
	keepOutbox = 30 * 24 * time.Hour
)

// backoff is the wait before attempt n+1.
func backoff(n int) time.Duration {
	waits := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour}
	if n-1 < len(waits) && n >= 1 {
		return waits[n-1]
	}
	return 6 * time.Hour
}

// permanent reports whether the relay refused the message for good (a
// 5xx answer): trying again would not help.
func permanent(err error) bool {
	var te *textproto.Error
	return errors.As(err, &te) && te.Code >= 500 || errors.Is(err, ErrInvalidSettings)
}

type queued struct {
	id        uuid.UUID
	recipient string
	subject   string
	body      string
	attempts  int
	created   time.Time
}

// deliver sends the messages due. A relay that cannot be reached stops
// the pass: the others wait for the next one.
func (s *Service) deliver(ctx context.Context, st Settings, orgs []org) error {
	sent := 0
	for _, o := range orgs {
		var due []queued
		if err := s.db.InOrg(ctx, o.id, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE mail_outbox SET status = 'failed', error = 'not sent within 24 hours'
				WHERE org_id = $1 AND status = 'pending' AND created_at < $2`, o.id, s.now().Add(-maxWait)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "DELETE FROM mail_outbox WHERE org_id = $1 AND status <> 'pending' AND created_at < $2",
				o.id, s.now().Add(-keepOutbox)); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT id, recipient, subject, body, attempts, created_at FROM mail_outbox
				WHERE org_id = $1 AND status = 'pending' AND next_at <= $2 ORDER BY next_at, created_at LIMIT $3`,
				o.id, s.now(), sendBatch-sent)
			if err != nil {
				return err
			}
			due, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (queued, error) {
				var q queued
				return q, r.Scan(&q.id, &q.recipient, &q.subject, &q.body, &q.attempts, &q.created)
			})
			return err
		}); err != nil {
			return err
		}
		for _, q := range due {
			err := s.send(ctx, st, q.recipient, q.subject, q.body)
			if err := s.settle(ctx, o.id, q, err); err != nil {
				return err
			}
			if err != nil && !permanent(err) {
				return s.failure(ctx, st, err)
			}
			if err == nil && st.FailingSince != nil {
				s.recovered(ctx, st)
				st.FailingSince = nil
			}
			sent++
		}
		if sent >= sendBatch {
			break
		}
	}
	return nil
}

// settle records the outcome of one attempt.
func (s *Service) settle(ctx context.Context, org uuid.UUID, q queued, sendErr error) error {
	return s.db.InOrg(context.WithoutCancel(ctx), org, func(tx pgx.Tx) error {
		now := s.now()
		if sendErr == nil {
			_, err := tx.Exec(ctx, `UPDATE mail_outbox SET status = 'sent', attempts = attempts + 1, sent_at = $3, error = ''
				WHERE org_id = $1 AND id = $2`, org, q.id, now)
			return err
		}
		status, next := StatusPending, now.Add(backoff(q.attempts+1))
		if permanent(sendErr) || q.attempts+1 >= maxAttempts {
			status = StatusFailed
		}
		_, err := tx.Exec(ctx, `UPDATE mail_outbox SET status = $3, attempts = attempts + 1, next_at = $4, error = $5
			WHERE org_id = $1 AND id = $2`, org, q.id, status, next, errorText(sendErr))
		return err
	})
}

// failure records an outage of the relay; the first one is audited.
func (s *Service) failure(ctx context.Context, st Settings, cause error) error {
	msg := errorText(cause)
	err := s.db.InSystem(context.WithoutCancel(ctx), func(tx pgx.Tx) error {
		now := s.now()
		if _, err := tx.Exec(ctx, `UPDATE smtp_settings SET last_error = $1, last_error_at = $2,
			failing_since = coalesce(failing_since, $2)`, msg, now); err != nil {
			return err
		}
		if st.FailingSince != nil {
			return nil
		}
		actor := audit.Actor{Type: audit.ActorSystem, Display: "e-mail notifications"}
		return audit.Append(ctx, tx, audit.Event{Schema: Failing, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Failure,
			Target: map[string]string{"resource": "smtp"}, Data: map[string]any{"error": msg, "host": st.Host}})
	})
	if err != nil {
		return err
	}
	s.log(ctx, "the SMTP relay is failing", "error", msg)
	return nil
}

func (s *Service) recovered(ctx context.Context, st Settings) {
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE smtp_settings SET failing_since = NULL"); err != nil {
			return err
		}
		actor := audit.Actor{Type: audit.ActorSystem, Display: "e-mail notifications"}
		return audit.Append(ctx, tx, audit.Event{Schema: Recovered, Org: store.SystemOrgID, Actor: &actor, Outcome: audit.Success,
			Target: map[string]string{"resource": "smtp"},
			Data:   map[string]any{"failing_since": st.FailingSince.UTC().Format(time.RFC3339), "host": st.Host}})
	})
	if err != nil {
		s.log(ctx, "recording the SMTP relay's recovery failed", "error", err)
	}
}

// Message is a message of the outbox, as the console lists it: never its
// body.
type Message struct {
	ID        uuid.UUID
	Event     string
	Recipient string
	Subject   string
	Status    string
	Attempts  int
	CreatedAt time.Time
	SentAt    *time.Time
	Error     string
}

// Outbox returns org's most recent messages.
func (s *Service) Outbox(ctx context.Context, org uuid.UUID, limit int) ([]Message, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var out []Message
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, event, recipient, subject, status, attempts, created_at, sent_at, error FROM mail_outbox
			WHERE org_id = $1 ORDER BY created_at DESC, id LIMIT $2`, org, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Message, error) {
			var m Message
			return m, r.Scan(&m.ID, &m.Event, &m.Recipient, &m.Subject, &m.Status, &m.Attempts, &m.CreatedAt, &m.SentAt, &m.Error)
		})
		return err
	})
	return out, err
}
