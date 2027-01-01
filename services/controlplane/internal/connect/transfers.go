// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// File operations over SFTP (EP-SSH-03, ADR-0024), and exports from the
// SQL workbench (ADR-0093). The gateway checks each request against the
// connection's actions; it reports each SFTP operation as started before
// the request reaches the target (ADR-0097), and every file operation when
// it ends, with the same ID: the end completes the started record. The
// control plane stores and audits both.

// FileTransfer is audited for each reported file operation.
const FileTransfer = "bastionos.audit.transfer.file/v1"

// Operations and outcomes of file operations.
const (
	OpDownload = "download"
	OpUpload   = "upload"
	// OpExport is a download from the SQL workbench (ADR-0093), reported
	// by the database gateway with the SHA-256 of what the browser got.
	OpExport = "export"
	// OpPaste and OpCopy are text that crossed the clipboard of a native
	// RDP client (ADR-0135): to the desktop, to the user's computer.
	OpPaste = "paste"
	OpCopy  = "copy"

	OutcomeOK          = "ok"          // done
	OutcomeFailed      = "failed"      // the target refused or failed it
	OutcomeDenied      = "denied"      // the connection's actions do not allow it
	OutcomeInterrupted = "interrupted" // the channel ended with the file still open
	// OutcomeStarted is reported before the request reaches the target
	// (ADR-0097); its end replaces it.
	OutcomeStarted = "started"
)

var (
	operations = map[string]bool{OpDownload: true, OpUpload: true, OpExport: true, OpPaste: true, OpCopy: true, "remove": true, "rename": true, "mkdir": true,
		"rmdir": true, "setstat": true, "symlink": true, "link": true}
	// twoPaths are the operations with a second path: the new name, or
	// what the link points to.
	twoPaths = map[string]bool{"rename": true, "symlink": true, "link": true}
	// whole are the operations that move data, with its size and, when
	// the gateway saw it whole, its SHA-256 (exports, the exchange drive
	// and clipboard of native RDP clients).
	whole    = map[string]bool{OpDownload: true, OpUpload: true, OpExport: true, OpPaste: true, OpCopy: true}
	outcomes = map[string]bool{OutcomeOK: true, OutcomeFailed: true, OutcomeDenied: true, OutcomeInterrupted: true,
		OutcomeStarted: true}
)

// MaxTransferBatch is the most file operations one report holds.
const MaxTransferBatch = 100

// ErrTransferInvalid means a gateway's report does not describe file
// operations.
var ErrTransferInvalid = errors.New("invalid file transfer report")

// Transfer is one file operation of an SFTP channel.
type Transfer struct {
	ID         uuid.UUID
	Connection uuid.UUID
	Channel    int
	Operation  string
	Path       string
	TargetPath string
	Bytes      int64
	// SHA256 is the digest of an export, in lower-case hexadecimal.
	SHA256     string
	Outcome    string
	StartedAt  time.Time
	EndedAt    time.Time
	RecordedAt time.Time
	// Copy is given with the reports of a copy between two assets, for
	// their audit events; it is not kept with the operation.
	Copy *TransferCopy
}

// TransferCopy ties one side of a copy to the other: an ID both sides
// report, and the other side's connection and file.
type TransferCopy struct {
	ID         uuid.UUID
	Connection uuid.UUID
	Path       string
}

func validPath(p string, required bool) bool {
	if p == "" {
		return !required
	}
	return len(p) <= 4096 && utf8.ValidString(p) && !strings.ContainsRune(p, 0)
}

func (t Transfer) valid() bool {
	switch {
	case t.ID == uuid.Nil, t.Channel < 1 || t.Channel > 10000,
		!operations[t.Operation], !outcomes[t.Outcome],
		!validPath(t.Path, true), !validPath(t.TargetPath, twoPaths[t.Operation]),
		!twoPaths[t.Operation] && t.TargetPath != "",
		t.Copy != nil && (t.Copy.ID == uuid.Nil || t.Copy.Connection == uuid.Nil || !validPath(t.Copy.Path, true) ||
			(t.Operation != OpDownload && t.Operation != OpUpload)),
		t.Bytes < 0, t.Bytes > 0 && !whole[t.Operation],
		t.SHA256 != "" && (!whole[t.Operation] || !sha256RE.MatchString(t.SHA256)),
		t.Outcome == OutcomeStarted && (t.Bytes != 0 || t.SHA256 != "" || t.Operation == OpExport),
		t.StartedAt.IsZero(), t.EndedAt.Before(t.StartedAt):
		return false
	}
	return true
}

// AddTransfers records file operations reported by the gateway that holds
// the connection, each with its audit event. The end of an operation
// recorded as started completes its record, once, and is audited too. An
// operation already recorded (a retried report) is skipped.
func (s *Service) AddTransfers(ctx context.Context, org, id uuid.UUID, gateway string, ts []Transfer) error {
	if len(ts) == 0 || len(ts) > MaxTransferBatch {
		return ErrTransferInvalid
	}
	for _, t := range ts {
		if !t.valid() {
			return ErrTransferInvalid
		}
	}
	return s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		c, err := lockConn(ctx, tx, org, id, gateway)
		if err != nil {
			return err
		}
		if c.startedAt == nil {
			return ErrState // nothing was relayed
		}
		for _, t := range ts {
			// The end of a started operation of the same connection,
			// channel, operation and paths sets its outcome, bytes and end.
			tag, err := tx.Exec(ctx, `INSERT INTO file_transfers (id, org_id, connection_id, channel, operation, path, target_path,
					bytes, sha256, outcome, started_at, ended_at, recorded_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), $10, $11, $12, $13)
				ON CONFLICT (id) DO UPDATE SET outcome = EXCLUDED.outcome, bytes = EXCLUDED.bytes, ended_at = EXCLUDED.ended_at
				WHERE file_transfers.outcome = 'started' AND EXCLUDED.outcome <> 'started'
					AND file_transfers.org_id = EXCLUDED.org_id AND file_transfers.connection_id = EXCLUDED.connection_id
					AND file_transfers.channel = EXCLUDED.channel AND file_transfers.operation = EXCLUDED.operation
					AND file_transfers.path = EXCLUDED.path AND file_transfers.target_path = EXCLUDED.target_path
					AND EXCLUDED.ended_at >= file_transfers.started_at`,
				t.ID, org, id, t.Channel, t.Operation, t.Path, t.TargetPath, t.Bytes, t.SHA256, t.Outcome, t.StartedAt, t.EndedAt, s.now())
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				continue
			}
			outcome := audit.Success
			if t.Outcome != OutcomeOK && t.Outcome != OutcomeStarted {
				outcome = audit.Failure
			}
			data := map[string]any{"transfer_id": t.ID.String(), "channel": t.Channel, "operation": t.Operation,
				"path": t.Path, "outcome": t.Outcome}
			if t.TargetPath != "" {
				data["target_path"] = t.TargetPath
			}
			if whole[t.Operation] {
				data["bytes"] = t.Bytes
			}
			if t.SHA256 != "" {
				data["sha256"] = t.SHA256
			}
			if t.Copy != nil {
				if err := copyData(ctx, tx, org, t.Copy, data); err != nil {
					return err
				}
			}
			if err := audit.Append(ctx, tx, s.sessionEvent(ctx, tx, FileTransfer, org, id, c, outcome, data)); err != nil {
				return err
			}
		}
		return nil
	})
}

// copyData adds the other side of a copy to the event of this one. Of a
// connection of another organization, only the copy's ID is told.
func copyData(ctx context.Context, tx pgx.Tx, org uuid.UUID, c *TransferCopy, data map[string]any) error {
	data["copy_id"] = c.ID.String()
	var asset string
	err := tx.QueryRow(ctx, `SELECT coalesce(a.name, '') FROM connections c
		LEFT JOIN history_assets a ON a.org_id = c.org_id AND a.id = c.asset_id WHERE c.org_id = $1 AND c.id = $2`, org, c.Connection).Scan(&asset)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	data["copy_connection_id"], data["copy_asset"], data["copy_path"] = c.Connection.String(), asset, c.Path
	return nil
}

// Transfers returns one page of the file operations of a connection, in
// the order the gateway created them (their IDs are time-ordered). A
// connection of another organization has none.
func (s *Service) Transfers(ctx context.Context, org, id uuid.UUID, page iam.Page) ([]Transfer, string, error) {
	limit := page.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, 500)
	var out []Transfer
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM connections WHERE org_id = $1 AND id = $2", org, id).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, `SELECT id, connection_id, channel, operation, path, target_path, bytes, coalesce(sha256, ''), outcome,
				started_at, ended_at, recorded_at
			FROM file_transfers WHERE org_id = $1 AND connection_id = $2 AND id > $3 ORDER BY id LIMIT $4`, org, id, page.After, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Transfer, error) {
			var t Transfer
			err := row.Scan(&t.ID, &t.Connection, &t.Channel, &t.Operation, &t.Path, &t.TargetPath, &t.Bytes, &t.SHA256, &t.Outcome,
				&t.StartedAt, &t.EndedAt, &t.RecordedAt)
			return t, err
		})
		return err
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = iam.EncodeCursor(out[len(out)-1].ID)
	}
	return out, next, nil
}
