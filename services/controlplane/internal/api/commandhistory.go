// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
)

// The command history of an organization (EP-AUD-02). It is read with
// the permission of the connection history, sessions:read: who may list
// the commands of each connection may list them together.

func commandFilter(q, user, asset, account, protocol, decision, order *string, from, until *time.Time, broadcast *uuid.UUID) connect.CommandFilter {
	f := connect.CommandFilter{Query: strings.TrimSpace(deref(q)), User: strings.TrimSpace(deref(user)),
		Asset: strings.TrimSpace(deref(asset)), Account: strings.TrimSpace(deref(account)), Protocol: deref(protocol),
		Decision: deref(decision), Ascending: deref(order) == "asc"}
	if from != nil {
		f.From = *from
	}
	if until != nil {
		f.Until = *until
	}
	if broadcast != nil {
		b := *broadcast
		f.Broadcast = &b
	}
	return f
}

const badCommandFilter = "Invalid filter: text filters hold at most 200 characters and from must be before until."

func toAPICommandRecord(r connect.CommandRecord) apigen.CommandRecord {
	item := apigen.CommandRecord{Id: r.ID, ConnectionId: r.Connection, Channel: r.Channel,
		Source: apigen.CommandRecordSource(r.Source), Command: r.Command.Command, Redacted: r.Redacted, Truncated: r.Truncated,
		ExitStatus: r.ExitStatus, StartedAt: r.StartedAt, EndedAt: r.EndedAt,
		UserId: r.User, Username: r.Username, UserDisplayName: r.UserDisplay, AssetId: r.Asset, AssetName: r.AssetName,
		AssetAddress: r.AssetAddress, AccountId: r.Account, AccountUsername: r.AccountName, Protocol: r.Protocol}
	if len(r.Typists) > 0 {
		ts := make([]struct {
			Id       apigen.UUID `json:"id"`
			Username string      `json:"username"`
		}, len(r.Typists))
		for i, t := range r.Typists {
			ts[i].Id, ts[i].Username = t.ID, t.Username
		}
		item.TypedBy = &ts
	}
	if p := r.Policy; p != nil {
		item.Policy = &apigen.CommandPolicyRef{Id: p.ID, Name: p.Name, Version: p.Version, Action: apigen.CommandPolicyAction(p.Action)}
	}
	item.ReviewId, item.ReviewStatus = reviewOf(r.Command)
	item.Broadcast = r.Broadcast
	return item
}

// reviewOf is the review a command was held for, if any (ADR-0076).
func reviewOf(c connect.Command) (*apigen.UUID, *apigen.CommandReviewStatus) {
	if c.ReviewID == nil {
		return nil, nil
	}
	id := *c.ReviewID
	st := apigen.CommandReviewStatus(c.ReviewStatus)
	return &id, &st
}

// SearchCommands implements GET /orgs/{orgId}/commands.
func (s *Server) SearchCommands(ctx context.Context, req apigen.SearchCommandsRequestObject) (apigen.SearchCommandsResponseObject, error) {
	c, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.SearchCommands404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.SearchCommands403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	scope, err := s.oversight(ctx, req.OrgId, c)
	if err != nil {
		return nil, err
	}
	bad := func(detail string) (apigen.SearchCommandsResponseObject, error) {
		return apigen.SearchCommands400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(detail)}, nil
	}
	p := req.Params
	var at connect.CommandCursor
	if p.Cursor != nil {
		if at, err = connect.DecodeCommandCursor(*p.Cursor); err != nil {
			return bad("Invalid cursor.")
		}
	}
	f := commandFilter(p.Q, p.User, p.Asset, p.Account, p.Protocol, (*string)(p.Decision), (*string)(p.Order), p.From, p.Until, p.Broadcast)
	f.Within = scope.Within()
	h, err := s.Connections.SearchCommands(ctx, req.OrgId, f, at, deref(p.Limit))
	if errors.Is(err, connect.ErrCommandFilter) {
		return bad(badCommandFilter)
	} else if err != nil {
		return nil, err
	}
	out := apigen.CommandRecordPage{Items: []apigen.CommandRecord{}, Total: h.Total, TotalExact: h.TotalExact}
	for _, r := range h.Items {
		out.Items = append(out.Items, toAPICommandRecord(r))
	}
	if h.Next != "" {
		out.NextCursor = &h.Next
	}
	noStore := "no-store"
	return apigen.SearchCommands200JSONResponse{Body: out, Headers: apigen.SearchCommands200ResponseHeaders{CacheControl: &noStore}}, nil
}

// csvCell is v as a spreadsheet reads it literally: a value that starts
// like a formula would be run by whoever opens the export, and commands
// are written by the people the export is about.
func csvCell(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

var commandCSVHeader = []string{"started_at", "command", "decision", "policy", "user", "user_display_name", "typed_by", "asset",
	"asset_address", "account", "protocol", "source", "exit_status", "redacted", "truncated", "connection_id", "command_id", "broadcast"}

func commandCSVRow(r connect.CommandRecord) []string {
	decision, policy := connect.DecisionAccepted, ""
	if p := r.Policy; p != nil {
		policy = p.Name + " v" + strconv.Itoa(p.Version)
		switch {
		case r.Denied():
			decision = connect.DecisionDenied
		case p.Action == "alert":
			decision = connect.DecisionAlert
		}
	}
	typists := make([]string, len(r.Typists))
	for i, t := range r.Typists {
		if typists[i] = t.Username; t.Username == "" {
			typists[i] = t.ID.String()
		}
	}
	exit := ""
	if r.ExitStatus != nil {
		exit = strconv.Itoa(*r.ExitStatus)
	}
	broadcast := ""
	if r.Broadcast != nil {
		broadcast = r.Broadcast.String()
	}
	row := []string{r.StartedAt.UTC().Format(time.RFC3339), r.Command.Command, decision, policy, r.Username, r.UserDisplay,
		strings.Join(typists, " "), r.AssetName, r.AssetAddress, r.AccountName, r.Protocol, r.Source, exit,
		strconv.FormatBool(r.Redacted), strconv.FormatBool(r.Truncated), r.Connection.String(), r.ID.String(), broadcast}
	for i, v := range row {
		row[i] = csvCell(v)
	}
	return row
}

// ExportCommands implements GET /orgs/{orgId}/commands/export.
func (s *Server) ExportCommands(ctx context.Context, req apigen.ExportCommandsRequestObject) (apigen.ExportCommandsResponseObject, error) {
	c, visible, allowed, err := s.connectionsCaller(ctx, req.OrgId, authz.SessionsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ExportCommands404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ExportCommands403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	scope, err := s.oversight(ctx, req.OrgId, c)
	if err != nil {
		return nil, err
	}
	var session uuid.UUID
	if p, ok := PrincipalFrom(ctx); ok {
		session = p.Session.ID
	}
	p := req.Params
	f := commandFilter(p.Q, p.User, p.Asset, p.Account, p.Protocol, (*string)(p.Decision), (*string)(p.Order), p.From, p.Until, p.Broadcast)
	f.Within = scope.Within()

	// The export is written as it is read. The status waits for the
	// query to start, so that a refused filter is a clean 400.
	pr, pw := io.Pipe()
	type start struct {
		truncated bool
		err       error
	}
	started := make(chan start, 1)
	go func() {
		begun := false
		w := csv.NewWriter(pw)
		w.UseCRLF = true
		err := s.Connections.ExportCommands(ctx, req.OrgId, f, c.user, session,
			func(truncated bool) error {
				begun = true
				started <- start{truncated: truncated}
				// A byte order mark: spreadsheets read the file as UTF-8.
				if _, err := pw.Write([]byte("\xef\xbb\xbf")); err != nil {
					return err
				}
				return w.Write(commandCSVHeader)
			},
			func(r connect.CommandRecord) error { return w.Write(commandCSVRow(r)) })
		if !begun {
			started <- start{err: err}
			_ = pw.Close()
			return
		}
		if err == nil {
			w.Flush()
			err = w.Error()
		}
		_ = pw.CloseWithError(err)
	}()
	st := <-started
	if errors.Is(st.err, connect.ErrCommandFilter) {
		return apigen.ExportCommands400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(badCommandFilter)}, nil
	} else if st.err != nil {
		return nil, st.err
	}
	noStore := "no-store"
	name := `attachment; filename="bastionos-commands-` + time.Now().UTC().Format("20060102-150405") + `.csv"`
	return apigen.ExportCommands200TextcsvResponse{
		// A failure after the status cuts the connection: a response that
		// ends normally is the whole export.
		Body:    &abortOnError{r: pr, c: pr},
		Headers: apigen.ExportCommands200ResponseHeaders{CacheControl: &noStore, ContentDisposition: &name, BastionosExportTruncated: &st.truncated},
	}, nil
}
