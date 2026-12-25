// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/mailnotify"
)

// The e-mails of the installation (ADR-0157): the SMTP relay, chosen by
// the installation's administrators, and each organization's rules of who
// is told of what.

func (s *Server) mailCaller(ctx context.Context, perm authz.Permission) (caller, bool, error) {
	if s.Mail == nil {
		return caller{}, false, errors.New("e-mail not configured")
	}
	c, err := s.installationCaller(ctx)
	if err != nil {
		return caller{}, false, err
	}
	return c, c.installer.Has(perm), nil
}

func (s *Server) mailOrgCaller(ctx context.Context, org uuid.UUID, write bool) (c caller, visible, allowed bool, err error) {
	if s.Mail == nil {
		return c, false, false, errors.New("e-mail not configured")
	}
	if c, err = s.caller(ctx, org); err != nil {
		return c, false, false, err
	}
	// Reading needs the right to change the organization too: the rules
	// name people and addresses.
	perm, install := authz.OrgUpdate, authz.InstallOrgsRead
	if write {
		install = authz.InstallOrgsWrite
	}
	return c, c.visible(), c.may(perm, install), nil
}

func optText(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

func toAPISmtp(st mailnotify.Settings) apigen.SmtpSettings {
	return apigen.SmtpSettings{Enabled: st.Enabled, Host: st.Host, Port: st.Port, Security: apigen.SmtpSecurity(st.Security),
		Username: st.Username, HasPassword: st.HasPassword, FromAddress: st.FromAddress, FromName: st.FromName,
		Language: apigen.SmtpSettingsLanguage(st.Language), UpdatedAt: st.UpdatedAt, UpdatedBy: optText(st.UpdatedByName),
		FailingSince: st.FailingSince, LastError: optText(st.LastError), LastErrorAt: st.LastErrorAt}
}

const smtpInvalid = "Invalid settings: a host name or address, a port from 1 to 65535, starttls or tls, a sender address, " +
	"a sender name of at most 64 characters, fr or en, no line break; a user name needs a password; turned on, a host and a sender."

//nolint:gosec // G101: a message, not a password.
const smtpPasswordAgain = "The host, port, security or user name changes: give the password again."

// GetSmtpSettings implements GET /installation/smtp.
func (s *Server) GetSmtpSettings(ctx context.Context, _ apigen.GetSmtpSettingsRequestObject) (apigen.GetSmtpSettingsResponseObject, error) {
	_, ok, err := s.mailCaller(ctx, authz.InstallSystemRead)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.GetSmtpSettings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	st, err := s.Mail.Settings(ctx)
	if err != nil {
		return nil, err
	}
	return apigen.GetSmtpSettings200JSONResponse(toAPISmtp(st)), nil
}

// SetSmtpSettings implements PUT /installation/smtp.
func (s *Server) SetSmtpSettings(ctx context.Context, req apigen.SetSmtpSettingsRequestObject) (apigen.SetSmtpSettingsResponseObject, error) {
	c, ok, err := s.mailCaller(ctx, authz.InstallSystemWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.SetSmtpSettings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	st, err := s.Mail.SetSettings(ctx, mailnotify.Update{Enabled: b.Enabled, Host: b.Host, Port: b.Port, Security: string(b.Security),
		Username: b.Username, Password: b.Password, FromAddress: b.FromAddress, FromName: b.FromName, Language: string(b.Language)}, c.user)
	switch {
	case errors.Is(err, mailnotify.ErrInvalidSettings):
		return apigen.SetSmtpSettings400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(smtpInvalid)}, nil
	case errors.Is(err, mailnotify.ErrPasswordRequired):
		return apigen.SetSmtpSettings400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(smtpPasswordAgain)}, nil
	case errors.Is(err, mailnotify.ErrUnavailable):
		return apigen.SetSmtpSettings503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	s.Log.Info("SMTP relay changed", "by", c.user.ID, "enabled", st.Enabled, "host", st.Host)
	return apigen.SetSmtpSettings200JSONResponse(toAPISmtp(st)), nil
}

// SendSmtpTest implements POST /installation/smtp/test.
func (s *Server) SendSmtpTest(ctx context.Context, req apigen.SendSmtpTestRequestObject) (apigen.SendSmtpTestResponseObject, error) {
	c, ok, err := s.mailCaller(ctx, authz.InstallSystemWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.SendSmtpTest403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if !mailnotify.ValidAddress(req.Body.To) {
		return apigen.SendSmtpTest400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid address.")}, nil
	}
	err = s.Mail.TestMail(ctx, req.Body.To, c.user)
	if err == nil {
		return apigen.SendSmtpTest200JSONResponse{Sent: true}, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	msg := err.Error()
	if errors.Is(err, mailnotify.ErrNotConfigured) {
		msg = "No SMTP relay: set a host and a sender first."
	}
	return apigen.SendSmtpTest200JSONResponse{Sent: false, Error: &msg}, nil
}

func toAPIRule(r mailnotify.Rule) apigen.NotificationRule {
	ev := mailnotify.Event{}
	for _, e := range mailnotify.Events() {
		if e.Key == r.Event {
			ev = e
		}
	}
	return apigen.NotificationRule{Event: apigen.NotificationEvent(r.Event), Group: apigen.NotificationRuleGroup(ev.Group),
		SubjectAllowed: ev.Subject, ReviewersAllowed: ev.Reviewers, Enabled: r.Enabled, ToSubject: r.ToSubject,
		ToReviewers: r.ToReviewers, ToAdmins: r.ToAdmins, Users: r.Users, Groups: r.Groups, Addresses: r.Addresses,
		Custom: r.Custom, UpdatedAt: r.UpdatedAt}
}

// ListNotificationRules implements GET /orgs/{orgId}/notification-rules.
func (s *Server) ListNotificationRules(ctx context.Context, req apigen.ListNotificationRulesRequestObject) (apigen.ListNotificationRulesResponseObject, error) {
	_, visible, allowed, err := s.mailOrgCaller(ctx, req.OrgId, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListNotificationRules404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListNotificationRules403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	rules, err := s.Mail.Rules(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	st, err := s.Mail.Settings(ctx)
	if err != nil {
		return nil, err
	}
	out := apigen.NotificationRules{SmtpEnabled: st.Enabled, Items: make([]apigen.NotificationRule, 0, len(rules))}
	for _, r := range rules {
		out.Items = append(out.Items, toAPIRule(r))
	}
	return apigen.ListNotificationRules200JSONResponse(out), nil
}

const ruleInvalid = "Invalid rule: the person concerned only for an event about a person, the reviewers only for a request to decide, " +
	"members and groups of the organization, at most 50 of each, and at most 20 valid addresses."

// SetNotificationRule implements PUT /orgs/{orgId}/notification-rules/{event}.
func (s *Server) SetNotificationRule(ctx context.Context, req apigen.SetNotificationRuleRequestObject) (apigen.SetNotificationRuleResponseObject, error) {
	c, visible, allowed, err := s.mailOrgCaller(ctx, req.OrgId, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.SetNotificationRule404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.SetNotificationRule403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	r, err := s.Mail.SetRule(ctx, req.OrgId, mailnotify.Rule{Event: string(req.Event), Enabled: b.Enabled, ToSubject: b.ToSubject,
		ToReviewers: b.ToReviewers, ToAdmins: b.ToAdmins, Users: b.Users, Groups: b.Groups, Addresses: b.Addresses}, c.user)
	switch {
	case errors.Is(err, mailnotify.ErrInvalidRule):
		return apigen.SetNotificationRule400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(ruleInvalid)}, nil
	case err != nil:
		return nil, err
	}
	return apigen.SetNotificationRule200JSONResponse(toAPIRule(r)), nil
}

// ResetNotificationRule implements DELETE /orgs/{orgId}/notification-rules/{event}.
func (s *Server) ResetNotificationRule(ctx context.Context, req apigen.ResetNotificationRuleRequestObject) (apigen.ResetNotificationRuleResponseObject, error) {
	c, visible, allowed, err := s.mailOrgCaller(ctx, req.OrgId, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ResetNotificationRule404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ResetNotificationRule403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	r, err := s.Mail.ResetRule(ctx, req.OrgId, string(req.Event), c.user)
	if errors.Is(err, mailnotify.ErrInvalidRule) {
		return apigen.ResetNotificationRule404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.ResetNotificationRule200JSONResponse(toAPIRule(r)), nil
}

// ListMailOutbox implements GET /orgs/{orgId}/mail-outbox.
func (s *Server) ListMailOutbox(ctx context.Context, req apigen.ListMailOutboxRequestObject) (apigen.ListMailOutboxResponseObject, error) {
	_, visible, allowed, err := s.mailOrgCaller(ctx, req.OrgId, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListMailOutbox404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListMailOutbox403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	list, err := s.Mail.Outbox(ctx, req.OrgId, 100)
	if err != nil {
		return nil, err
	}
	out := apigen.MailOutbox{Items: make([]apigen.MailOutboxItem, 0, len(list))}
	for _, m := range list {
		out.Items = append(out.Items, apigen.MailOutboxItem{Id: m.ID, Event: m.Event, Recipient: m.Recipient, Subject: m.Subject,
			Status: apigen.MailOutboxItemStatus(m.Status), Attempts: m.Attempts, CreatedAt: m.CreatedAt, SentAt: m.SentAt,
			Error: optText(m.Error)})
	}
	return apigen.ListMailOutbox200JSONResponse(out), nil
}
