// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/smsalert"
)

// Security alerts by SMS (ADR-0101), an Enterprise Standard function: the
// core checks the caller and calls s.SMSAlerts, which the Enterprise
// build sets. Without it (Community), every operation answers
// EDITION_REQUIRED.

const smsAlertsInvalid = "Invalid SMS alerts: a provider of kind twilio (account SID AC…, a sender) or http (an https:// URL, " +
	"http:// on loopback only, a json or form template holding {{message}} and {{to}}, auth bearer, header with its name, basic " +
	"with a username, or none); at most 20 recipients with distinct E.164 numbers; a label of printable characters. The URL " +
	"may not point at a link-local address or a service of BastionOS itself (its database, OpenBao, cache, message bus, " +
	"object storage, gateways, console, modules, or BASTION_TARGET_DENY)."

// smsCaller is (problem, nil) when the caller may not go on: no build,
// or not the permission.
func (s *Server) smsCaller(ctx context.Context, perm authz.Permission) (*apigen.Problem, error) {
	if s.SMSAlerts == nil {
		p := editionRequired(license.FeatureSMSAlerts)
		return &p, nil
	}
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(perm) {
		p := apigen.Problem(forbidden())
		return &p, nil
	}
	return nil, nil
}

func toAPISmsAlerts(st smsalert.Settings) apigen.SmsAlerts {
	out := apigen.SmsAlerts{
		Status: apigen.SmsAlertsStatus(st.Status), Label: st.Label, Language: apigen.SmsAlertsLanguage(st.Language),
		Recipients: make([]apigen.SmsRecipient, len(st.Recipients)), CooldownSeconds: st.CooldownSeconds,
		DailyLimit: st.DailyLimit, LoginFailureThreshold: st.LoginFailureThreshold, SentToday: st.SentToday,
		LastSentAt: st.LastSentAt, LastError: st.LastError, LastErrorAt: st.LastErrorAt, FailingSince: st.FailingSince,
		UpdatedAt: st.UpdatedAt,
	}
	if p := st.Provider; p.Kind != "" {
		has := p.HasSecret
		ap := &apigen.SmsProvider{Kind: apigen.SmsProviderKind(p.Kind), HasSecret: &has}
		opt := func(v string) *string {
			if v == "" {
				return nil
			}
			return &v
		}
		ap.Account, ap.Sender, ap.Url, ap.Template = opt(p.Account), opt(p.Sender), opt(p.URL), opt(p.Template)
		ap.Header, ap.Username = opt(p.Header), opt(p.Username)
		if p.Body != "" {
			b := apigen.SmsProviderBody(p.Body)
			ap.Body = &b
		}
		if p.Auth != "" {
			a := apigen.SmsProviderAuth(p.Auth)
			ap.Auth = &a
		}
		out.Provider = ap
	}
	for i, r := range st.Recipients {
		trig := make([]apigen.SmsAlertTrigger, len(r.Triggers))
		for j, t := range r.Triggers {
			trig[j] = apigen.SmsAlertTrigger(t)
		}
		out.Recipients[i] = apigen.SmsRecipient{Id: r.ID, Name: r.Name, Phone: r.Phone, Triggers: trig, Enabled: r.Enabled}
	}
	return out
}

func fromAPISmsProvider(p *apigen.SmsProvider) *smsalert.Provider {
	if p == nil {
		return nil
	}
	val := func(v *string) string {
		if v == nil {
			return ""
		}
		return *v
	}
	return &smsalert.Provider{Kind: string(p.Kind), Account: val(p.Account), Sender: val(p.Sender), URL: val(p.Url),
		Body: val(strOf(p.Body)), Template: val(p.Template), Auth: val(strOf(p.Auth)), Header: val(p.Header),
		Username: val(p.Username)}
}

func fromAPISmsRecipients(in *[]apigen.SmsRecipientInput) *[]smsalert.RecipientInput {
	if in == nil {
		return nil
	}
	out := make([]smsalert.RecipientInput, len(*in))
	for i, r := range *in {
		trig := make([]string, len(r.Triggers))
		for j, t := range r.Triggers {
			trig[j] = string(t)
		}
		out[i] = smsalert.RecipientInput{ID: r.Id, Name: r.Name, Phone: r.Phone, Triggers: trig, Enabled: r.Enabled == nil || *r.Enabled}
	}
	return &out
}

// GetSmsAlerts implements GET /sms-alerts.
func (s *Server) GetSmsAlerts(ctx context.Context, _ apigen.GetSmsAlertsRequestObject) (apigen.GetSmsAlertsResponseObject, error) {
	if p, err := s.smsCaller(ctx, authz.InstallAlertsRead); p != nil || err != nil {
		if p == nil {
			return nil, err
		}
		return apigen.GetSmsAlerts403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(*p)}, nil
	}
	st, err := s.SMSAlerts.Settings(ctx)
	if err != nil {
		return nil, err
	}
	return apigen.GetSmsAlerts200JSONResponse(toAPISmsAlerts(st)), nil
}

// UpdateSmsAlerts implements PATCH /sms-alerts.
func (s *Server) UpdateSmsAlerts(ctx context.Context, req apigen.UpdateSmsAlertsRequestObject) (apigen.UpdateSmsAlertsResponseObject, error) {
	if p, err := s.smsCaller(ctx, authz.InstallAlertsWrite); p != nil || err != nil {
		if p == nil {
			return nil, err
		}
		return apigen.UpdateSmsAlerts403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(*p)}, nil
	}
	b := req.Body
	st, err := s.SMSAlerts.Update(ctx, audit.ActorFrom(ctx), smsalert.Input{
		Status: strOf(b.Status), Label: b.Label, Language: strOf(b.Language), Provider: fromAPISmsProvider(b.Provider),
		Recipients: fromAPISmsRecipients(b.Recipients), CooldownSeconds: b.CooldownSeconds, DailyLimit: b.DailyLimit,
		LoginFailureThreshold: b.LoginFailureThreshold,
	})
	switch {
	case errors.Is(err, smsalert.ErrInvalid):
		return apigen.UpdateSmsAlerts400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(smsAlertsInvalid)}, nil
	case errors.Is(err, smsalert.ErrVaultUnavailable):
		s.Log.Error("destroying the SMS provider's secret failed", "error", err.Error())
		return apigen.UpdateSmsAlerts503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateSmsAlerts200JSONResponse(toAPISmsAlerts(st)), nil
}

// SetSmsAlertsSecret implements PUT /sms-alerts/secret.
func (s *Server) SetSmsAlertsSecret(ctx context.Context, req apigen.SetSmsAlertsSecretRequestObject) (apigen.SetSmsAlertsSecretResponseObject, error) {
	if p, err := s.smsCaller(ctx, authz.InstallAlertsWrite); p != nil || err != nil {
		if p == nil {
			return nil, err
		}
		return apigen.SetSmsAlertsSecret403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(*p)}, nil
	}
	secret := ""
	if req.Body.Secret != nil {
		secret = *req.Body.Secret
	}
	err := s.SMSAlerts.SetSecret(ctx, audit.ActorFrom(ctx), secret)
	switch {
	case errors.Is(err, smsalert.ErrInvalid), errors.Is(err, smsalert.ErrNotConfigured):
		return apigen.SetSmsAlertsSecret400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"A secret of at most 4096 printable characters, for a provider that uses one.")}, nil
	case errors.Is(err, smsalert.ErrVaultUnavailable):
		s.Log.Error("storing the SMS provider's secret failed", "error", err.Error())
		return apigen.SetSmsAlertsSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.SetSmsAlertsSecret204Response{}, nil
}

// TestSmsAlerts implements POST /sms-alerts/test.
func (s *Server) TestSmsAlerts(ctx context.Context, req apigen.TestSmsAlertsRequestObject) (apigen.TestSmsAlertsResponseObject, error) {
	if p, err := s.smsCaller(ctx, authz.InstallAlertsWrite); p != nil || err != nil {
		if p == nil {
			return nil, err
		}
		return apigen.TestSmsAlerts403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(*p)}, nil
	}
	res, err := s.SMSAlerts.Test(ctx, audit.ActorFrom(ctx), req.Body.RecipientId)
	switch {
	case errors.Is(err, smsalert.ErrNotFound):
		return apigen.TestSmsAlerts404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, smsalert.ErrNotConfigured):
		return apigen.TestSmsAlerts400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"Choose a provider and set its secret first.")}, nil
	case errors.Is(err, smsalert.ErrVaultUnavailable):
		s.Log.Error("reading the SMS provider's secret failed", "error", err.Error())
		return apigen.TestSmsAlerts503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	out := apigen.TestSmsAlerts200JSONResponse{Delivered: res.Delivered}
	if res.Error != "" {
		msg := res.Error
		if len(msg) > 1000 {
			msg = msg[:1000]
		}
		out.Error = &msg
	}
	if res.ProviderID != "" {
		out.ProviderId = &res.ProviderID
	}
	return out, nil
}

// ListSmsAlertDeliveries implements GET /sms-alerts/deliveries.
func (s *Server) ListSmsAlertDeliveries(ctx context.Context, req apigen.ListSmsAlertDeliveriesRequestObject) (apigen.ListSmsAlertDeliveriesResponseObject, error) {
	if p, err := s.smsCaller(ctx, authz.InstallAlertsRead); p != nil || err != nil {
		if p == nil {
			return nil, err
		}
		return apigen.ListSmsAlertDeliveries403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(*p)}, nil
	}
	limit := 100
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	list, err := s.SMSAlerts.Deliveries(ctx, limit)
	if err != nil {
		return nil, err
	}
	out := apigen.SmsDeliveryList{Items: make([]apigen.SmsDelivery, len(list))}
	for i, d := range list {
		out.Items[i] = apigen.SmsDelivery{Id: d.ID, At: d.At, Trigger: d.Trigger, RecipientId: d.RecipientID, Recipient: d.Recipient,
			Phone: d.Phone, Status: apigen.SmsDeliveryStatus(d.Status), Error: d.Error, ProviderId: d.ProviderID, EventId: d.EventID}
	}
	return apigen.ListSmsAlertDeliveries200JSONResponse(out), nil
}
