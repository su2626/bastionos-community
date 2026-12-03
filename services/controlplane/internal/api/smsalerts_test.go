// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/smsalert"
)

// TestSmsAlertsCommunity: without the Enterprise build every operation of
// the SMS alerts answers EDITION_REQUIRED for Standard (ADR-0101).
func TestSmsAlertsCommunity(t *testing.T) {
	s := &Server{}
	ctx := context.Background()
	check := func(name string, resp any, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var p apigen.Problem
		switch r := resp.(type) {
		case apigen.GetSmsAlerts403ApplicationProblemPlusJSONResponse:
			p = apigen.Problem(r.ForbiddenApplicationProblemPlusJSONResponse)
		case apigen.UpdateSmsAlerts403ApplicationProblemPlusJSONResponse:
			p = apigen.Problem(r.ForbiddenApplicationProblemPlusJSONResponse)
		case apigen.SetSmsAlertsSecret403ApplicationProblemPlusJSONResponse:
			p = apigen.Problem(r.ForbiddenApplicationProblemPlusJSONResponse)
		case apigen.TestSmsAlerts403ApplicationProblemPlusJSONResponse:
			p = apigen.Problem(r.ForbiddenApplicationProblemPlusJSONResponse)
		case apigen.ListSmsAlertDeliveries403ApplicationProblemPlusJSONResponse:
			p = apigen.Problem(r.ForbiddenApplicationProblemPlusJSONResponse)
		default:
			t.Fatalf("%s: %T, want a 403", name, resp)
		}
		if p.Code != "EDITION_REQUIRED" || p.Feature == nil || *p.Feature != "sms-alerts" || p.Edition == nil || *p.Edition != "standard" {
			t.Fatalf("%s: %+v", name, p)
		}
	}
	r1, err := s.GetSmsAlerts(ctx, apigen.GetSmsAlertsRequestObject{})
	check("get", r1, err)
	r2, err := s.UpdateSmsAlerts(ctx, apigen.UpdateSmsAlertsRequestObject{Body: &apigen.SmsAlertsUpdate{}})
	check("update", r2, err)
	r3, err := s.SetSmsAlertsSecret(ctx, apigen.SetSmsAlertsSecretRequestObject{Body: &apigen.SetSmsAlertsSecretJSONRequestBody{}})
	check("secret", r3, err)
	r4, err := s.TestSmsAlerts(ctx, apigen.TestSmsAlertsRequestObject{Body: &apigen.TestSmsAlertsJSONRequestBody{}})
	check("test", r4, err)
	r5, err := s.ListSmsAlertDeliveries(ctx, apigen.ListSmsAlertDeliveriesRequestObject{})
	check("deliveries", r5, err)
}

func TestSmsAlertsMapping(t *testing.T) {
	id := uuid.New()
	st := smsalert.Settings{Status: "active", Label: "BastionOS", Language: "fr",
		Provider:   smsalert.Provider{Kind: smsalert.ProviderHTTP, URL: "https://sms.example/send", Body: "json", Auth: "bearer", HasSecret: true},
		Recipients: []smsalert.Recipient{{ID: id, Name: "Astreinte", Phone: "+41791234567", Triggers: []string{"panic"}, Enabled: true}}}
	out := toAPISmsAlerts(st)
	if out.Provider == nil || out.Provider.Kind != "http" || out.Provider.Account != nil || *out.Provider.Url != "https://sms.example/send" ||
		!*out.Provider.HasSecret || *out.Provider.Auth != "bearer" {
		t.Fatalf("provider %+v", out.Provider)
	}
	if len(out.Recipients) != 1 || out.Recipients[0].Triggers[0] != "panic" {
		t.Fatalf("recipients %+v", out.Recipients)
	}
	if toAPISmsAlerts(smsalert.Settings{}).Provider != nil {
		t.Fatal("no provider shown as one")
	}
	off := false
	in := []apigen.SmsRecipientInput{{Name: "a", Phone: "+41791234567", Triggers: []apigen.SmsAlertTrigger{"panic"}},
		{Name: "b", Phone: "+41791234568", Enabled: &off}}
	got := *fromAPISmsRecipients(&in)
	if !got[0].Enabled || got[1].Enabled || got[0].Triggers[0] != "panic" {
		t.Fatalf("%+v", got)
	}
}
