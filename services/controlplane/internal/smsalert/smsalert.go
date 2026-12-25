// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package smsalert is the core's side of the security alerts by SMS
// (ADR-0101), an Enterprise Standard function: the types the API speaks
// and the Service the Enterprise build implements. The core holds no code
// that sends a message; with no Service (Community), the API answers
// EDITION_REQUIRED.
package smsalert

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
)

// Triggers: what sends an alert, each read from the audit chain.
const (
	TriggerPanic              = "panic"
	TriggerCommandAlert       = "command_alert"
	TriggerCommandDenied      = "command_denied"
	TriggerSessionTerminated  = "session_terminated"
	TriggerLoginFailures      = "login_failures"
	TriggerAuditExportFailing = "audit_export_failing"
)

// Triggers lists every trigger, in the order the console shows them.
func Triggers() []string {
	return []string{TriggerPanic, TriggerCommandAlert, TriggerCommandDenied, TriggerSessionTerminated, TriggerLoginFailures,
		TriggerAuditExportFailing}
}

// ValidTrigger reports whether t is a trigger.
func ValidTrigger(t string) bool { return slices.Contains(Triggers(), t) }

// Provider kinds.
const (
	ProviderTwilio = "twilio"
	ProviderHTTP   = "http"
)

// Ways the http provider presents its secret.
const (
	AuthBearer = "bearer"
	AuthHeader = "header"
	AuthBasic  = "basic"
	AuthNone   = "none"
)

// Body types of the http provider.
const (
	BodyJSON = "json"
	BodyForm = "form"
)

// Statuses of a delivery.
const (
	Sent       = "sent"
	Failed     = "failed"
	Suppressed = "suppressed"
	Expired    = "expired"
)

// Languages of the messages.
var Languages = []string{"fr", "en", "de", "it"}

// Limits.
const (
	MaxRecipients = 20
	MaxMessage    = 320
)

// Errors of a Service.
var (
	// ErrInvalid: the settings break a rule of the contract.
	ErrInvalid = errors.New("smsalert: invalid settings")
	// ErrNotFound: no such recipient.
	ErrNotFound = errors.New("smsalert: not found")
	// ErrVaultUnavailable: OpenBao is not configured or does not answer.
	ErrVaultUnavailable = errors.New("smsalert: secret store unavailable")
	// ErrNotConfigured: no provider, or no secret where one is needed.
	ErrNotConfigured = errors.New("smsalert: provider not configured")
)

var e164 = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

// ValidPhone reports whether p is an E.164 number: "+", the country code,
// 7 to 15 digits in all.
func ValidPhone(p string) bool { return e164.MatchString(p) }

// Mask hides the middle of a phone number for the delivery log:
// +41791234567 gives +4179*****67.
func Mask(p string) string {
	if len(p) < 7 {
		return "***"
	}
	keep := 5
	out := []byte(p[:keep])
	for range len(p) - keep - 2 {
		out = append(out, '*')
	}
	return string(append(out, p[len(p)-2:]...))
}

// Provider is the SMS provider of the installation.
type Provider struct {
	Kind string // ProviderTwilio, ProviderHTTP, or "" for none
	// Account is Twilio's account SID.
	Account string
	// Sender is the number, the alphanumeric sender or Twilio's Messaging
	// Service SID (MG…) messages come from.
	Sender string
	// URL, Body, Template, Auth, Header and Username are the http
	// provider's.
	URL      string
	Body     string
	Template string
	Auth     string
	Header   string
	Username string
	// HasSecret: a secret is kept in OpenBao.
	HasSecret bool
}

// Recipient receives the alerts of its triggers.
type Recipient struct {
	ID       uuid.UUID
	Name     string
	Phone    string
	Triggers []string
	Enabled  bool
}

// Settings are the installation's SMS alerts.
type Settings struct {
	Status   string // active or disabled
	Label    string
	Language string
	Provider Provider
	// Recipients, ordered by name.
	Recipients []Recipient
	// CooldownSeconds is the wait, per recipient and trigger, between two
	// messages.
	CooldownSeconds int
	DailyLimit      int
	// LoginFailureThreshold is the number of failed sign-ins in 10 minutes
	// that sends login_failures.
	LoginFailureThreshold int
	// Health.
	SentToday    int
	LastSentAt   *time.Time
	LastError    *string
	LastErrorAt  *time.Time
	FailingSince *time.Time
	UpdatedAt    *time.Time
}

// RecipientInput is a recipient as given: ID nil for a new one.
type RecipientInput struct {
	ID       *uuid.UUID
	Name     string
	Phone    string
	Triggers []string
	Enabled  bool
}

// Input changes the settings: nil fields keep their value. Recipients,
// when set, replace the whole list. Changing the provider's kind,
// account, address, authentication or user name destroys its secret.
type Input struct {
	Status                *string
	Label                 *string
	Language              *string
	Provider              *Provider
	Recipients            *[]RecipientInput
	CooldownSeconds       *int
	DailyLimit            *int
	LoginFailureThreshold *int
}

// Delivery is one line of the delivery log.
type Delivery struct {
	ID          uuid.UUID
	At          time.Time
	Trigger     string // a trigger, or "test"
	RecipientID *uuid.UUID
	Recipient   string
	Phone       string // masked
	Status      string
	Error       *string
	ProviderID  *string
	EventID     *uuid.UUID
}

// TestResult is the outcome of a test message.
type TestResult struct {
	Delivered  bool
	Error      string
	ProviderID string
}

// Service is the SMS alerts, implemented by the Enterprise build. Every
// change is audited by the Service, as actor.
type Service interface {
	Settings(ctx context.Context) (Settings, error)
	Update(ctx context.Context, actor audit.Actor, in Input) (Settings, error)
	// SetSecret keeps the provider's secret in OpenBao.
	SetSecret(ctx context.Context, actor audit.Actor, secret string) error
	// Test sends a test message to one recipient now.
	Test(ctx context.Context, actor audit.Actor, recipient uuid.UUID) (TestResult, error)
	// Deliveries are the latest attempts, newest first.
	Deliveries(ctx context.Context, limit int) ([]Delivery, error)
}
