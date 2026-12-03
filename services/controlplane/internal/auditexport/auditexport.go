// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package auditexport is the core's side of the audit export to log
// platforms (ADR-0050), an Enterprise Basic function (ADR-0098): the types
// the API speaks and the Service the Enterprise build implements. The core
// holds no code that sends an event; with no Service (Community), the API
// lists no destination and answers EDITION_REQUIRED to every change. The
// audit trail itself, its chain and its local search are the core's.
package auditexport

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

// Kinds of destination.
const (
	KindLoki          = "loki"
	KindElasticsearch = "elasticsearch"
	KindOpenSearch    = "opensearch"
	KindSyslog        = "syslog"
	KindJetStream     = "jetstream"
)

// Authentication schemes.
const (
	AuthNone   = "none"
	AuthBasic  = "basic"
	AuthBearer = "bearer"
	AuthAPIKey = "api_key"
	// AuthCreds is a NATS credentials file (user JWT and NKey seed).
	AuthCreds = "creds"
)

// DefaultIndex is the prefix of the monthly Elasticsearch or OpenSearch
// indices (monthlyIndex)
// when none is given.
const DefaultIndex = "bastionos-audit"

// Audit events of the exporter itself, in the system organization.
const (
	ExportFailing   = "bastionos.audit.admin.audit_export.failing/v1"
	ExportRecovered = "bastionos.audit.admin.audit_export.recovered/v1"
)

// Errors.
var (
	ErrInvalid          = errors.New("auditexport: invalid destination")
	ErrNotFound         = errors.New("auditexport: destination not found")
	ErrConflict         = errors.New("auditexport: destination name taken")
	ErrVaultUnavailable = errors.New("auditexport: secret store unavailable")
)

// ClientCert describes the certificate a destination presents for mutual
// TLS.
type ClientCert struct {
	Subject  string
	Issuer   string
	NotAfter time.Time
	SHA256   string // of the leaf certificate, in hexadecimal
	HasKey   bool
}

// Destination is where events are sent, and how delivery goes.
type Destination struct {
	ID         uuid.UUID
	Name       string
	Kind       string
	Endpoint   string     // a base URL (Loki, Elasticsearch, OpenSearch) or host:port (Syslog)
	SourceOrg  *uuid.UUID // nil: every organization
	Categories []string   // audit search categories; empty: every event
	Auth       string
	Username   string
	HasSecret  bool
	Tenant     string // Loki's X-Scope-OrgID
	Index      string // Elasticsearch, OpenSearch
	CAPEM      string // extra trusted certificates; empty: the system's
	// ClientCertPEM is the chain presented for mutual TLS, its leaf first;
	// empty: none. ClientCert describes it.
	ClientCertPEM string
	ClientCert    *ClientCert
	Status        string
	StartAt       time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time

	LastDeliveryAt *time.Time
	LastError      string
	LastErrorAt    *time.Time
	FailingSince   *time.Time
	Delivered      int64
	Backlog        int64

	// SecretRef and ClientKeyRef are where the secret and the client key
	// are kept in OpenBao (path@version), "" for none: references, never
	// the secrets, and the API never returns them.
	SecretRef    string
	ClientKeyRef string
	// ClientKey is the client certificate's private key, loaded for
	// delivery only.
	ClientKey string
}

// Input is a destination as an administrator gives it. Pointer fields of
// an update are left as they are when nil.
type Input struct {
	Name       *string
	Kind       *string
	Endpoint   *string
	SourceOrg  *uuid.UUID // nil keeps it on update
	AllOrgs    bool       // on update: every organization again
	Categories *[]string
	Auth       *string
	Username   *string
	Tenant     *string
	Index      *string
	CAPEM      *string
	Status     *string
	FromStart  bool // on create: also the events already recorded
}

// Service is the audit export, implemented by the Enterprise build.
type Service interface {
	List(ctx context.Context) ([]Destination, error)
	Get(ctx context.Context, id uuid.UUID) (Destination, error)
	Create(ctx context.Context, in Input) (Destination, error)
	Update(ctx context.Context, id uuid.UUID, in Input) (Destination, error)
	Delete(ctx context.Context, id uuid.UUID) error
	SetSecret(ctx context.Context, id uuid.UUID, secret string) error
	SetClientCertificate(ctx context.Context, id uuid.UUID, chain, key string) (Destination, error)
	RemoveClientCertificate(ctx context.Context, id uuid.UUID) (Destination, error)
	// Test sends a test event to a destination; it changes nothing.
	Test(ctx context.Context, id uuid.UUID) error
}
