// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mailnotify

import (
	"context"
	"crypto/x509"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Service keeps the relay's settings and the rules, reads the events and
// sends the e-mails.
type Service struct {
	db        *store.DB
	seal      Sealer
	dial      Dialer
	roots     *x509.CertPool
	now       func() time.Time
	publicURL string
	hello     string
	// Instance names this control plane in the lease: one sends at a
	// time.
	Instance string
	// Log reports a failed pass.
	Log func(ctx context.Context, msg string, args ...any)
}

// New returns a Service. seal may be nil: no password can then be kept.
// publicURL is the console's address, put in the messages.
func New(db *store.DB, seal Sealer, dial Dialer, publicURL string) *Service {
	hello := "localhost"
	if u, err := url.Parse(publicURL); err == nil && u.Hostname() != "" {
		hello = u.Hostname()
	}
	inst, _ := os.Hostname()
	if inst == "" {
		inst = "controlplane"
	}
	return &Service{db: db, seal: seal, dial: dial, now: func() time.Time { return time.Now().UTC() },
		publicURL: strings.TrimSuffix(publicURL, "/"), hello: hello, Instance: inst + "/" + uuid.NewString()[:8]}
}

// SetRoots sets the authorities the relay's certificate is checked
// against (nil: the system's).
func (s *Service) SetRoots(p *x509.CertPool) { s.roots = p }

func (s *Service) log(ctx context.Context, msg string, args ...any) {
	if s.Log != nil {
		s.Log(ctx, msg, args...)
	}
}

// link is the console's address of path, or "" without a public URL.
func (s *Service) link(path string) string {
	if s.publicURL == "" {
		return ""
	}
	return s.publicURL + path
}

func (s *Service) footer(t phrases) string {
	f := t.footer
	if s.publicURL != "" {
		f = s.publicURL + "\n" + f
	}
	return "-- \n" + f
}
