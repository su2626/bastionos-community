// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package rotation

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

type fakeCP struct {
	mu       sync.Mutex
	outcomes []string
	ended    []string
}

func (c *fakeCP) ClaimRotation(context.Context, time.Duration, []string) (dbcore.Grant, bool, error) {
	return dbcore.Grant{}, false, nil
}

func (c *fakeCP) Rotation(_ context.Context, _ dbcore.Grant, outcome, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.outcomes = append(c.outcomes, outcome+" "+reason)
	return nil
}

func (c *fakeCP) Start(context.Context, dbcore.Grant) error { return nil }

func (c *fakeCP) End(_ context.Context, _ dbcore.Grant, _ bool, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = append(c.ended, reason)
	return nil
}

type vault map[string]string

func (v vault) UnwrapKV(_ context.Context, w openbao.WrappedSecret) (map[string]string, error) {
	p, ok := v[w.Token]
	if !ok {
		return nil, errors.New("unknown token")
	}
	return map[string]string{"password": p}, nil
}

// engine is a server holding one password.
type engine struct {
	password string
	change   func(e *engine, current, next string) error
	down     bool // unreachable when signing in
}

func (e *engine) Change(_ context.Context, _ dbcore.Grant, current, next string) error {
	if current != e.password {
		return dbcore.ErrRotationSignIn
	}
	return e.change(e, current, next)
}

func (e *engine) SignIn(_ context.Context, _ dbcore.Grant, password string) error {
	switch {
	case e.down:
		return dbcore.ErrRotationUnreachable
	case password != e.password:
		return dbcore.ErrRotationSignIn
	}
	return nil
}

// TestOutcomes: what each engine answer makes of a rotation.
func TestOutcomes(t *testing.T) {
	set := func(e *engine, _, next string) error { e.password = next; return nil }
	lostAfter := func(e *engine, _, next string) error { e.password = next; return errors.New("connection reset") }
	lostBefore := func(*engine, string, string) error { return errors.New("connection reset") }
	cases := []struct {
		name    string
		e       *engine
		current string
		want    string
	}{
		{"changed", &engine{password: "old", change: set}, "old", "succeeded "},
		{"wrong current", &engine{password: "other", change: set}, "old", "failed " + ReasonSignIn},
		{"refused", &engine{password: "old", change: func(*engine, string, string) error { return dbcore.ErrRotationRefused }}, "old",
			"failed " + ReasonStatement},
		{"needs verified tls", &engine{password: "old", change: func(*engine, string, string) error { return dbcore.ErrRotationNeedsVerifiedTLS }},
			"old", "failed " + ReasonTLSUnverified},
		{"unreachable", &engine{password: "old", change: func(*engine, string, string) error { return dbcore.ErrRotationUnreachable }}, "old",
			"failed " + ReasonUnreachable},
		{"lost after the change", &engine{password: "old", change: lostAfter}, "old", "succeeded "},
		{"lost before the change", &engine{password: "old", change: lostBefore}, "old", "failed " + ReasonLost},
		{"said changed, kept the old", &engine{password: "old", change: func(*engine, string, string) error { return nil }}, "old",
			"failed " + ReasonNewRefused},
		{"check unreachable", &engine{password: "old", change: func(e *engine, _, next string) error { e.password, e.down = next, true; return nil }},
			"old", "uncertain " + ReasonVerifyUnreach},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cp := &fakeCP{}
			w := &Worker{CP: cp, Vault: vault{"s.cur": c.current, "s.new": "new"}, Engines: map[string]dbcore.RotationEngine{"postgresql": c.e},
				Log: slog.New(slog.DiscardHandler)}
			w.Make(context.Background(), dbcore.Grant{ID: "c1", CredentialType: "password", Actions: []string{"connect"}, Mode: dbcore.ModeRotate,
				Credential: openbao.WrappedSecret{Token: "s.cur"},
				Rotation:   &dbcore.RotationGrant{ID: "r1", Method: "database", Protocol: "postgresql", NewPassword: openbao.WrappedSecret{Token: "s.new"}}})
			if len(cp.outcomes) != 1 || cp.outcomes[0] != c.want || len(cp.ended) != 1 {
				t.Fatalf("%q ended %q", cp.outcomes, cp.ended)
			}
		})
	}
	// A grant it does not make: another protocol, or not a rotation.
	cp := &fakeCP{}
	w := &Worker{CP: cp, Vault: vault{}, Engines: map[string]dbcore.RotationEngine{}, Log: slog.New(slog.DiscardHandler)}
	w.Make(context.Background(), dbcore.Grant{ID: "c1", CredentialType: "password", Actions: []string{"connect"}, Mode: dbcore.ModeRotate,
		Rotation: &dbcore.RotationGrant{Method: "database", Protocol: "oracle"}})
	if cp.outcomes[0] != "failed "+ReasonRefusedGrant {
		t.Fatal(cp.outcomes)
	}
}
