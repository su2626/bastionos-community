// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package recstorage

import (
	"context"
	"errors"
	"io"
	"testing"
)

type own struct{}

func (own) Put(context.Context, string, io.ReadSeeker, int64, string) error { return nil }

func TestResolver(t *testing.T) {
	var at Location
	var fail error
	r := &Resolver{Own: own{}, Ask: func(context.Context) (Location, error) { return at, fail }}
	current := func(id string, ownStore, ok bool) {
		t.Helper()
		to, got, err := r.Current(t.Context())
		if (err == nil) != ok || got != id {
			t.Fatalf("got %q %v", got, err)
		}
		if _, is := to.(own); is != ownStore {
			t.Fatalf("store %T", to)
		}
	}
	// Never answered: nothing is sent to the wrong place.
	fail = errors.New("unreachable")
	current("", false, false)
	// A control plane being upgraded.
	fail = ErrUnknownRoute
	current("", true, true)
	fail = nil
	at = Location{ID: "a", Revision: 1, Endpoint: "https://s3.example", Region: "eu", Bucket: "bucket", AccessKey: "k", SecretKey: "s"}
	current("a", false, true)
	first := r.to
	current("a", false, true)
	if r.to != first {
		t.Error("the store is opened again for the same storage")
	}
	// The control plane stops answering: the last answer serves.
	fail = errors.New("unreachable")
	current("a", false, true)
	fail = nil
	at.Revision = 2
	current("a", false, true)
	if r.to == first {
		t.Error("new keys are not taken")
	}
	at = Location{}
	current("", true, true)
}
