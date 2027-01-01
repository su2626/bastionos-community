// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package recstorage tells a gateway where the recordings go now
// (ADR-0166): the storage chosen in the console, asked of the control
// plane before each upload, or the installation's own (BASTION_S3_*).
package recstorage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/objectstore"
	"github.com/su2626/bastionos/libs/go/platform/sessionrec"
	"github.com/su2626/bastionos/libs/go/platform/targetguard"
)

// Path is the route of the gateway API that answers a Location, under its
// prefix.
const Path = "/recording-storage"

// Location is where recordings are to be stored. An empty ID is the
// installation's own storage; the rest is then empty.
type Location struct {
	ID        string `json:"id,omitempty"`
	Revision  int64  `json:"revision,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"` // empty: AWS S3 of Region
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
	PathStyle bool   `json:"path_style,omitempty"`
	CAPEM     string `json:"ca_pem,omitempty"`
	AccessKey string `json:"access_key,omitempty"`
	SecretKey string `json:"secret_key,omitempty"`
}

// Config is the connection to l.
func (l Location) Config() *objectstore.Config {
	return &objectstore.Config{Endpoint: l.Endpoint, Region: l.Region, Bucket: l.Bucket, Prefix: l.Prefix, PathStyle: l.PathStyle,
		CAPEM: l.CAPEM, AccessKey: l.AccessKey, SecretKey: l.SecretKey}
}

// Resolver keeps the storage of new recordings for a gateway.
type Resolver struct {
	// Own is the installation's own storage.
	Own sessionrec.Uploader
	// Ask reads the storage from the control plane. ErrUnknownRoute means
	// a control plane older than the console's setting.
	Ask func(ctx context.Context) (Location, error)
	Log *slog.Logger

	mu    sync.Mutex
	known bool
	at    Location
	to    sessionrec.Uploader
}

// ErrUnknownRoute means that the control plane does not know the route (it is being
// upgraded): the installation's own storage serves.
var ErrUnknownRoute = errors.New("the control plane does not know the storage of recordings")

const (
	askTimeout = 10 * time.Second
	watchEvery = time.Minute
)

// Current implements sessionrec.Storages. While the control plane does not
// answer, the last storage it named serves: each recording is reported
// with the storage it went to, so it is found there whatever was chosen
// since. A gateway that never had an answer waits for one: sending to the
// wrong place would put a recording on a disk the administrator took it
// away from.
func (r *Resolver) Current(ctx context.Context) (sessionrec.Uploader, string, error) {
	actx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	l, err := r.Ask(actx)
	if errors.Is(err, ErrUnknownRoute) {
		l, err = Location{}, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		if r.known {
			return r.to, r.at.ID, nil
		}
		// Not wrapped: whatever the answer, it is worth another try.
		return nil, "", fmt.Errorf("the storage of recordings is not known yet: %s", err.Error())
	}
	if r.known && l == r.at {
		return r.to, l.ID, nil
	}
	to := r.Own
	if l.ID != "" {
		s, err := objectstore.New(l.Config())
		if err != nil {
			return nil, "", err
		}
		to = s
	}
	if r.Log != nil && (r.known || l.ID != "") {
		r.Log.Info("storage of new recordings", "chosen_in_console", l.ID != "", "endpoint", l.Endpoint, "bucket", l.Bucket)
	}
	r.at, r.to, r.known = l, to, true
	// The storage is never the target of a session (ADR-0119).
	if l.ID == "" {
		targetguard.SetLearned("")
	} else {
		targetguard.SetLearned("the BastionOS recording storage", l.Endpoint)
	}
	return to, l.ID, nil
}

// Watch asks at start and every minute, so that the target guard knows the
// storage before a recording is sent there, and the last answer is recent
// when the control plane stops answering.
func (r *Resolver) Watch(ctx context.Context) {
	t := time.NewTicker(watchEvery)
	defer t.Stop()
	for {
		if _, _, err := r.Current(ctx); err != nil && ctx.Err() == nil && r.Log != nil {
			r.Log.Warn("storage of recordings", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
