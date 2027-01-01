// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/objectstore"
	"github.com/su2626/bastionos/services/controlplane/internal/recstore"
)

// The storage of session recordings (ADR-0163): the host's bastionos
// command runs these in one-shot containers when it moves the recordings
// to an S3 bucket of the operator's, or back. Neither check-storage nor
// copy needs the database or OpenBao: the recordings are encrypted, and
// copied as they are.

// recordingsPrefix is where recordings are in the bucket
// (sessionrec.ObjectKey).
const recordingsPrefix = "recordings/"

// checkStorageKept is the exit code of a bucket that stores and gives
// back recordings but does not let them be deleted.
const checkStorageKept = 3

func recordingStore(env app.CommandEnv, cfg *objectstore.Config, missing string) (*objectstore.Store, error) {
	if err := env.Config.Err(); err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, fmt.Errorf("%s: required", missing)
	}
	return objectstore.New(cfg)
}

func runCheckStorage(ctx context.Context, env app.CommandEnv) int {
	s, err := recordingStore(env, objectstore.Load(env.Config), "BASTION_S3_BUCKET")
	if err == nil {
		err = s.Probe(ctx)
	}
	switch {
	case err == nil:
		fmt.Fprintln(env.Stdout, "ok")
		return 0
	case errors.Is(err, objectstore.ErrKept):
		fmt.Fprintf(env.Stderr, "recordings check-storage: %v\n", err)
		return checkStorageKept
	}
	fmt.Fprintf(env.Stderr, "recordings check-storage: %v\n", err)
	return 1
}

// runShowStorage prints the bucket chosen in the console (ADR-0166), which
// comes before the installation's own storage; nothing when there is none.
func runShowStorage(ctx context.Context, env app.CommandEnv) int {
	db, ok := openAdminDB(ctx, env)
	if !ok {
		return 1
	}
	defer db.Close()
	st, err := recstore.New(db, nil, nil, nil, env.Logger).Settings(ctx)
	if err != nil {
		env.Logger.Error("recordings storage", "error", err.Error())
		return 1
	}
	if b := st.Chosen; b != nil {
		name, at := b.Bucket, b.Endpoint
		if b.Prefix != "" {
			name += "/" + b.Prefix
		}
		if at == "" {
			at = "AWS " + b.Region
		}
		fmt.Fprintf(env.Stdout, "s3 %s (%s)\n", name, at)
	}
	return 0
}

func runCopyRecordings(ctx context.Context, env app.CommandEnv) int {
	fail := func(err error) int {
		fmt.Fprintf(env.Stderr, "recordings copy: %v\n", err)
		return 1
	}
	from, err := recordingStore(env, objectstore.LoadSource(env.Config), "BASTION_SOURCE_S3_BUCKET")
	if err != nil {
		return fail(err)
	}
	to, err := recordingStore(env, objectstore.Load(env.Config), "BASTION_S3_BUCKET")
	if err != nil {
		return fail(err)
	}
	if env.Config.Bool("S3_CREATE_BUCKET", false) {
		if err := to.CreateBucket(ctx); err != nil {
			return fail(err)
		}
	}
	last := time.Now()
	c, err := objectstore.Copy(ctx, from, to, recordingsPrefix, func(c objectstore.Copied) {
		if time.Since(last) >= 10*time.Second {
			last = time.Now()
			fmt.Fprintf(env.Stderr, "%d recordings copied, %d MiB\n", c.Copied, c.Bytes>>20)
		}
	})
	if code := writeJSON(env.Stdout, c); code != 0 {
		return code
	}
	if err != nil {
		return fail(err)
	}
	return 0
}
