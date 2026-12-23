// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/config"
)

func TestBackupTargetCommand(t *testing.T) {
	run := func(env map[string]string, args ...string) (int, string) {
		var out, errOut bytes.Buffer
		cfg := config.NewWith(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
		rc := runBackupTarget(context.Background(), app.CommandEnv{
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Config: cfg, Stdout: &out, Stderr: &errOut,
		}, args)
		return rc, out.String() + errOut.String()
	}
	for _, args := range [][]string{nil, {"nope"}, {"put", "only-a-name"}, {"get"}, {"delete"}, {"list", "extra"}} {
		if rc, msg := run(nil, args...); rc != 2 || !strings.Contains(msg, "usage") {
			t.Errorf("%v: %d %q", args, rc, msg)
		}
	}
	// No target configured, or a half-configured one: refused before any
	// connection, and a secret is never taken inline.
	if rc, msg := run(nil, "list"); rc != 1 || !strings.Contains(msg, "BASTION_BACKUP_TARGET") {
		t.Errorf("no target: %d %q", rc, msg)
	}
	if rc, msg := run(map[string]string{"BASTION_BACKUP_TARGET": "s3", "BASTION_BACKUP_S3_BUCKET": "b", "BASTION_BACKUP_S3_SECRET_KEY": "inline"}, "check"); rc != 1 || !strings.Contains(msg, "_FILE") {
		t.Errorf("inline secret: %d %q", rc, msg)
	}
	if rc, msg := run(map[string]string{"BASTION_BACKUP_SFTP_HOST": "bad host!"}, "host-key"); rc != 1 {
		t.Errorf("host-key of an invalid host: %d %q", rc, msg)
	}
}
