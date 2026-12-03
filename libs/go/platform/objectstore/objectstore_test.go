// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package objectstore

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/su2626/bastionos/libs/go/platform/config"
)

func loader(t *testing.T, env map[string]string) *config.Loader {
	t.Helper()
	dir := t.TempDir()
	for k, v := range map[string]string{"access": "AKIDEXAMPLE", "secret": "s3cr3t"} {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	full := map[string]string{
		"BASTION_S3_ACCESS_KEY_FILE": filepath.Join(dir, "access"),
		"BASTION_S3_SECRET_KEY_FILE": filepath.Join(dir, "secret"),
	}
	for k, v := range env {
		if v == "-" {
			delete(full, k)
			continue
		}
		full[k] = v
	}
	return config.NewWith(func(k string) (string, bool) { v, ok := full[k]; return v, ok })
}

func TestLoad(t *testing.T) {
	l := loader(t, map[string]string{})
	if c := Load(l); c != nil || l.Err() != nil {
		t.Fatalf("unset bucket: %+v %v", c, l.Err())
	}
	l = loader(t, map[string]string{"BASTION_S3_BUCKET": "recordings", "BASTION_S3_ENDPOINT": "https://s3.example:9000/",
		"BASTION_S3_PREFIX": "/bastion/"})
	c := Load(l)
	if l.Err() != nil || c.Endpoint != "https://s3.example:9000" || c.Region != "us-east-1" || !c.PathStyle ||
		c.Prefix != "bastion" || c.AccessKey != "AKIDEXAMPLE" || c.SecretKey != "s3cr3t" {
		t.Fatalf("%+v %v", c, l.Err())
	}
	for name, env := range map[string]map[string]string{
		"plain http":   {"BASTION_S3_BUCKET": "recordings", "BASTION_S3_ENDPOINT": "http://seaweedfs:8333"},
		"bad bucket":   {"BASTION_S3_BUCKET": "Bad_Bucket"},
		"no secret":    {"BASTION_S3_BUCKET": "recordings", "BASTION_S3_SECRET_KEY_FILE": "-"},
		"inline key":   {"BASTION_S3_BUCKET": "recordings", "BASTION_S3_SECRET_KEY": "leak"},
		"bad endpoint": {"BASTION_S3_BUCKET": "recordings", "BASTION_S3_ENDPOINT": "s3.example"},
		"missing CA":   {"BASTION_S3_BUCKET": "recordings", "BASTION_S3_CA_FILE": "/nonexistent"},
	} {
		l := loader(t, env)
		Load(l)
		if l.Err() == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(l.Err().Error(), "leak") || strings.Contains(l.Err().Error(), "s3cr3t") {
			t.Errorf("%s: error quotes a secret: %v", name, l.Err())
		}
	}
	l = loader(t, map[string]string{"BASTION_S3_BUCKET": "recordings", "BASTION_S3_ENDPOINT": "http://seaweedfs:8333",
		"BASTION_S3_ALLOW_HTTP": "true"})
	if Load(l); l.Err() != nil {
		t.Fatalf("development http: %v", l.Err())
	}
}

// TestStore runs against an S3-compatible store given by
// BASTION_TEST_S3_ENDPOINT, BASTION_TEST_S3_ACCESS_KEY and
// BASTION_TEST_S3_SECRET_KEY (scripts start SeaweedFS for it).
func TestStore(t *testing.T) {
	endpoint := os.Getenv("BASTION_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("BASTION_TEST_S3_ENDPOINT not set")
	}
	c := &Config{Endpoint: endpoint, Region: "us-east-1", Bucket: "bastionos-test", Prefix: "t", PathStyle: true,
		AccessKey: os.Getenv("BASTION_TEST_S3_ACCESS_KEY"), SecretKey: os.Getenv("BASTION_TEST_S3_SECRET_KEY")}
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := s.CreateBucket(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateBucket(ctx); err != nil {
		t.Fatalf("second create: %v", err)
	}
	if err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte("recording "), 100000)
	if err := s.Put(ctx, "a/b.rec", bytes.NewReader(body), int64(len(body)), "application/octet-stream"); err != nil {
		t.Fatal(err)
	}
	r, size, err := s.Get(ctx, "a/b.rec")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || size != int64(len(body)) || !bytes.Equal(got, body) {
		t.Fatalf("get: %d bytes, size %d, %v", len(got), size, err)
	}
	if _, _, err := s.Get(ctx, "a/missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	// Deleting removes the object, and deleting it again succeeds.
	for range 2 {
		if err := s.Delete(ctx, "a/b.rec"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.Get(ctx, "a/b.rec"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted: %v", err)
	}
	// Wrong credentials are refused.
	bad := *c
	bad.SecretKey = "wrong"
	sb, err := New(&bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.Check(ctx); err == nil {
		t.Fatal("wrong secret accepted")
	}
}

// An object under a legal hold or a retention that has not ended is not
// deleted: S3 would only add a delete marker in front of it.
func TestLocked(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	later, earlier := now.Add(time.Hour), now.Add(-time.Hour)
	for name, tc := range map[string]struct {
		head   s3.HeadObjectOutput
		locked bool
	}{
		"no lock":           {},
		"legal hold":        {head: s3.HeadObjectOutput{ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn}, locked: true},
		"legal hold off":    {head: s3.HeadObjectOutput{ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOff}},
		"compliance":        {head: s3.HeadObjectOutput{ObjectLockMode: types.ObjectLockModeCompliance, ObjectLockRetainUntilDate: &later}, locked: true},
		"governance":        {head: s3.HeadObjectOutput{ObjectLockMode: types.ObjectLockModeGovernance, ObjectLockRetainUntilDate: &later}, locked: true},
		"retention ended":   {head: s3.HeadObjectOutput{ObjectLockMode: types.ObjectLockModeCompliance, ObjectLockRetainUntilDate: &earlier}},
		"mode without date": {head: s3.HeadObjectOutput{ObjectLockMode: types.ObjectLockModeCompliance}},
	} {
		t.Run(name, func(t *testing.T) {
			err := locked(&tc.head, now)
			if errors.Is(err, ErrLocked) != tc.locked {
				t.Fatalf("locked: %v", err)
			}
		})
	}
}
