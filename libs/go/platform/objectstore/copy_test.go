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
)

func TestPartSize(t *testing.T) {
	if p := PartSize(1<<30, 0); p != minPartSize {
		t.Fatalf("1 GiB: %d", p)
	}
	// 1 TiB does not fit in 10 000 parts of 16 MiB.
	if p := PartSize(1<<40, 0); (int64(1)<<40)/p >= maxParts {
		t.Fatalf("1 TiB: %d-byte parts", p)
	}
}

func TestLoadSource(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := loader(t, map[string]string{"BASTION_S3_BUCKET": "new-bucket",
		"BASTION_SOURCE_S3_BUCKET": "old-bucket", "BASTION_SOURCE_S3_ENDPOINT": "http://seaweedfs:8333", "BASTION_SOURCE_S3_ALLOW_HTTP": "true",
		"BASTION_SOURCE_S3_ACCESS_KEY_FILE": key, "BASTION_SOURCE_S3_SECRET_KEY_FILE": key})
	to, from := Load(l), LoadSource(l)
	if err := l.Err(); err != nil {
		t.Fatal(err)
	}
	if to.Bucket != "new-bucket" || from.Bucket != "old-bucket" || from.Endpoint != "http://seaweedfs:8333" || from.AccessKey != "k" {
		t.Fatalf("%+v %+v", to, from)
	}
	// Plain HTTP is allowed for one storage at a time.
	l = loader(t, map[string]string{"BASTION_SOURCE_S3_BUCKET": "old-bucket", "BASTION_SOURCE_S3_ENDPOINT": "http://s3.example",
		"BASTION_S3_ALLOW_HTTP": "true", "BASTION_SOURCE_S3_ACCESS_KEY_FILE": key, "BASTION_SOURCE_S3_SECRET_KEY_FILE": key})
	LoadSource(l)
	if l.Err() == nil {
		t.Fatal("a plain http source was accepted")
	}
}

// TestCopy moves recordings between two storages of a real S3 server (see
// TestStore): one with a prefix, one without, a multipart object included.
func TestCopy(t *testing.T) {
	endpoint := os.Getenv("BASTION_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("BASTION_TEST_S3_ENDPOINT not set")
	}
	ctx := t.Context()
	open := func(bucket, prefix string) *Store {
		s, err := New(&Config{Endpoint: endpoint, Region: "us-east-1", Bucket: bucket, Prefix: prefix, PathStyle: true,
			AccessKey: os.Getenv("BASTION_TEST_S3_ACCESS_KEY"), SecretKey: os.Getenv("BASTION_TEST_S3_SECRET_KEY")})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.CreateBucket(ctx); err != nil {
			t.Fatal(err)
		}
		return s
	}
	from, to := open("bastionos-copy-from", ""), open("bastionos-copy-to", "bastion/prod")
	big := bytes.Repeat([]byte("0123456789abcdef"), (multipartFrom+5)/16+1)
	objects := map[string][]byte{"recordings/o/c/0.bosrec": []byte("small"), "recordings/o/c/1.bosrec": big, "recordings/o/empty/0.bosrec": {}, "other/x": []byte("x")}
	for k, b := range objects {
		if err := from.Put(ctx, k, bytes.NewReader(b), int64(len(b)), "application/octet-stream"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for k := range objects {
			_ = from.Delete(t.Context(), k)
			_ = to.Delete(t.Context(), k)
		}
	})
	if err := to.Probe(ctx); err != nil {
		t.Fatalf("probe: %v", err)
	}
	missing := *to
	missing.bucket += "-missing"
	if err := missing.Probe(ctx); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("probe of a missing bucket: %v", err)
	}
	// An object cut short by an earlier copy is copied again.
	if err := to.Put(ctx, "recordings/o/c/0.bosrec", bytes.NewReader([]byte("sm")), 2, "application/octet-stream"); err != nil {
		t.Fatal(err)
	}
	c, err := Copy(ctx, from, to, "recordings/", nil)
	if err != nil || c.Copied != 3 || c.Present != 0 || c.Bytes != int64(len(big)+5) {
		t.Fatalf("copy: %+v, %v", c, err)
	}
	for k, want := range objects {
		r, _, err := to.Get(ctx, k)
		if k == "other/x" {
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("%s copied: %v", k, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %d bytes of %d, %v", k, len(got), len(want), err)
		}
	}
	// Run again, nothing is left to copy.
	if c, err = Copy(ctx, from, to, "recordings/", nil); err != nil || c.Copied != 0 || c.Present != 3 {
		t.Fatalf("second copy: %+v, %v", c, err)
	}
}
