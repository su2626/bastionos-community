// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package objectstore

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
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
	testErase(t, s)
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

// testErase erases an object, first from a bucket without versions, then
// once it keeps them.
func testErase(t *testing.T, s *Store) {
	t.Helper()
	ctx := t.Context()
	put := func(key, body string) {
		t.Helper()
		if err := s.Put(ctx, key, strings.NewReader(body), int64(len(body)), "application/octet-stream"); err != nil {
			t.Fatal(err)
		}
	}
	versions := func(key string) int {
		t.Helper()
		out, err := s.s3.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(s.bucket), Prefix: aws.String(s.key(key))})
		if err != nil {
			t.Fatal(err)
		}
		return len(out.Versions) + len(out.DeleteMarkers)
	}
	put("e/1.rec", "one")
	for range 2 {
		if err := s.Erase(ctx, "e/1.rec"); err != nil {
			t.Fatalf("without versions: %v", err)
		}
	}
	if _, _, err := s.Get(ctx, "e/1.rec"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("erased: %v", err)
	}

	// The same bucket: each takes several of the test store's volumes.
	versioning := func(status types.BucketVersioningStatus) {
		t.Helper()
		if _, err := s.s3.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: aws.String(s.bucket),
			VersioningConfiguration: &types.VersioningConfiguration{Status: status}}); err != nil {
			t.Fatal(err)
		}
	}
	versioning(types.BucketVersioningStatusEnabled)
	defer versioning(types.BucketVersioningStatusSuspended)
	// Written twice and already deleted, as by a retention: only a marker
	// shows, the versions are still there.
	put("e/1.rec", "one")
	put("e/1.rec", "two")
	put("e/1.rec.other", "kept")
	if err := s.Delete(ctx, "e/1.rec"); err != nil {
		t.Fatal(err)
	}
	if n := versions("e/1.rec"); n != 4 {
		t.Fatalf("%d versions before", n)
	}
	for range 2 {
		if err := s.Erase(ctx, "e/1.rec"); err != nil {
			t.Fatal(err)
		}
	}
	if n := versions("e/1.rec"); n != 1 {
		t.Fatalf("%d versions left, want the other object's", n)
	}
	if err := s.Erase(ctx, "e/1.rec.other"); err != nil || versions("e/") != 0 {
		t.Fatalf("other object: %v", err)
	}
}

// fakeS3 answers as an S3 endpoint holding one object, k.
type fakeS3 struct {
	list    string            // the listing, or an error code
	heads   map[string]string // version ("" for the current one) to "<header>: <value>", or 404
	deleted []string
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch {
	case q.Has("versions") && !strings.HasPrefix(f.list, "<"):
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<Error><Code>"+f.list+"</Code></Error>")
	case q.Has("versions") && q.Get("key-marker") == "":
		_, _ = io.WriteString(w, "<ListVersionsResult><IsTruncated>true</IsTruncated><NextKeyMarker>k</NextKeyMarker>"+
			"<NextVersionIdMarker>m</NextVersionIdMarker><DeleteMarker><Key>k</Key><VersionId>m</VersionId></DeleteMarker></ListVersionsResult>")
	case q.Has("versions"):
		_, _ = io.WriteString(w, f.list)
	case r.Method == http.MethodHead:
		h, ok := f.heads[q.Get("versionId")]
		if name, value, set := strings.Cut(h, ": "); set {
			w.Header().Set(name, value)
		}
		if !ok || h == "x-amz-delete-marker: true" {
			w.WriteHeader(http.StatusNotFound)
		}
	case r.Method == http.MethodDelete:
		f.deleted = append(f.deleted, q.Get("versionId"))
		w.WriteHeader(http.StatusNoContent)
	}
}

// What a real store cannot be put into easily: locks on one version, and
// a listing that is refused.
func TestEraseVersions(t *testing.T) {
	const listed = `<ListVersionsResult><Version><Key>k</Key><VersionId>2</VersionId></Version>` +
		`<Version><Key>k</Key><VersionId>1</VersionId></Version><Version><Key>k2</Key><VersionId>9</VersionId></Version></ListVersionsResult>`
	for name, tc := range map[string]struct {
		s3      fakeS3
		want    error
		deleted []string
	}{
		"all go, the marker last": {s3: fakeS3{list: listed, heads: map[string]string{"1": "", "2": ""}}, deleted: []string{"2", "1", "m"}},
		"an older version is held": {s3: fakeS3{list: listed, heads: map[string]string{"1": "x-amz-object-lock-legal-hold: ON", "2": ""}},
			want: ErrLocked},
		"no listing, no versions":       {s3: fakeS3{list: "NotImplemented", heads: map[string]string{"": ""}}, deleted: []string{""}},
		"no listing, nothing stored":    {s3: fakeS3{list: "AccessDenied"}},
		"no listing, versions":          {s3: fakeS3{list: "AccessDenied", heads: map[string]string{"": "x-amz-version-id: 2"}}, want: ErrVersionsHidden},
		"no listing, versions, deleted": {s3: fakeS3{list: "AccessDenied", heads: map[string]string{"": "x-amz-delete-marker: true"}}, want: ErrVersionsHidden},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(&tc.s3)
			defer srv.Close()
			s, err := New(&Config{Endpoint: srv.URL, Region: "us-east-1", Bucket: "b", PathStyle: true, AccessKey: "a", SecretKey: "s"})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Erase(t.Context(), "k"); !errors.Is(err, tc.want) {
				t.Fatalf("erase: %v", err)
			}
			if !slices.Equal(tc.s3.deleted, tc.deleted) {
				t.Fatalf("deleted %q", tc.s3.deleted)
			}
		})
	}
}
