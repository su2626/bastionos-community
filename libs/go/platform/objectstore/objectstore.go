// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package objectstore is the S3 client of BastionOS (ADR-0010): AWS S3 or
// an S3-compatible service (SeaweedFS in development, Ceph RGW, Garage…).
// Recordings are encrypted before they reach it (ADR-0023).
package objectstore

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/config"
)

// Config is the S3 connection. Credentials come from files (config.Secret).
type Config struct {
	Endpoint  string // empty: AWS S3 of Region
	Region    string
	Bucket    string
	Prefix    string // prepended to every key, without a trailing slash
	PathStyle bool
	CAFile    string
	CAPEM     string // authorities given as PEM text, with those of CAFile
	AccessKey string
	SecretKey string
	// Dial opens the connections to the service (a net.Dialer when nil).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

var bucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// ValidBucket reports whether b can be the name of a bucket.
func ValidBucket(b string) bool { return bucketRE.MatchString(b) }

// ValidPEM reports whether pem holds at least one certificate.
func ValidPEM(pem string) bool { return x509.NewCertPool().AppendCertsFromPEM([]byte(pem)) }

// Load reads BASTION_S3_*. It returns nil when BASTION_S3_BUCKET is unset
// (no object storage configured for this component). Errors are reported
// through l.
func Load(l *config.Loader) *Config { return load(l, "S3_") }

// LoadSource reads BASTION_SOURCE_S3_*: the same settings, for the
// storage recordings are copied from (Copy).
func LoadSource(l *config.Loader) *Config { return load(l, "SOURCE_S3_") }

func load(l *config.Loader, pre string) *Config {
	bucket := l.String(pre+"BUCKET", "")
	if bucket == "" {
		return nil
	}
	c := &Config{
		Endpoint:  strings.TrimRight(l.String(pre+"ENDPOINT", ""), "/"),
		Region:    l.String(pre+"REGION", "us-east-1"),
		Bucket:    bucket,
		Prefix:    strings.Trim(l.String(pre+"PREFIX", ""), "/"),
		PathStyle: l.Bool(pre+"PATH_STYLE", true),
		CAFile:    l.String(pre+"CA_FILE", ""),
		AccessKey: l.Secret(pre + "ACCESS_KEY"),
		SecretKey: l.Secret(pre + "SECRET_KEY"),
	}
	if !bucketRE.MatchString(bucket) {
		l.Fail("BASTION_%sBUCKET: not a valid bucket name", pre)
	}
	if c.AccessKey == "" || c.SecretKey == "" {
		l.Fail("BASTION_%sACCESS_KEY_FILE and BASTION_%sSECRET_KEY_FILE: required with BASTION_%sBUCKET", pre, pre, pre)
	}
	if c.Endpoint != "" {
		u, err := url.Parse(c.Endpoint)
		switch {
		case err != nil || u.Host == "" || u.User != nil || u.RawQuery != "":
			l.Fail("BASTION_%sENDPOINT: must be a base URL such as https://s3.example:9000", pre)
		case u.Scheme == "https":
		case u.Scheme == "http" && l.Bool(pre+"ALLOW_HTTP", false):
		case u.Scheme == "http":
			l.Fail("BASTION_%sENDPOINT: https:// is required (plain http only for the development store with BASTION_%sALLOW_HTTP=true)", pre, pre)
		default:
			l.Fail("BASTION_%sENDPOINT: must start with http:// or https://", pre)
		}
	}
	if c.CAFile != "" {
		if _, err := c.rootCAs(); err != nil {
			l.Fail("BASTION_%sCA_FILE: %v", pre, err)
		}
	}
	return c
}

func (c *Config) rootCAs() (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if c.CAPEM != "" && !pool.AppendCertsFromPEM([]byte(c.CAPEM)) {
		return nil, errors.New("no PEM certificate in the text")
	}
	if c.CAFile == "" {
		return pool, nil
	}
	pem, err := os.ReadFile(c.CAFile) // #nosec G304 -- path from operator configuration
	if err != nil {
		return nil, errors.New("cannot read the file")
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("no PEM certificate in the file")
	}
	return pool, nil
}

// Store reads and writes objects of one bucket.
type Store struct {
	s3     *s3.Client
	bucket string
	prefix string
}

// ErrNotFound means there is no such object.
var ErrNotFound = errors.New("object not found")

// New returns the store of c.
func New(c *Config) (*Store, error) {
	pool, err := c.rootCAs()
	if err != nil {
		return nil, fmt.Errorf("s3 ca: %w", err)
	}
	// No deadline on a whole exchange: it would cut a large recording on a
	// slow line. A store that stops answering is given up on.
	httpc := &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           c.Dial,
		TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   8,
	}}
	opts := s3.Options{
		Region:       c.Region,
		Credentials:  aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider(c.AccessKey, c.SecretKey, "")),
		UsePathStyle: c.PathStyle,
		HTTPClient:   httpc,
		// Checksums only when the operation requires them: several
		// S3-compatible stores refuse the newer default trailers.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}
	if c.Endpoint != "" {
		opts.BaseEndpoint = aws.String(c.Endpoint)
	}
	return &Store{s3: s3.New(opts), bucket: c.Bucket, prefix: c.Prefix}, nil
}

func (s *Store) key(k string) string {
	if s.prefix == "" {
		return k
	}
	return s.prefix + "/" + k
}

// multipartFrom is the size from which Put sends an object in parts: S3
// takes 5 GiB at most in one request, and a line that breaks loses the
// part, not the whole.
const multipartFrom = 64 << 20

// Put stores the size bytes of body under key.
func (s *Store) Put(ctx context.Context, key string, body io.ReadSeeker, size int64, contentType string) error {
	if size >= multipartFrom {
		return Upload(ctx, s.s3, s.bucket, s.key(key), body, size, 0, contentType)
	}
	_, err := s.s3.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(s.bucket), Key: aws.String(s.key(key)), Body: body,
		ContentLength: aws.Int64(size), ContentType: aws.String(contentType),
	})
	if err != nil {
		return fmt.Errorf("s3 put: %w", err)
	}
	return nil
}

// Get returns the object stored under key and its size; the caller closes
// it.
func (s *Store) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	out, err := s.s3.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.key(key))})
	var nsk *types.NoSuchKey
	if errors.As(err, &nsk) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, fmt.Errorf("s3 get: %w", err)
	}
	return out.Body, aws.ToInt64(out.ContentLength), nil
}

// ErrLocked means the object is under Object Lock retention or a legal
// hold: it is not deleted.
var ErrLocked = errors.New("object locked")

// Delete removes the object stored under key. Deleting a key that holds
// nothing succeeds, so a purge can be run again. On a bucket with
// versioning, it adds a delete marker: the bucket's lifecycle rules remove
// the older versions (Erase removes them at once). An object under Object Lock retention or a legal
// hold is refused with ErrLocked: S3 would accept a delete marker for it,
// hiding an object the bucket keeps.
func (s *Store) Delete(ctx context.Context, key string) error {
	return s.deleteAt(ctx, key, time.Now())
}

func (s *Store) deleteAt(ctx context.Context, key string, now time.Time) error {
	head, err := s.s3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.key(key))})
	switch {
	case notFound(err):
		return nil
	case err != nil:
		return fmt.Errorf("s3 head: %w", err)
	}
	if err := locked(head, now); err != nil {
		return err
	}
	if _, err := s.s3.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.key(key))}); err != nil {
		return fmt.Errorf("s3 delete: %w", err)
	}
	return nil
}

// ErrVersionsHidden means the bucket keeps older versions of an object and
// does not let them be listed: they cannot be erased.
var ErrVersionsHidden = errors.New("the bucket keeps older versions and refuses to list them (s3:ListBucketVersions)")

// Erase removes the object stored under key for good: on a bucket with
// versioning, every version of it and its delete markers go. Like Delete,
// it succeeds when nothing is stored. When one version is under Object Lock
// retention or a legal hold, nothing is removed (ErrLocked); a governance
// retention is never bypassed.
func (s *Store) Erase(ctx context.Context, key string) error {
	return s.eraseAt(ctx, key, time.Now())
}

func (s *Store) eraseAt(ctx context.Context, key string, now time.Time) error {
	full := s.key(key)
	var versions, markers []string
	in := &s3.ListObjectVersionsInput{Bucket: aws.String(s.bucket), Prefix: aws.String(full)}
	for {
		page, err := s.s3.ListObjectVersions(ctx, in)
		if err != nil {
			return s.eraseUnlisted(ctx, key, now, err)
		}
		// The prefix also matches longer keys.
		for _, v := range page.Versions {
			if aws.ToString(v.Key) == full {
				versions = append(versions, aws.ToString(v.VersionId))
			}
		}
		for _, m := range page.DeleteMarkers {
			if aws.ToString(m.Key) == full {
				markers = append(markers, aws.ToString(m.VersionId))
			}
		}
		if !aws.ToBool(page.IsTruncated) {
			break
		}
		if aws.ToString(page.NextKeyMarker) == aws.ToString(in.KeyMarker) &&
			aws.ToString(page.NextVersionIdMarker) == aws.ToString(in.VersionIdMarker) {
			return errors.New("s3 list versions: the listing does not advance")
		}
		in.KeyMarker, in.VersionIdMarker = page.NextKeyMarker, page.NextVersionIdMarker
	}
	// All are checked before any goes.
	for _, v := range versions {
		head, err := s.s3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(full), VersionId: versionID(v)})
		if notFound(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("s3 head: %w", err)
		}
		if err := locked(head, now); err != nil {
			return err
		}
	}
	// The markers last: without them an older version would show again.
	for _, v := range append(versions, markers...) {
		if _, err := s.s3.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(full), VersionId: versionID(v)}); err != nil {
			return fmt.Errorf("s3 delete version: %w", err)
		}
	}
	return nil
}

// eraseUnlisted erases an object whose versions could not be listed: a
// store without versions, or missing rights. It deletes the object only
// when the bucket shows no sign of keeping older versions.
func (s *Store) eraseUnlisted(ctx context.Context, key string, now time.Time, listErr error) error {
	var api smithy.APIError
	if !errors.As(listErr, &api) || !slices.Contains([]string{"AccessDenied", "NotImplemented", "MethodNotAllowed"}, api.ErrorCode()) {
		return fmt.Errorf("s3 list versions: %w", listErr)
	}
	head, err := s.s3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.key(key))})
	var resp *awshttp.ResponseError
	switch {
	case notFound(err):
		if errors.As(err, &resp) && resp.Response != nil && resp.Response.Header.Get("x-amz-delete-marker") == "true" {
			return ErrVersionsHidden
		}
		return nil
	case err != nil:
		return fmt.Errorf("s3 head: %w", err)
	case aws.ToString(head.VersionId) != "":
		// "null" too: versioning was suspended, older versions may stay.
		return ErrVersionsHidden
	}
	return s.deleteAt(ctx, key, now)
}

// versionID is a listed version as a parameter: a store without versions
// may list none.
func versionID(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

func notFound(err error) bool {
	var nf *types.NotFound
	var nsk *types.NoSuchKey
	return errors.As(err, &nf) || errors.As(err, &nsk)
}

// locked reports an object's Object Lock: a legal hold, or a retention
// that has not ended.
func locked(h *s3.HeadObjectOutput, now time.Time) error {
	if h.ObjectLockLegalHoldStatus == types.ObjectLockLegalHoldStatusOn {
		return fmt.Errorf("%w: legal hold", ErrLocked)
	}
	if h.ObjectLockMode != "" && h.ObjectLockRetainUntilDate != nil && h.ObjectLockRetainUntilDate.After(now) {
		return fmt.Errorf("%w: %s retention until %s", ErrLocked, h.ObjectLockMode, h.ObjectLockRetainUntilDate.UTC().Format(time.RFC3339))
	}
	return nil
}

// CreateBucket creates the bucket when it does not exist (development
// stores; production buckets are created by the operator, with Object
// Lock when immutability is wanted).
func (s *Store) CreateBucket(ctx context.Context) error {
	if s.Check(ctx) == nil {
		return nil
	}
	_, err := s.s3.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(s.bucket)})
	var owned *types.BucketAlreadyOwnedByYou
	if err != nil && !errors.As(err, &owned) {
		return fmt.Errorf("s3 create bucket %s: %w", s.bucket, err)
	}
	return nil
}

// Check reports whether the bucket is reachable with these credentials
// (readiness).
func (s *Store) Check(ctx context.Context) error {
	if _, err := s.s3.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(s.bucket)}); err != nil {
		return fmt.Errorf("s3 bucket %s: %w", s.bucket, err)
	}
	return nil
}

// Setup loads BASTION_S3_* for a service. It returns nil when no bucket is
// configured. It registers an "s3" degraded readiness check (the bucket
// answers with these credentials; ADR-0048) and, with BASTION_S3_CREATE_BUCKET=true (development
// stores), creates the bucket in the background.
func Setup(a *app.App) (*Store, error) {
	cfg := Load(a.Config)
	create := a.Config.Bool("S3_CREATE_BUCKET", false)
	if cfg == nil || a.Config.Err() != nil {
		return nil, nil
	}
	s, err := New(cfg)
	if err != nil {
		return nil, err
	}
	a.Health.RegisterDegraded("s3", func(ctx context.Context) error {
		if err := s.Check(ctx); err != nil {
			return errors.New("bucket unreachable")
		}
		return nil
	})
	if create {
		a.Go(func(ctx context.Context) {
			for {
				cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				err := s.CreateBucket(cctx)
				cancel()
				if err == nil {
					return
				}
				a.Logger.Warn("s3 bucket not created yet", "bucket", cfg.Bucket, "error", err.Error())
				select {
				case <-ctx.Done():
					return
				case <-time.After(5 * time.Second):
				}
			}
		})
	}
	return s, nil
}
