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
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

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
	AccessKey string
	SecretKey string
}

var bucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// Load reads BASTION_S3_*. It returns nil when BASTION_S3_BUCKET is unset
// (no object storage configured for this component). Errors are reported
// through l.
func Load(l *config.Loader) *Config {
	bucket := l.String("S3_BUCKET", "")
	if bucket == "" {
		return nil
	}
	c := &Config{
		Endpoint:  strings.TrimRight(l.String("S3_ENDPOINT", ""), "/"),
		Region:    l.String("S3_REGION", "us-east-1"),
		Bucket:    bucket,
		Prefix:    strings.Trim(l.String("S3_PREFIX", ""), "/"),
		PathStyle: l.Bool("S3_PATH_STYLE", true),
		CAFile:    l.String("S3_CA_FILE", ""),
		AccessKey: l.Secret("S3_ACCESS_KEY"),
		SecretKey: l.Secret("S3_SECRET_KEY"),
	}
	if !bucketRE.MatchString(bucket) {
		l.Fail("BASTION_S3_BUCKET: not a valid bucket name")
	}
	if c.AccessKey == "" || c.SecretKey == "" {
		l.Fail("BASTION_S3_ACCESS_KEY_FILE and BASTION_S3_SECRET_KEY_FILE: required with BASTION_S3_BUCKET")
	}
	if c.Endpoint != "" {
		u, err := url.Parse(c.Endpoint)
		switch {
		case err != nil || u.Host == "" || u.User != nil || u.RawQuery != "":
			l.Fail("BASTION_S3_ENDPOINT: must be a base URL such as https://s3.example:9000")
		case u.Scheme == "https":
		case u.Scheme == "http" && l.Bool("S3_ALLOW_HTTP", false):
		case u.Scheme == "http":
			l.Fail("BASTION_S3_ENDPOINT: https:// is required (plain http only for the development store with BASTION_S3_ALLOW_HTTP=true)")
		default:
			l.Fail("BASTION_S3_ENDPOINT: must start with http:// or https://")
		}
	}
	if c.CAFile != "" {
		if _, err := c.rootCAs(); err != nil {
			l.Fail("BASTION_S3_CA_FILE: %v", err)
		}
	}
	return c
}

func (c *Config) rootCAs() (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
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
	httpc := &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 8,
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

// Put stores the size bytes of body under key.
func (s *Store) Put(ctx context.Context, key string, body io.ReadSeeker, size int64, contentType string) error {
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
// the older versions. An object under Object Lock retention or a legal
// hold is refused with ErrLocked: S3 would accept a delete marker for it,
// hiding an object the bucket keeps.
func (s *Store) Delete(ctx context.Context, key string) error {
	return s.deleteAt(ctx, key, time.Now())
}

func (s *Store) deleteAt(ctx context.Context, key string, now time.Time) error {
	head, err := s.s3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.key(key))})
	var nf *types.NotFound
	var nsk *types.NoSuchKey
	switch {
	case errors.As(err, &nf), errors.As(err, &nsk):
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
