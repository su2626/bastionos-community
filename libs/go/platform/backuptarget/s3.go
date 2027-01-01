// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package backuptarget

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
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/su2626/bastionos/libs/go/platform/config"
	"github.com/su2626/bastionos/libs/go/platform/objectstore"
)

// S3Config is an S3-compatible bucket: AWS S3, Wasabi, Scaleway, OVH,
// Cloudflare R2, MinIO, a NAS with an S3 service...
type S3Config struct {
	Endpoint  string // empty: AWS S3 of Region
	Region    string
	Bucket    string
	Prefix    string // "folder" of the archives in the bucket
	PathStyle bool
	CAFile    string // a private CA for the endpoint, if any
	AccessKey string
	SecretKey string
	// PartSize is the size of the parts of a multipart upload (16 MiB
	// at least, grown so that an archive fits in 10 000 parts).
	PartSize int64
}

func loadS3(l *config.Loader) S3Config {
	c := S3Config{
		Endpoint:  strings.TrimRight(l.String("BACKUP_S3_ENDPOINT", ""), "/"),
		Region:    l.String("BACKUP_S3_REGION", "us-east-1"),
		Bucket:    l.String("BACKUP_S3_BUCKET", ""),
		Prefix:    strings.Trim(l.String("BACKUP_S3_PREFIX", ""), "/"),
		PathStyle: l.Bool("BACKUP_S3_PATH_STYLE", true),
		CAFile:    l.String("BACKUP_S3_CA_FILE", ""),
		AccessKey: l.Secret("BACKUP_S3_ACCESS_KEY"),
		SecretKey: l.Secret("BACKUP_S3_SECRET_KEY"),
	}
	if err := c.validate(); err != nil {
		l.Fail("%v", err)
	}
	return c
}

func (c S3Config) validate() error {
	var errs []error
	if c.Bucket == "" {
		errs = append(errs, errors.New("BASTION_BACKUP_S3_BUCKET: the bucket is required"))
	}
	if c.Endpoint != "" {
		u, err := url.Parse(c.Endpoint)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			errs = append(errs, errors.New("BASTION_BACKUP_S3_ENDPOINT: a base URL such as https://s3.example.com"))
		}
	}
	for _, seg := range strings.Split(c.Prefix, "/") {
		if c.Prefix != "" && (seg == "" || seg == "." || seg == "..") {
			errs = append(errs, errors.New("BASTION_BACKUP_S3_PREFIX: a path such as bastionos/prod, without empty, . or .. segments"))
			break
		}
	}
	if c.AccessKey == "" || c.SecretKey == "" {
		errs = append(errs, errors.New("BASTION_BACKUP_S3_ACCESS_KEY_FILE and BASTION_BACKUP_S3_SECRET_KEY_FILE: the bucket's credentials are required"))
	}
	return errors.Join(errs...)
}

type s3Target struct {
	c  S3Config
	s3 *s3.Client
}

func newS3(c S3Config) (*s3Target, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile) // #nosec G304 -- path from operator configuration
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("BASTION_BACKUP_S3_CA_FILE: no readable PEM certificate")
		}
	}
	httpc := &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
		IdleConnTimeout:       90 * time.Second,
	}}
	opts := s3.Options{
		Region:       c.Region,
		Credentials:  aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider(c.AccessKey, c.SecretKey, "")),
		UsePathStyle: c.PathStyle,
		HTTPClient:   httpc,
		// Checksums only where S3 requires them: several compatible
		// stores refuse the newer default trailers.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}
	if c.Endpoint != "" {
		opts.BaseEndpoint = aws.String(c.Endpoint)
	}
	return &s3Target{c: c, s3: s3.New(opts)}, nil
}

func (t *s3Target) key(name string) string {
	if t.c.Prefix == "" {
		return name
	}
	return t.c.Prefix + "/" + name
}

// Put sends one object, or a multipart upload past one part: S3 only
// shows the object once it is complete, and an upload that fails is
// aborted so that no part is left to pay for.
func (t *s3Target) Put(ctx context.Context, name string, r io.Reader, size int64) error {
	if err := ValidName(name); err != nil {
		return err
	}
	return objectstore.Upload(ctx, t.s3, t.c.Bucket, t.key(name), r, size, t.c.PartSize, "application/octet-stream")
}

func (t *s3Target) List(ctx context.Context) ([]Object, error) {
	prefix := ""
	if t.c.Prefix != "" {
		prefix = t.c.Prefix + "/"
	}
	var objs []Object
	p := s3.NewListObjectsV2Paginator(t.s3, &s3.ListObjectsV2Input{Bucket: aws.String(t.c.Bucket), Prefix: aws.String(prefix)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("s3 list: %w", err)
		}
		for _, o := range page.Contents {
			name := strings.TrimPrefix(aws.ToString(o.Key), prefix)
			if ValidName(name) != nil || name == probeName {
				continue // a "subfolder", or something this package did not write
			}
			objs = append(objs, Object{Name: name, Size: aws.ToInt64(o.Size), Modified: aws.ToTime(o.LastModified)})
		}
	}
	return sortObjects(objs), nil
}

func (t *s3Target) Get(ctx context.Context, name string, w io.Writer) error {
	if err := ValidName(name); err != nil {
		return err
	}
	out, err := t.s3.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(t.c.Bucket), Key: aws.String(t.key(name))})
	if err != nil {
		var nsk *types.NoSuchKey
		if errors.As(err, &nsk) {
			return fmt.Errorf("%s: no such archive", name)
		}
		return fmt.Errorf("s3 get: %w", err)
	}
	defer func() { _ = out.Body.Close() }()
	n, err := io.Copy(w, out.Body)
	if err != nil {
		return fmt.Errorf("s3 get: %w", err)
	}
	if out.ContentLength != nil && n != *out.ContentLength {
		return fmt.Errorf("s3 get: %d bytes of %d", n, *out.ContentLength)
	}
	return nil
}

func (t *s3Target) Delete(ctx context.Context, name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if _, err := t.s3.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(t.c.Bucket), Key: aws.String(t.key(name))}); err != nil {
		return fmt.Errorf("s3 delete: %w", err)
	}
	return nil
}

func (t *s3Target) Check(ctx context.Context) error {
	if _, err := t.s3.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(t.c.Bucket)}); err != nil {
		return fmt.Errorf("bucket %s: %w", t.c.Bucket, err)
	}
	return check(ctx, t)
}

func (t *s3Target) Close() error { return nil }
