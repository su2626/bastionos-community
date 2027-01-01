// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package objectstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// List calls each for every object whose key starts with prefix (the
// store's own prefix aside).
func (s *Store) List(ctx context.Context, prefix string, each func(key string, size int64) error) error {
	p := s3.NewListObjectsV2Paginator(s.s3, &s3.ListObjectsV2Input{Bucket: aws.String(s.bucket), Prefix: aws.String(s.key(prefix))})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("s3 list: %w", err)
		}
		for _, o := range page.Contents {
			key := aws.ToString(o.Key)
			if s.prefix != "" {
				key = strings.TrimPrefix(key, s.prefix+"/")
			}
			if strings.HasSuffix(key, "/") {
				continue // the "folder" some consoles create
			}
			if err := each(key, aws.ToInt64(o.Size)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Size is the size of the object stored under key, or ErrNotFound.
func (s *Store) Size(ctx context.Context, key string) (int64, error) {
	head, err := s.s3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.key(key))})
	var nf *types.NotFound
	var nsk *types.NoSuchKey
	switch {
	case errors.As(err, &nf), errors.As(err, &nsk):
		return 0, ErrNotFound
	case err != nil:
		return 0, fmt.Errorf("s3 head: %w", err)
	}
	return aws.ToInt64(head.ContentLength), nil
}

// Copied is what Copy did.
type Copied struct {
	Copied int64 `json:"copied"`
	Bytes  int64 `json:"bytes"`
	// Present: objects the destination already held, with the same size.
	Present int64 `json:"already_there"`
}

// Copy copies every object of from whose key starts with prefix to the
// same key of to, as it is (a recording stays encrypted). An object to
// already holds with the same size is left alone, so a copy that was
// interrupted goes on where it stopped. An object deleted from from
// meanwhile is skipped. Nothing is removed from from.
func Copy(ctx context.Context, from, to *Store, prefix string, progress func(Copied)) (Copied, error) {
	var c Copied
	err := from.List(ctx, prefix, func(key string, size int64) error {
		have, err := to.Size(ctx, key)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%s: destination: %w", key, err)
		}
		if err == nil && have == size {
			c.Present++
			return nil
		}
		n, _, err := CopyObject(ctx, from, to, key)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		c.Copied++
		c.Bytes += n
		if progress != nil {
			progress(c)
		}
		return nil
	})
	return c, err
}

// CopyObject copies the object of from stored under key to the same key of
// to, as it is, and returns its size and the SHA-256 of what was read. It
// checks the size the destination then holds. ErrNotFound means that from
// holds no such object.
func CopyObject(ctx context.Context, from, to *Store, key string) (int64, string, error) {
	body, n, err := from.Get(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return 0, "", err
	}
	if err != nil {
		return 0, "", fmt.Errorf("%s: source: %w", key, err)
	}
	defer func() { _ = body.Close() }()
	sum := sha256.New()
	if err := Upload(ctx, to.s3, to.bucket, to.key(key), io.TeeReader(body, sum), n, 0, "application/octet-stream"); err != nil {
		return 0, "", fmt.Errorf("%s: destination: %w", key, err)
	}
	have, err := to.Size(ctx, key)
	if err != nil {
		// Not ErrNotFound: it would tell of the source.
		return 0, "", fmt.Errorf("%s: destination: %s", key, err.Error())
	}
	if have != n {
		return 0, "", fmt.Errorf("%s: the destination holds %d bytes of %d", key, have, n)
	}
	return n, hex.EncodeToString(sum.Sum(nil)), nil
}

// Same reports whether a and b are one place under two names (an alias of
// the address, new keys for the same bucket): an object written to a shows
// in b. Whoever moves objects from one to the other must not delete the
// "former" copy then: it is the only one.
func Same(ctx context.Context, a, b *Store) (bool, error) {
	key := probeKey + "-" + rand.Text()
	body := []byte("BastionOS storage check\n")
	if err := a.Put(ctx, key, bytes.NewReader(body), int64(len(body)), "text/plain"); err != nil {
		return false, err
	}
	defer func() {
		_, _ = a.s3.DeleteObject(context.WithoutCancel(ctx), &s3.DeleteObjectInput{Bucket: aws.String(a.bucket), Key: aws.String(a.key(key))})
	}()
	_, err := b.Size(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Explain is err in the few words an administrator needs: the store's own
// answer (its code and message), or what broke the connection, without the
// client's account of its attempts.
func Explain(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) {
		if m := api.ErrorMessage(); m != "" && m != api.ErrorCode() {
			return api.ErrorCode() + ": " + m
		}
		return api.ErrorCode()
	}
	var u *url.Error
	if errors.As(err, &u) && u.Err != nil {
		return u.Err.Error()
	}
	return err.Error()
}

// Away reports whether err tells that a store does not answer, or fails, as
// opposed to an answer about one object (absent, locked, refused): the next
// object would meet the same fate.
func Away(err error) bool {
	if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrLocked) || errors.Is(err, ErrVersionsHidden) {
		return false
	}
	var api smithy.APIError
	return !errors.As(err, &api) || api.ErrorFault() == smithy.FaultServer
}

// ErrKept is Probe's answer when the bucket stores and gives back objects
// but does not delete them (rights, Object Lock).
var ErrKept = errors.New("the bucket does not let its objects be deleted")

const probeKey = "bastionos-probe"

// Probe checks what recordings need: an object is written, read back, and
// deleted. ErrKept means that only the deletion was refused: recordings
// can be stored and replayed, but their retention cannot purge them.
func (s *Store) Probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	// Some stores create a missing bucket at the first write: a mistyped
	// name would go unseen.
	var missing *types.NotFound
	if _, err := s.s3.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(s.bucket)}); errors.As(err, &missing) {
		return fmt.Errorf("the bucket %s does not exist", s.bucket)
	}
	body := []byte("BastionOS storage check " + time.Now().UTC().Format(time.RFC3339Nano) + "\n")
	if err := s.Put(ctx, probeKey, bytes.NewReader(body), int64(len(body)), "text/plain"); err != nil {
		return err
	}
	r, _, err := s.Get(ctx, probeKey)
	if err != nil {
		return err
	}
	got, err := io.ReadAll(io.LimitReader(r, 1<<10))
	_ = r.Close()
	if err != nil {
		return fmt.Errorf("s3 get: %w", err)
	}
	if !bytes.Equal(got, body) {
		return errors.New("the object read back is not the one written")
	}
	if _, err := s.s3.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.key(probeKey))}); err != nil {
		return fmt.Errorf("%w: %w", ErrKept, err)
	}
	// The listing is what a copy to another storage reads.
	if err := s.List(ctx, probeKey, func(string, int64) error { return nil }); err != nil {
		return err
	}
	return nil
}
