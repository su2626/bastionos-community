// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package objectstore

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const (
	minPartSize = 16 << 20
	maxParts    = 10000
)

// PartSize is the size of the parts of an upload of size bytes: part, or
// 16 MiB when it is 0, grown so that the object fits in the 10 000 parts
// S3 allows.
func PartSize(size, part int64) int64 {
	if part <= 0 {
		part = minPartSize
	}
	for size/part >= maxParts {
		part *= 2
	}
	return part
}

// Upload stores the size bytes of r under key: one object, or a multipart
// upload past one part. S3 only shows the object once it is complete, and
// an upload that fails is aborted so that no part is left to pay for. It
// holds one part in memory at a time.
func Upload(ctx context.Context, c *s3.Client, bucket, key string, r io.Reader, size, part int64, contentType string) error {
	part = PartSize(size, part)
	if size <= part {
		buf := make([]byte, size)
		if _, err := io.ReadFull(r, buf); err != nil {
			return fmt.Errorf("read the object: %w", err)
		}
		_, err := c.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(bucket), Key: aws.String(key), Body: bytes.NewReader(buf),
			ContentLength: aws.Int64(size), ContentType: aws.String(contentType),
		})
		if err != nil {
			return fmt.Errorf("s3 put: %w", err)
		}
		return nil
	}
	up, err := c.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String(key), ContentType: aws.String(contentType),
	})
	if err != nil {
		return fmt.Errorf("s3 multipart upload: %w", err)
	}
	abort := func(cause error) error {
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_, _ = c.AbortMultipartUpload(actx, &s3.AbortMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String(key), UploadId: up.UploadId})
		return cause
	}
	var parts []types.CompletedPart
	buf := make([]byte, part)
	var sent int64
	for n := int32(1); sent < size; n++ {
		want := min(part, size-sent)
		if _, err := io.ReadFull(r, buf[:want]); err != nil {
			return abort(fmt.Errorf("read the object: %w", err))
		}
		out, err := c.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: aws.String(bucket), Key: aws.String(key), UploadId: up.UploadId,
			PartNumber: aws.Int32(n), Body: bytes.NewReader(buf[:want]), ContentLength: aws.Int64(want),
		})
		if err != nil {
			return abort(fmt.Errorf("s3 upload part %d: %w", n, err))
		}
		parts = append(parts, types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(n)})
		sent += want
	}
	if _, err := c.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String(key), UploadId: up.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	}); err != nil {
		return abort(fmt.Errorf("s3 complete multipart upload: %w", err))
	}
	return nil
}
