// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package backuptarget copies backup archives off the host (ADR-0155): to
// an S3-compatible bucket or to an SFTP server. The archives are encrypted
// before they get here (bastionos backup, with the backup's passphrase):
// this package only moves opaque files, lists them, fetches them back and
// removes the oldest.
package backuptarget

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/config"
)

// Object is an archive kept by a target.
type Object struct {
	Name     string
	Size     int64
	Modified time.Time
}

// Target is where archives are copied.
type Target interface {
	// Put stores the size bytes of r under name. The name only appears
	// once the whole archive is there.
	Put(ctx context.Context, name string, r io.Reader, size int64) error
	// List returns the archives of the target (names that ValidName
	// accepts), oldest first.
	List(ctx context.Context) ([]Object, error)
	// Get writes the archive name to w.
	Get(ctx context.Context, name string, w io.Writer) error
	// Delete removes the archive name; removing one that is not there
	// succeeds.
	Delete(ctx context.Context, name string) error
	// Check proves the target can be written, read and cleaned with this
	// configuration: a small probe is written, read back and removed.
	Check(ctx context.Context) error
	Close() error
}

// nameRE is the only shape of archive name this package handles: no
// directory, no "..", no hidden file, nothing a shell or a URL would read
// differently.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)

// ValidName reports whether name can name an archive.
func ValidName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("archive name %q: letters, digits, '.', '_' and '-' only", name)
	}
	return nil
}

// probeName is the object Check writes and removes.
const probeName = "bastionos-backup-probe"

const probeContent = "BastionOS backup target probe\n"

// Kinds of target.
const (
	KindS3   = "s3"
	KindSFTP = "sftp"
)

// Config is the configuration of the target, read from BASTION_BACKUP_*.
type Config struct {
	Kind string
	S3   S3Config
	SFTP SFTPConfig
}

// Load reads the target's configuration. Secrets come from files
// (BASTION_BACKUP_S3_SECRET_KEY_FILE...), never from the environment.
func Load(l *config.Loader) Config {
	c := Config{Kind: l.String("BACKUP_TARGET", "")}
	switch c.Kind {
	case KindS3:
		c.S3 = loadS3(l)
	case KindSFTP:
		c.SFTP = loadSFTP(l)
	case "":
		l.Fail("%sBACKUP_TARGET: s3 or sftp", config.Prefix)
	default:
		l.Fail("%sBACKUP_TARGET: %q, s3 or sftp", config.Prefix, c.Kind)
	}
	return c
}

// Open returns the target of c.
func Open(ctx context.Context, c Config) (Target, error) {
	switch c.Kind {
	case KindS3:
		return newS3(c.S3)
	case KindSFTP:
		return dialSFTP(ctx, c.SFTP)
	}
	return nil, errors.New("no backup target configured")
}

func sortObjects(objs []Object) []Object {
	sort.Slice(objs, func(i, j int) bool {
		if !objs[i].Modified.Equal(objs[j].Modified) {
			return objs[i].Modified.Before(objs[j].Modified)
		}
		return objs[i].Name < objs[j].Name
	})
	return objs
}

// check is Check for any target: the probe written, read back, removed.
func check(ctx context.Context, t Target) error {
	if err := t.Put(ctx, probeName, stringsReader(probeContent), int64(len(probeContent))); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	var got limitedBuffer
	if err := t.Get(ctx, probeName, &got); err != nil {
		return fmt.Errorf("read back: %w", err)
	}
	if got.String() != probeContent {
		return errors.New("read back: the probe came back different")
	}
	if err := t.Delete(ctx, probeName); err != nil {
		return fmt.Errorf("remove (old archives could not be removed either): %w", err)
	}
	return nil
}

func stringsReader(s string) io.Reader { return strings.NewReader(s) }

// limitedBuffer keeps what Check reads back, at most a few times the
// probe: a target that answers something else is not read in full.
type limitedBuffer struct{ b bytes.Buffer }

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > 4*len(probeContent) {
		return 0, errors.New("the probe came back larger than written")
	}
	return l.b.Write(p)
}

func (l *limitedBuffer) String() string { return l.b.String() }
