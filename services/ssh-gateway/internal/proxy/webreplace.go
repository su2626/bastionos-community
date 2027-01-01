// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/pkg/sftp"
)

// Replacing a file from the file browser. The new content is written to a
// file beside it, with the same owner and rights, which takes its place
// once whole: an upload that is stopped, or cut, leaves the former file as
// it was. Where that cannot be done (the folder takes no new file, the
// account may not give the owner back), the file is overwritten in place,
// as any SFTP client does, and the browser is told.
//
// The relay reports all of it as one upload of the name the user gave.

// posixRename is the extension that renames over a file in one step.
const posixRename = "posix-rename@openssh.com"

// besideName is a new hidden name in the folder of file, which it recalls.
func besideName(file, suffix string) string {
	base := path.Base(file)
	if len(base) > 200 { // names have at most 255 bytes
		base = strings.ToValidUTF8(base[:200], "")
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	return path.Join(path.Dir(file), "."+base+".bastionos-"+hex.EncodeToString(id)+suffix)
}

// isBeside reports whether p is a file the replacement under way keeps.
func (b *fileBrowser) isBeside(p string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return p != "" && slices.Contains(b.beside, path.Base(p))
}

func (b *fileBrowser) setBeside(names ...string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.beside = names
}

// replace is put for a file that is already there.
func (b *fileBrowser) replace(ctx context.Context, req fileRequest, tr *fileTransfer) (result, fatal error) {
	// A link is followed: what it points to is replaced, not the link.
	file, err := b.client.RealPath(req.Path)
	if err != nil {
		return err, nil
	}
	part, former := besideName(file, ".part"), besideName(file, ".old")
	if err := b.relay.Replace(req.Path, file, part, former); err != nil {
		b.endIfUnreported(err)
		return err, nil
	}
	b.setBeside(path.Base(part), path.Base(former))
	defer b.setBeside()

	result, fatal = b.replaceWith(ctx, req, tr, file, part, former)
	outcome := "ok"
	switch {
	case fatal != nil || errors.Is(result, errCanceled):
		outcome = "interrupted"
	case result != nil:
		outcome = "failed"
	}
	// The browser is told only once the end is reported.
	if err := b.relay.EndReplace(outcome); err != nil {
		b.endIfUnreported(err)
		return err, nil
	}
	return result, fatal
}

// endIfUnreported ends the channel when a report could not be made, as the
// relay does for the operations it reports itself.
func (b *fileBrowser) endIfUnreported(err error) {
	if errors.Is(err, errSFTPAudit) {
		b.log.Error("sftp channel ended", "error", err.Error())
		_ = b.client.Close()
	}
}

func (b *fileBrowser) replaceWith(ctx context.Context, req fileRequest, tr *fileTransfer, file, part, former string) (result, fatal error) {
	// Renaming asks nothing of the file itself: whether the account may
	// write it is checked first.
	fi, err := b.client.Lstat(file)
	if err != nil {
		return err, nil
	}
	if fi.Mode().IsRegular() {
		w, err := b.client.OpenFile(file, os.O_WRONLY)
		if err != nil {
			return err, nil
		}
		if err := w.Close(); err != nil {
			return err, nil
		}
		if f := b.twin(part, fi); f != nil {
			return b.swap(ctx, req, tr, f, fi, file, part, former)
		}
	}
	if tr.source != nil {
		return errNotSafe, nil
	}
	f, err := b.client.OpenFile(req.Path, os.O_WRONLY|os.O_TRUNC)
	if err != nil {
		return err, nil
	}
	// What was written stays: the former content is gone either way, and
	// the file keeps its owner and rights.
	result, fatal = b.receive(ctx, req, tr, f, true)
	if err := f.Close(); err != nil && result == nil {
		result = err
	}
	return result, fatal
}

// twin creates the empty file part with the owner and the rights of fi; nil
// when the target does not allow it.
func (b *fileBrowser) twin(part string, fi fs.FileInfo) *sftp.File {
	f, err := b.client.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return nil
	}
	// Owner and rights are set on the open handle, never by its path: a
	// path change follows a symlink, and whoever owns the folder can put
	// one in the place of part, so that the account the gateway uses, often
	// root, would change the rights of the file it points to instead.
	got, err := f.Stat()
	if err == nil {
		want, _ := fi.Sys().(*sftp.FileStat)
		have, _ := got.Sys().(*sftp.FileStat)
		if want != nil && have != nil && (want.UID != have.UID || want.GID != have.GID) {
			err = f.Chown(int(want.UID), int(want.GID))
		}
	}
	if err == nil && got.Mode() != fi.Mode() {
		err = f.Chmod(fi.Mode())
	}
	if err != nil {
		_ = f.Close()
		b.discard(part)
		return nil
	}
	return f
}

// swap receives the content in f, the file part, then puts it in the place
// of file.
func (b *fileBrowser) swap(ctx context.Context, req fileRequest, tr *fileTransfer, f *sftp.File, fi fs.FileInfo, file, part, former string) (result, fatal error) {
	result, fatal = b.receive(ctx, req, tr, f, false)
	// Writing takes these bits away; they are put back on the open handle,
	// before it is closed and before any path of part is used, so the
	// change cannot be led onto a symlink left in its place.
	if result == nil && fatal == nil && fi.Mode()&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
		result = f.Chmod(fi.Mode())
	}
	if err := f.Close(); err != nil && result == nil {
		result = err
	}
	// A session that ended meanwhile changes nothing more.
	if result == nil && fatal == nil {
		fatal = ctx.Err()
	}
	if result == nil && fatal == nil {
		result = b.takePlace(file, part, former)
	}
	if result != nil || fatal != nil {
		b.discard(part)
	}
	return result, fatal
}

// takePlace renames part to file, which exists. Without the extension that
// does it in one step, the former file is put aside, and back if the new
// one cannot take its place.
func (b *fileBrowser) takePlace(file, part, former string) error {
	if _, ok := b.client.HasExtension(posixRename); ok {
		return b.client.PosixRename(part, file)
	}
	if err := b.client.Rename(file, former); err != nil {
		return err
	}
	if err := b.client.Rename(part, file); err != nil {
		if back := b.client.Rename(former, file); back != nil {
			b.log.Error("could not put a file back in its place", "path", cleanPath(file), "kept_as", cleanPath(former), "error", back.Error())
		}
		return err
	}
	b.discard(former)
	return nil
}
