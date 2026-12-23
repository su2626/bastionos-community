// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/rdpdr"
)

// The exchange drive of native clients (ADR-0135). guacd redirects to the
// desktop a drive named BastionOS, a directory of the session that the
// gateway shares with guacd (BASTION_SSH_RDP_DRIVE_DIR). The client
// redirects one of its own drives (rdpdr): a drive it named BastionOS, or
// the folder BastionOS at the root of the first one. The gateway keeps the
// two in step: a file new or changed on the user's side is copied to the
// desktop when the grant allows upload, one new or changed on the desktop
// is copied to the user when it allows download. Deletions are not
// carried over. Each copy, and each copy refused, is reported as a file
// transfer of the connection, with its size and SHA-256.

// DriveName is the drive's name on both sides.
const DriveName = "BastionOS"

const (
	driveMaxDepth  = 8
	driveMaxFiles  = 2000
	drivePartial   = "~bastionos-" // files being written by the gateway
	driveIOTimeout = 2 * time.Minute
	// DefaultDriveMaxFile bounds the size of a file copied.
	DefaultDriveMaxFile = 256 << 20
)

// drivePoll is how often the two drives are compared (tests shorten it).
var drivePoll = 3 * time.Second

// fileMeta is what tells a file changed.
type fileMeta struct {
	size int64
	mod  time.Time
}

func (a fileMeta) same(b fileMeta) bool { return a.size == b.size && a.mod.Equal(b.mod) }

// syncState is a file as last copied: the meta of each side, unknown on
// the side just written until the next listing.
type syncState struct {
	local, remote     fileMeta
	hasLocal, hasRemt bool
}

// driveSync keeps one session's two drives in step.
type driveSync struct {
	s   *Server
	g   Grant
	log *slog.Logger
	dr  *rdpdr.Server

	dir  string
	root *os.Root
	dev  rdpdr.Device
	base string // the folder on the client's drive, \ for its root

	up, down bool
	maxFile  int64
	// maxUp and maxDown bound a file each way: maxFile, or less when a
	// clipboard policy says so (ADR-0160).
	maxUp, maxDown int64

	state      map[string]*syncState
	prevLocal  map[string]fileMeta
	prevRemote map[string]fileMeta
	refused    map[string]bool
}

// validName reports whether a file name may be copied: no separator,
// drive letter, stream, control character or dot name.
func validName(n string) bool {
	if n == "" || n == "." || n == ".." || len(n) > 255 || !utf8.ValidString(n) || strings.HasPrefix(n, drivePartial) {
		return false
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`/\:*?"<>|`, r) {
			return false
		}
	}
	return true
}

// driveDir creates the session's directory, shared with guacd.
func (s *Server) driveDir(g Grant) (string, error) {
	if s.DriveDir == "" || g.Mode != "rdp" || (!g.MayUpload() && !g.MayDownload()) {
		return "", nil
	}
	if _, err := uuid.Parse(g.ID); err != nil {
		return "", errors.New("connection ID is not a UUID")
	}
	dir := filepath.Join(s.DriveDir, g.ID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// CleanDrives removes what sessions left in the drives' directory (a
// gateway stopped during a session).
func (s *Server) CleanDrives() {
	if s.DriveDir == "" {
		return
	}
	entries, err := os.ReadDir(s.DriveDir)
	if err != nil {
		s.Log.Warn("exchange drives unreadable", "error", err.Error())
		return
	}
	for _, e := range entries {
		if _, err := uuid.Parse(e.Name()); err == nil {
			_ = os.RemoveAll(filepath.Join(s.DriveDir, e.Name()))
		}
	}
}

func (s *Server) driveMaxFile() int64 {
	if s.DriveMaxFile > 0 {
		return s.DriveMaxFile
	}
	return DefaultDriveMaxFile
}

// runDrive keeps the drives in step until ctx ends, then removes the
// session's directory.
func (s *Server) runDrive(ctx context.Context, g Grant, dr *rdpdr.Server, dir string, log *slog.Logger) {
	defer func() { _ = os.RemoveAll(dir) }()
	root, err := os.OpenRoot(dir)
	if err != nil {
		log.Warn("exchange drive unavailable", "error", err.Error())
		return
	}
	defer func() { _ = root.Close() }()
	dev, err := dr.WaitDevice(ctx, exchangeDrive)
	if err != nil {
		return
	}
	d := &driveSync{s: s, g: g, log: log, dr: dr, dir: dir, root: root, dev: dev,
		up: g.MayUpload(), down: g.MayDownload(), maxFile: s.driveMaxFile(),
		state: map[string]*syncState{}, refused: map[string]bool{}}
	d.maxUp, d.maxDown = d.maxFile, d.maxFile
	if _, _, down, up := g.ClipLimits(); up > 0 || down > 0 {
		if up > 0 {
			d.maxUp = min(up, d.maxFile)
		}
		if down > 0 {
			d.maxDown = min(down, d.maxFile)
		}
	}
	d.base = `\`
	if !exchangeDrive(dev) {
		d.base = `\` + DriveName
		mctx, cancel := context.WithTimeout(ctx, driveIOTimeout)
		f, err := dr.Open(mctx, dev.ID, d.base, rdpdr.OpenMkdir)
		if err == nil {
			_ = dr.CloseFile(mctx, dev.ID, f)
		}
		cancel()
		if err != nil {
			log.Info("exchange folder not created on the client's drive", "drive", dev.DosName, "error", err.Error())
			return
		}
	}
	log.Info("exchange drive", "client_drive", dev.DosName, "client_folder", d.base, "upload", d.up, "download", d.down)
	t := time.NewTicker(drivePoll)
	defer t.Stop()
	for {
		if err := d.tick(ctx); err != nil {
			if ctx.Err() == nil && !errors.Is(err, rdpdr.ErrGone) {
				log.Info("exchange drive stopped", "error", err.Error())
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// exchangeDrive tells a drive the client named for the exchange.
func exchangeDrive(dev rdpdr.Device) bool {
	return strings.EqualFold(dev.Name, DriveName) || strings.EqualFold(dev.DosName, DriveName) || strings.EqualFold(dev.DosName, "BASTION")
}

// remotePath is rel (/ separated) on the client's drive.
func (d *driveSync) remotePath(rel string) string {
	p := strings.ReplaceAll(rel, "/", `\`)
	if d.base == `\` {
		return `\` + p
	}
	return d.base + `\` + p
}

// listLocal lists the files of the session's directory.
func (d *driveSync) listLocal() map[string]fileMeta {
	out := map[string]fileMeta{}
	var walk func(rel string, depth int)
	walk = func(rel string, depth int) {
		name := "."
		if rel != "" {
			name = rel
		}
		f, err := d.root.Open(name)
		if err != nil {
			return
		}
		entries, err := f.ReadDir(-1)
		_ = f.Close()
		if err != nil {
			return
		}
		for _, e := range entries {
			if len(out) >= driveMaxFiles || !validName(e.Name()) {
				continue
			}
			p := path.Join(rel, e.Name())
			switch {
			case e.Type()&fs.ModeSymlink != 0:
			case e.IsDir():
				if depth < driveMaxDepth {
					walk(p, depth+1)
				}
			case e.Type().IsRegular():
				if info, err := e.Info(); err == nil {
					out[p] = fileMeta{size: info.Size(), mod: info.ModTime().UTC().Truncate(time.Second)}
				}
			}
		}
	}
	walk("", 0)
	return out
}

// listRemote lists the files of the client's folder.
func (d *driveSync) listRemote(ctx context.Context) (map[string]fileMeta, error) {
	out := map[string]fileMeta{}
	var walk func(rel string, depth int) error
	walk = func(rel string, depth int) error {
		dir := strings.TrimSuffix(d.remotePath(rel), `\`)
		if rel == "" {
			dir = d.base
		}
		entries, err := d.dr.List(ctx, d.dev.ID, dir)
		if err != nil {
			if rel != "" {
				var st rdpdr.StatusError
				if errors.As(err, &st) {
					return nil // a directory that went away meanwhile
				}
			}
			return err
		}
		for _, e := range entries {
			if len(out) >= driveMaxFiles || !validName(e.Name) {
				continue
			}
			p := path.Join(rel, e.Name)
			if e.Dir {
				if depth < driveMaxDepth {
					if err := walk(p, depth+1); err != nil {
						return err
					}
				}
				continue
			}
			out[p] = fileMeta{size: e.Size, mod: e.Modified.Truncate(time.Second)}
		}
		return nil
	}
	err := walk("", 0)
	return out, err
}

// tick lists both sides and copies what changed and stayed the same since
// the last listing (a file still being written waits).
func (d *driveSync) tick(ctx context.Context) error {
	lctx, cancel := context.WithTimeout(ctx, driveIOTimeout)
	remote, err := d.listRemote(lctx)
	cancel()
	if err != nil {
		return err
	}
	local := d.listLocal()
	defer func() { d.prevLocal, d.prevRemote = local, remote }()
	names := map[string]bool{}
	for n := range local {
		names[n] = true
	}
	for n := range remote {
		names[n] = true
	}
	for n := range names {
		st := d.state[n]
		l, hasL := local[n]
		r, hasR := remote[n]
		if st != nil {
			// The side last written is known once listed.
			if !st.hasLocal && hasL {
				st.local, st.hasLocal = l, true
			}
			if !st.hasRemt && hasR {
				st.remote, st.hasRemt = r, true
			}
		}
		pl, okL := d.prevLocal[n]
		pr, okR := d.prevRemote[n]
		rChanged := hasR && okR && pr.same(r) && (st == nil || !st.hasRemt || !st.remote.same(r))
		lChanged := hasL && okL && pl.same(l) && (st == nil || !st.hasLocal || !st.local.same(l))
		switch {
		case rChanged:
			if err := d.copyUp(ctx, n, r); err != nil {
				return err
			}
		case lChanged:
			if err := d.copyDown(ctx, n, l); err != nil {
				return err
			}
		}
	}
	return nil
}

// report reports one file operation of the drive.
func (d *driveSync) report(op, rel string, n int64, sum, outcome string, started time.Time) {
	it := TransferItem{ID: uuid.Must(uuid.NewV7()).String(), Channel: 1, Operation: op, Path: DriveName + "/" + rel,
		Bytes: n, SHA256: sum, Outcome: outcome, StartedAt: started, EndedAt: time.Now().UTC()}
	rctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := d.s.CP.Transfers(rctx, d.g, []TransferItem{it}); err != nil {
		d.log.Warn("drive transfer not reported", "error", err.Error())
	}
}

// refuse reports a copy refused, once per file and change.
func (d *driveSync) refuse(op, rel string, m fileMeta) {
	key := op + "\x00" + rel + "\x00" + m.mod.String() + "\x00" + strconv.FormatInt(m.size, 10)
	if d.refused[key] {
		return
	}
	d.refused[key] = true
	d.report(op, rel, 0, "", "denied", time.Now().UTC())
}

// copyUp copies a file of the client to the desktop.
func (d *driveSync) copyUp(ctx context.Context, rel string, m fileMeta) error {
	if !d.up || m.size > d.maxUp {
		d.refuse("upload", rel, m)
		return nil
	}
	started := time.Now().UTC()
	cctx, cancel := context.WithTimeout(ctx, driveIOTimeout)
	defer cancel()
	n, sum, err := d.fetch(cctx, rel)
	if err != nil {
		if errors.Is(err, rdpdr.ErrGone) || ctx.Err() != nil {
			return err
		}
		d.log.Info("drive upload failed", "error", err.Error())
		d.report("upload", rel, n, "", "failed", started)
		d.state[rel] = &syncState{remote: m, hasRemt: true}
		return nil
	}
	d.report("upload", rel, n, sum, "ok", started)
	// The copy as written now, so that an edit of the desktop made before
	// the next listing is still seen as a change.
	st := &syncState{remote: m, hasRemt: true}
	st.local, st.hasLocal = d.localMeta(rel)
	d.state[rel] = st
	return nil
}

// localMeta is the metadata of a file of the session's directory.
func (d *driveSync) localMeta(rel string) (fileMeta, bool) {
	info, err := d.root.Stat(rel)
	if err != nil || !info.Mode().IsRegular() {
		return fileMeta{}, false
	}
	return fileMeta{size: info.Size(), mod: info.ModTime().UTC().Truncate(time.Second)}, true
}

// remoteMeta is the metadata of a file of the client's folder.
func (d *driveSync) remoteMeta(ctx context.Context, rel string) (fileMeta, bool) {
	dir := d.base
	if p := path.Dir(rel); p != "." {
		dir = d.remotePath(p)
	}
	entries, err := d.dr.List(ctx, d.dev.ID, dir)
	if err != nil {
		return fileMeta{}, false
	}
	name := path.Base(rel)
	for _, e := range entries {
		if !e.Dir && e.Name == name {
			return fileMeta{size: e.Size, mod: e.Modified.Truncate(time.Second)}, true
		}
	}
	return fileMeta{}, false
}

func partialName() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return drivePartial + hex.EncodeToString(b[:]) + ".part"
}

// fetch reads a file of the client into the session's directory.
func (d *driveSync) fetch(ctx context.Context, rel string) (int64, string, error) {
	f, err := d.dr.Open(ctx, d.dev.ID, d.remotePath(rel), rdpdr.OpenRead)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = d.dr.CloseFile(context.WithoutCancel(ctx), d.dev.ID, f) }()
	if dir := path.Dir(rel); dir != "." {
		if err := d.root.MkdirAll(dir, 0o700); err != nil {
			return 0, "", err
		}
	}
	tmp := path.Join(path.Dir(rel), partialName())
	out, err := d.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = d.root.Remove(tmp) }()
	h := sha256.New()
	var off int64
	for {
		b, err := d.dr.Read(ctx, d.dev.ID, f, off, rdpdr.MaxRead)
		if err != nil {
			_ = out.Close()
			return off, "", err
		}
		if len(b) == 0 {
			break
		}
		if off+int64(len(b)) > d.maxUp {
			_ = out.Close()
			return off, "", errors.New("file grew past the size limit")
		}
		if _, err := out.Write(b); err != nil {
			_ = out.Close()
			return off, "", err
		}
		h.Write(b)
		off += int64(len(b))
	}
	if err := out.Close(); err != nil {
		return off, "", err
	}
	if err := d.root.Rename(tmp, rel); err != nil {
		return off, "", err
	}
	return off, hex.EncodeToString(h.Sum(nil)), nil
}

// copyDown copies a file of the desktop to the client.
func (d *driveSync) copyDown(ctx context.Context, rel string, m fileMeta) error {
	if !d.down || m.size > d.maxDown {
		d.refuse("download", rel, m)
		return nil
	}
	started := time.Now().UTC()
	cctx, cancel := context.WithTimeout(ctx, driveIOTimeout)
	defer cancel()
	n, sum, err := d.push(cctx, rel)
	if err != nil {
		if errors.Is(err, rdpdr.ErrGone) || ctx.Err() != nil {
			return err
		}
		d.log.Info("drive download failed", "error", err.Error())
		d.report("download", rel, n, "", "failed", started)
		d.state[rel] = &syncState{local: m, hasLocal: true}
		return nil
	}
	d.report("download", rel, n, sum, "ok", started)
	st := &syncState{local: m, hasLocal: true}
	st.remote, st.hasRemt = d.remoteMeta(cctx, rel)
	d.state[rel] = st
	return nil
}

// push writes a file of the session's directory to the client.
func (d *driveSync) push(ctx context.Context, rel string) (int64, string, error) {
	in, err := d.root.Open(rel)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = in.Close() }()
	// The folders on the way.
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		dir := d.remotePath(strings.Join(parts[:i], "/"))
		f, err := d.dr.Open(ctx, d.dev.ID, dir, rdpdr.OpenMkdir)
		if err != nil {
			return 0, "", err
		}
		_ = d.dr.CloseFile(ctx, d.dev.ID, f)
	}
	f, err := d.dr.Open(ctx, d.dev.ID, d.remotePath(rel), rdpdr.OpenWrite)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = d.dr.CloseFile(context.WithoutCancel(ctx), d.dev.ID, f) }()
	h := sha256.New()
	buf := make([]byte, rdpdr.MaxRead)
	var off int64
	for {
		n, err := in.Read(buf)
		if n > 0 {
			if off+int64(n) > d.maxDown {
				return off, "", errors.New("file grew past the size limit")
			}
			if err := d.dr.Write(ctx, d.dev.ID, f, off, buf[:n]); err != nil {
				return off, "", err
			}
			h.Write(buf[:n])
			off += int64(n)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return off, "", err
		}
	}
	return off, hex.EncodeToString(h.Sum(nil)), nil
}
