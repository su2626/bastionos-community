// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// sftpClient signs in through the gateway with the given actions and opens
// SFTP. Each call needs a fresh wrapped credential.
func sftpClient(t *testing.T, g *gateway, token string, actions ...string) (*ssh.Client, *sftp.Client) {
	t.Helper()
	g.cp.mu.Lock()
	g.cp.grant.Actions = actions
	g.cp.grant.Credential.Token = token
	g.cp.mu.Unlock()
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	sc, err := sftp.NewClient(c)
	if err != nil {
		t.Fatal(err)
	}
	return c, sc
}

func put(t *testing.T, sc *sftp.Client, name, content string) error {
	t.Helper()
	f, err := sc.Create(name)
	if err != nil {
		return err
	}
	if _, err := f.Write([]byte(content)); err != nil {
		return err
	}
	return f.Close()
}

func get(sc *sftp.Client, name string) (string, error) {
	f, err := sc.Open(name)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	return string(b), err
}

// reported lists the reported operations as "operation path[>target] bytes outcome".
func reported(cp *fakeCP) []string {
	var out []string
	for _, it := range cp.Reported() {
		p := it.Path
		if it.TargetPath != "" {
			p += ">" + it.TargetPath
		}
		out = append(out, it.Operation+" "+p+" "+strconv.FormatInt(it.Bytes, 10)+" "+it.Outcome)
	}
	return out
}

func waitReported(t *testing.T, cp *fakeCP, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(cp.Reported()) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	return reported(cp)
}

func TestSFTPTransfersAreRelayedAndReported(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	c, sc := sftpClient(t, g, "s.w1", "download", "upload")
	if err := put(t, sc, "/notes.txt", "hello world"); err != nil {
		t.Fatal(err)
	}
	if err := sc.Mkdir("/d"); err != nil {
		t.Fatal(err)
	}
	if err := sc.Rename("/notes.txt", "/d/notes.txt"); err != nil {
		t.Fatal(err)
	}
	if got, err := get(sc, "/d/notes.txt"); err != nil || got != "hello world" {
		t.Fatalf("download: %q %v", got, err)
	}
	if _, err := sc.ReadDir("/d"); err != nil {
		t.Fatal(err)
	}
	if err := sc.Remove("/d/notes.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := get(sc, "/missing"); err == nil {
		t.Fatal("missing file read")
	}
	// No shell on a connection without connect, even next to SFTP.
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Run("id"); err == nil {
		t.Fatal("command ran without connect")
	}
	want := []string{
		"upload /notes.txt 11 ok",
		"mkdir /d 0 ok",
		"rename /notes.txt>/d/notes.txt 0 ok",
		"download /d/notes.txt 11 ok",
		"remove /d/notes.txt 0 ok",
		"download /missing 0 failed",
	}
	if got := waitReported(t, g.cp, len(want)); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("reported\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, it := range g.cp.Reported() {
		if it.ID == "" || it.Channel != 1 || it.EndedAt.Before(it.StartedAt) {
			t.Fatalf("item %+v", it)
		}
	}
	// Each operation was reported as started, with the same ID, before
	// its end (ADR-0097).
	g.cp.mu.Lock()
	all := append([]TransferItem(nil), g.cp.transfers...)
	g.cp.mu.Unlock()
	for i, it := range all {
		if it.Outcome == outcomeStarted {
			continue
		}
		if !slices.ContainsFunc(all[:i], func(s TransferItem) bool {
			return s.ID == it.ID && s.Outcome == outcomeStarted && s.Operation == it.Operation && s.Path == it.Path
		}) {
			t.Fatalf("%s %s ended without being reported as started", it.Operation, it.Path)
		}
	}
}

// A request whose start cannot be recorded never reaches the target
// (ADR-0097): the removal is not done, and the channel ends.
func TestSFTPRequestNotRecordedNeverReachesTheTarget(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	_, sc := sftpClient(t, g, "s.w1", "download", "upload")
	if err := put(t, sc, "/keep.txt", "data"); err != nil {
		t.Fatal(err)
	}
	g.cp.mu.Lock()
	g.cp.transferErrors = true
	g.cp.mu.Unlock()
	if err := sc.Remove("/keep.txt"); err == nil {
		t.Fatal("the removal succeeded without its report")
	}
	if _, err := sc.Getwd(); err == nil {
		t.Fatal("the channel is still open")
	}
	g.cp.mu.Lock()
	g.cp.transferErrors = false
	g.cp.mu.Unlock()
	_, sc = sftpClient(t, g, "s.w2", "download", "upload")
	if got, err := get(sc, "/keep.txt"); err != nil || got != "data" {
		t.Fatalf("the target's file: %q %v", got, err)
	}
	for _, it := range g.cp.Reported() {
		if it.Operation == "remove" {
			t.Fatalf("a removal reported: %+v", it)
		}
	}
}

func TestSFTPRefusesWhatTheActionsDoNotAllow(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	_, sc := sftpClient(t, g, "s.w1", "download", "upload")
	if err := put(t, sc, "/report.csv", "a,b\n"); err != nil {
		t.Fatal(err)
	}
	if err := sc.Mkdir("/keep"); err != nil {
		t.Fatal(err)
	}
	_ = sc.Close()
	before := len(g.cp.Reported())

	// Download only: reading works, nothing changes on the target.
	_, ro := sftpClient(t, g, "s.w2", "download")
	if got, err := get(ro, "/report.csv"); err != nil || got != "a,b\n" {
		t.Fatalf("download: %q %v", got, err)
	}
	denied := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, os.ErrPermission) {
			t.Errorf("%s: %v", what, err)
		}
	}
	denied("create", put(t, ro, "/new.txt", "x"))
	_, err := ro.OpenFile("/report.csv", os.O_WRONLY|os.O_APPEND)
	denied("append", err)
	denied("remove", ro.Remove("/report.csv"))
	denied("rename", ro.Rename("/report.csv", "/stolen.csv"))
	denied("mkdir", ro.Mkdir("/x"))
	denied("rmdir", ro.RemoveDirectory("/keep"))
	denied("chmod", ro.Chmod("/report.csv", 0o777))
	denied("symlink", ro.Symlink("/report.csv", "/link"))
	denied("posix-rename", ro.PosixRename("/report.csv", "/stolen.csv"))
	if got, err := get(ro, "/report.csv"); err != nil || got != "a,b\n" {
		t.Fatalf("the file changed: %q %v", got, err)
	}
	if _, err := ro.Stat("/new.txt"); err == nil {
		t.Fatal("a file was created")
	}
	want := []string{
		"download /report.csv 4 ok",
		"upload /new.txt 0 denied",
		"upload /report.csv 0 denied",
		"remove /report.csv 0 denied",
		"rmdir /report.csv 0 denied", // the client tries a directory too
		"rename /report.csv>/stolen.csv 0 denied",
		"mkdir /x 0 denied",
		"rmdir /keep 0 denied",
		"setstat /report.csv 0 denied",
		"symlink /link>/report.csv 0 denied",
		"rename /report.csv>/stolen.csv 0 denied",
		"download /report.csv 4 ok",
	}
	got := waitReported(t, g.cp, before+len(want))[before:]
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("reported\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	_ = ro.Close()
	before = len(g.cp.Reported())

	// Upload only: files can be sent, not read back.
	_, wo := sftpClient(t, g, "s.w3", "upload")
	if err := put(t, wo, "/drop.txt", "secret"); err != nil {
		t.Fatal(err)
	}
	_, err = get(wo, "/report.csv")
	denied("read", err)
	// Opened for reading and writing, the file is written only.
	rw, err := wo.OpenFile("/report.csv", os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rw.Read(make([]byte, 4))
	denied("read on a read-write file", err)
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := wo.ReadDir("/"); err != nil {
		t.Fatalf("listing: %v", err)
	}
	want = []string{"upload /drop.txt 6 ok", "download /report.csv 0 denied", "upload /report.csv 0 ok"}
	got = waitReported(t, g.cp, before+len(want))[before:]
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("reported\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// An open that writes needs upload; one that only reads needs download.
func TestSFTPOpenFlags(t *testing.T) {
	cases := []struct {
		flags            uint32
		download, upload bool
	}{
		{fxfRead, true, false},
		{0, true, false},
		{fxfWrite | fxfCreat | fxfTrunc, false, true},
		{fxfRead | fxfWrite, false, true},
		{fxfAppend, false, true},
		{fxfRead | fxfExcl, false, true},
	}
	for _, c := range cases {
		for _, actions := range [][]string{{"download"}, {"upload"}, {"download", "upload"}} {
			var sent []byte
			r := newSFTPRelay(Grant{Actions: actions}, 1, func(TransferItem) error { return nil }, nil,
				io.Discard, writerFunc(func(p []byte) (int, error) { sent = append(sent, p...); return len(p), nil }))
			body := binary.BigEndian.AppendUint32(nil, 7)
			body = binary.BigEndian.AppendUint32(body, 1)
			body = append(body, 'f')
			body = binary.BigEndian.AppendUint32(body, c.flags)
			body = binary.BigEndian.AppendUint32(body, 0) // no attributes
			rd := &reader{b: body[4:]}
			forward, err := r.check(7, fxpOpen, rd)
			if err != nil {
				t.Fatal(err)
			}
			may := (!c.download || r.download) && (!c.upload || r.upload)
			if forward != may {
				t.Errorf("flags %#x with %v: forwarded %v", c.flags, actions, forward)
			}
		}
	}
}

// A report the control plane does not take ends the channel before the
// user sees the operation succeed.
func TestSFTPReportFailureEndsTheChannel(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	_, sc := sftpClient(t, g, "s.w1", "download", "upload")
	g.cp.mu.Lock()
	g.cp.transferErrors = true
	g.cp.mu.Unlock()
	if err := put(t, sc, "/a.txt", "data"); err == nil {
		t.Fatal("the upload completed without its report")
	}
	if _, err := sc.Getwd(); err == nil {
		t.Fatal("the channel is still open")
	}
}

// A file still open when the connection drops is reported as interrupted,
// with the bytes that went through.
func TestSFTPInterruptedTransfer(t *testing.T) {
	g := startGateway(t, grantFor(t, targetServer(t, signer(t))))
	c, sc := sftpClient(t, g, "s.w1", "upload")
	f, err := sc.Create("/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	got := waitReported(t, g.cp, 1)
	if strings.Join(got, ",") != "upload /big.bin 10 interrupted" {
		t.Fatalf("reported %v", got)
	}
}

// sftpStr appends an SFTP string.
func sftpStr(b []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...) // #nosec G115 -- short test strings
}

// A file opened for reading and writing is reported by what was done
// with it; requests still unanswered when the channel ends are reported
// when they may have changed the target.
func TestSFTPRelayReportsWhatWasDone(t *testing.T) {
	var got []string
	started := map[string]bool{}
	r := newSFTPRelay(Grant{Actions: []string{"download", "upload"}}, 1, func(it TransferItem) error {
		if it.Outcome == outcomeStarted {
			started[it.ID] = true
			return nil
		}
		// Every file here is opened to write: its upload was reported as
		// started, its download (when read) is reported once, at its end.
		if !started[it.ID] && it.Operation != "download" {
			t.Errorf("%s %s %s: no started report with its ID", it.Operation, it.Path, it.Outcome)
		}
		delete(started, it.ID)
		got = append(got, it.Operation+" "+it.Path+" "+strconv.FormatInt(it.Bytes, 10)+" "+it.Outcome)
		return nil
	}, nil, io.Discard, io.Discard)
	id := uint32(0)
	req := func(typ byte, body []byte) {
		t.Helper()
		id++
		if ok, err := r.check(id, typ, &reader{b: body}); !ok || err != nil {
			t.Fatalf("request %d not forwarded: %v", typ, err)
		}
	}
	answer := func(typ byte, body []byte) {
		t.Helper()
		if err := r.answer(typ, &reader{b: append(binary.BigEndian.AppendUint32(nil, id), body...)}); err != nil {
			t.Fatal(err)
		}
	}
	okStatus := binary.BigEndian.AppendUint32(nil, fxOK)
	okStatus = sftpStr(sftpStr(okStatus, ""), "")
	open := func(path, handle string) {
		req(fxpOpen, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(sftpStr(nil, path), fxfRead|fxfWrite), 0))
		answer(fxpHandle, sftpStr(nil, handle))
	}
	read := func(handle, data string) {
		req(fxpRead, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint64(sftpStr(nil, handle), 0), 32))
		answer(fxpData, sftpStr(nil, data))
	}
	write := func(handle, data string) {
		req(fxpWrite, sftpStr(binary.BigEndian.AppendUint64(sftpStr(nil, handle), 0), data))
		answer(fxpStatus, okStatus)
	}
	closeH := func(handle string) {
		req(fxpClose, sftpStr(nil, handle))
		answer(fxpStatus, okStatus)
	}

	open("/only-read", "h1")
	read("h1", "hello")
	closeH("h1")
	open("/both", "h2")
	read("h2", "abc")
	write("h2", "wxyz")
	closeH("h2")
	// Opened to write and only read: the download, and the end of the
	// upload reported as started, with nothing written.
	if strings.Join(got, ",") != "download /only-read 5 ok,upload /only-read 0 ok,download /both 3 ok,upload /both 4 ok" {
		t.Fatalf("reported %v", got)
	}

	// A write the target refuses fails the upload, even if the close
	// succeeds; reaching the end of the file is not a failure.
	got = nil
	failStatus := sftpStr(sftpStr(binary.BigEndian.AppendUint32(nil, fxFailure), "disk full"), "")
	eofStatus := sftpStr(sftpStr(binary.BigEndian.AppendUint32(nil, fxEOF), ""), "")
	open("/full", "h3")
	write("h3", "ab")
	req(fxpWrite, sftpStr(binary.BigEndian.AppendUint64(sftpStr(nil, "h3"), 2), "cd"))
	answer(fxpStatus, failStatus)
	read("h3", "ab")
	req(fxpRead, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint64(sftpStr(nil, "h3"), 2), 32))
	answer(fxpStatus, eofStatus)
	closeH("h3")
	if strings.Join(got, ",") != "download /full 2 ok,upload /full 2 failed" {
		t.Fatalf("reported after a failed write %v", got)
	}

	// The channel ends with a removal and two opens unanswered: each
	// ends its started report.
	got = nil
	req(fxpRemove, sftpStr(nil, "/gone"))
	req(fxpOpen, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(sftpStr(nil, "/peek"), fxfRead), 0))
	req(fxpOpen, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(sftpStr(nil, "/new"), fxfWrite|fxfCreat), 0))
	r.End()
	slices.Sort(got)
	if strings.Join(got, ",") != "download /peek 0 interrupted,remove /gone 0 interrupted,upload /new 0 interrupted" {
		t.Fatalf("reported at the end %v", got)
	}
	if len(started) != 0 {
		t.Fatalf("started and never ended: %v", started)
	}
}
