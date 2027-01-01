// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/guac"
)

// Remote desktops (ADR-0067). A ticket of mode rdp or vnc opens, over the
// web terminal's WebSocket, a desktop drawn by guacd: an unmodified guacd
// next to the gateway (same pod, same network namespace), reached on
// loopback only. The gateway
//
//   - dials the target itself, as for SSH (directly, through the zone's
//     site connector or its jump host), and hands guacd a loopback port
//     that leads there and nowhere else: guacd never chooses where it
//     connects;
//   - signs guacd in with the account's credential, with drives, printing,
//     audio, file transfer and every other channel off, and the clipboard
//     as the grant allows (upload: to the desktop, download: back);
//   - relays the Guacamole instructions between the browser and guacd,
//     passing on from the browser only input (mouse, keys, touch), the
//     display size, acknowledgements, and the clipboard when allowed;
//   - records what guacd sends the browser, fail closed, as for a
//     terminal: no desktop runs unrecorded when recording is on.
//
// Binary WebSocket messages carry Guacamole instructions, whole, both
// ways; text messages are the control messages of the web terminal.

// Desktop limits.
const (
	desktopHandshake  = 15 * time.Second // guacd's args and ready
	desktopForward    = 30 * time.Second // guacd's connection to the forward
	desktopBatch      = 64 << 10         // instructions sent to the browser at once
	defaultWidth      = 1280
	defaultHeight     = 800
	defaultDPI        = 96
	maxDesktopPixels  = 8192
	minDesktopPixels  = 64
	statusForbidden   = "771" // CLIENT_FORBIDDEN (0x0303)
	reasonGuacdClosed = "target_closed"
)

var (
	// From guacd: an image blob is at most a few kilobytes of base64; the
	// args of RDP are about a hundred names.
	guacdLimits = guac.Limits{Chars: 256 << 10, Elements: 1024}
	// From the browser: input, sizes, acknowledgements, clipboard blobs.
	browserLimits = guac.Limits{Chars: 32 << 10, Elements: 32}
)

const (
	msgNoDesktops = "Remote desktops are not available on this BastionOS gateway. Ask an administrator."
	msgDesktop    = "BastionOS could not open the remote desktop."
)

// isDesktopMode reports whether a grant of mode is drawn by guacd: a
// remote desktop (ADR-0067) or a web session's browser (ADR-0125).
func isDesktopMode(mode string) bool { return mode == "rdp" || mode == "vnc" || mode == "web" }

// guacdProtocol is the protocol guacd speaks for mode: VNC to a web
// session's browser.
func guacdProtocol(mode string) string {
	if mode == "web" {
		return "vnc"
	}
	return mode
}

// desktopArgs returns the values of guacd's connection parameters for g:
// only those named here are set, everything else stays empty (guacd's
// default, which leaves drives, printing, file transfer and remote apps
// off). host and port are the loopback forward.
func desktopArgs(g Grant, password, host string, port, width, height, dpi int, rdp rdpProbe) map[string]string {
	yes := func(b bool) string {
		if b {
			return "true"
		}
		return "false"
	}
	v := map[string]string{
		"hostname": host,
		"port":     strconv.Itoa(port),
		"password": password,
		"width":    strconv.Itoa(width),
		"height":   strconv.Itoa(height),
		"dpi":      strconv.Itoa(dpi),
		// The clipboard follows the actions: to the desktop is an upload,
		// back to the browser a download.
		"disable-copy":  yes(!g.MayCopy()),
		"disable-paste": yes(!g.MayPaste()),
		"enable-sftp":   "false",
		// No recording by guacd: the gateway records what the browser is
		// sent, encrypted, like every session.
		"recording-path": "",
	}
	switch g.Mode {
	case "rdp":
		user, domain := g.Username, ""
		if d, u, ok := strings.Cut(g.Username, `\`); ok {
			domain, user = d, u
		}
		v["username"] = user
		v["domain"] = domain
		// guacd reaches the target through the forward, so it accepts only
		// the certificate the gateway saw and the control plane trusts, with
		// the security the target selected: no downgrade to standard RDP
		// security, which has no certificate (ADR-0083).
		v["security"] = rdp.Security
		v["ignore-cert"] = "false"
		v["cert-tofu"] = "false"
		// FreeRDP's form of an accepted fingerprint: hash, colon, then the
		// hex pairs (FreeRDP 2.11, CertificateAcceptedFingerprints).
		v["cert-fingerprints"] = "sha256:" + rdp.Fingerprint
		v["resize-method"] = "display-update"
		v["enable-drive"] = "false"
		v["create-drive-path"] = "false"
		v["disable-download"] = "true"
		v["disable-upload"] = "true"
		v["enable-printing"] = "false"
		v["disable-audio"] = "true"
		v["enable-audio-input"] = "false"
		v["enable-touch"] = "false"
		v["wol-send-packet"] = "false"
	case "web":
		// The browser's display: no credential, the gateway reached it
		// over mTLS; the account's goes to the browser only.
		v["password"] = ""
		v["reverse-connect"] = "false"
		v["enable-audio"] = "false"
		v["wol-send-packet"] = "false"
		v["cursor"] = "remote"
	case "vnc":
		v["username"] = g.Username
		v["reverse-connect"] = "false"
		v["enable-audio"] = "false"
		v["wol-send-packet"] = "false"
	}
	return v
}

// checkRDP opens a connection of its own to an RDP target, takes its
// certificate and has the control plane trust it (ADR-0083).
func (s *Server) checkRDP(ctx context.Context, g Grant, jauth []ssh.AuthMethod) (rdpProbe, error) {
	nc, jc, err := s.dialTargetWith(ctx, g, jauth, nil)
	if err != nil {
		return rdpProbe{}, err
	}
	defer func() {
		_ = nc.Close()
		if jc != nil {
			_ = jc.Close()
		}
	}()
	p, err := probeRDP(ctx, nc, desktopHandshake)
	if err != nil {
		return rdpProbe{}, err
	}
	if err := s.CP.RDPCertificate(ctx, g, p.Fingerprint, p.Chain); err != nil {
		if Code(err) == "CERTIFICATE_MISMATCH" {
			return rdpProbe{}, fmt.Errorf("%w: %s", errRDPCertificate, p.Fingerprint)
		}
		return rdpProbe{}, err
	}
	return p, nil
}

// desktopSize bounds a size the browser asked for.
func desktopSize(n uint32, def int) int {
	if n == 0 {
		return def
	}
	return min(max(int(n), minDesktopPixels), maxDesktopPixels)
}

// password unwraps the account's password for a desktop.
func (s *Server) password(ctx context.Context, g Grant) (string, error) {
	if g.CredentialType != "password" {
		return "", fmt.Errorf("a desktop needs a password, not %q", g.CredentialType)
	}
	if g.Credential.Path != credentialPath(g) {
		return "", fmt.Errorf("credential is for %q, not the account", g.Credential.Path)
	}
	secret, err := s.Vault.UnwrapKV(ctx, g.Credential)
	if err != nil {
		return "", fmt.Errorf("unwrap: %w", err)
	}
	return secret["password"], nil
}

// forward listens on a loopback port and joins its first connection, which
// must come within desktopForward, to target. It closes target when the
// joined connection ends, or when nothing came.
func forward(ctx context.Context, target net.Conn, jc *ssh.Client, log *slog.Logger) (string, int, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", 0, err
	}
	addr, _ := ln.Addr().(*net.TCPAddr)
	closeTarget := func() {
		_ = target.Close()
		if jc != nil {
			_ = jc.Close()
		}
	}
	go func() {
		if tl, ok := ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Now().Add(desktopForward))
		}
		c, err := ln.Accept()
		_ = ln.Close() // one connection only
		if err != nil {
			log.Warn("guacd did not connect to the desktop forward", "error", err.Error())
			closeTarget()
			return
		}
		var wg sync.WaitGroup
		wg.Add(2)
		pipe := func(dst, src net.Conn) {
			defer wg.Done()
			_, _ = io.Copy(dst, src)
			_ = dst.Close()
		}
		go pipe(target, c)
		go pipe(c, target)
		wg.Wait()
		closeTarget()
	}()
	return addr.IP.String(), addr.Port, nil
}

// guacdError is an error instruction guacd sent.
type guacdError struct{ message, status string }

func (e *guacdError) Error() string { return "guacd: " + e.message + " (status " + e.status + ")" }

// handshake selects protocol on guacd and connects with args; it returns
// the connection's ID.
func handshake(gc net.Conn, r *guac.Reader, protocol string, args map[string]string, width, height, dpi int, images []string) error {
	_ = gc.SetDeadline(time.Now().Add(desktopHandshake))
	defer func() { _ = gc.SetDeadline(time.Time{}) }()
	send := func(ins ...guac.Instruction) error {
		var b strings.Builder
		for _, in := range ins {
			in.AppendTo(&b)
		}
		_, err := io.WriteString(gc, b.String())
		return err
	}
	if err := send(guac.New("select", protocol)); err != nil {
		return err
	}
	expect := func(opcode string) (guac.Instruction, error) {
		in, _, err := r.Read()
		if err != nil {
			return in, err
		}
		if in.Opcode == "error" && len(in.Args) >= 2 {
			return in, &guacdError{message: in.Args[0], status: in.Args[1]}
		}
		if in.Opcode != opcode {
			return in, fmt.Errorf("guacd sent %q, not %q", in.Opcode, opcode)
		}
		return in, nil
	}
	in, err := expect("args")
	if err != nil {
		return err
	}
	if args["cert-fingerprints"] != "" && !slices.Contains(in.Args, "cert-fingerprints") {
		return errors.New("guacd cannot check RDP certificates (guacd 1.6.0 or later is needed)")
	}
	values := make([]string, len(in.Args))
	for i, name := range in.Args {
		if i == 0 && strings.HasPrefix(name, "VERSION_") {
			values[i] = name // the protocol version both speak
			continue
		}
		values[i] = args[name]
	}
	if err := send(
		guac.New("size", strconv.Itoa(width), strconv.Itoa(height), strconv.Itoa(dpi)),
		guac.New("audio"),
		guac.New("video"),
		guac.New("image", images...),
		guac.New("connect", values...),
	); err != nil {
		return err
	}
	_, err = expect("ready")
	return err
}

// streams tracks the Guacamole streams of a desktop that the gateway
// passes on: clipboard streams from the browser when upload is allowed;
// streams from guacd that it holds back (files, pipes, and the clipboard
// without download).
type streams struct {
	mu      sync.Mutex
	in      map[string]bool // browser streams passed on
	blocked map[string]bool // guacd streams held back
	// copyMax and pasteMax limit the clipboard text in characters, 0 for
	// none (ADR-0160). A limited clipboard stream is held until its end,
	// then passed on whole or dropped whole: a text is never cut.
	// guacd and the browser number their streams apart: one map each.
	copyMax, pasteMax int
	copies, pastes    map[string]*heldClip
}

// maxHeld is how many limited clipboard streams wait at once, each way.
const maxHeld = 16

// clipBlob is the data of one blob of a released stream: guacd reads no
// instruction over 8 KiB, and this is 8064 characters in base64.
const clipBlob = 6048

// heldClip is a limited clipboard stream waiting for its end: its opening
// instruction and its text, so what it takes is bounded by the limit
// however the sender cuts it.
type heldClip struct {
	open guac.Instruction
	data []byte
	over bool
}

// add appends the data of a blob; past four bytes per character the text
// is over its limit whatever it holds.
func (h *heldClip) add(b64 string, max int) {
	if h.over {
		return
	}
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(h.data)+len(b) > 4*max {
		h.over, h.data = true, nil
		return
	}
	h.data = append(h.data, b...)
}

// fits reports whether the held text is within max characters.
func (h *heldClip) fits(max int) bool {
	return !h.over && utf8.RuneCount(h.data) <= max
}

// instructions are the held stream, whole.
func (h *heldClip) instructions() []guac.Instruction {
	id := h.open.Args[0]
	out := []guac.Instruction{h.open}
	for part := range slices.Chunk(h.data, clipBlob) {
		out = append(out, guac.New("blob", id, base64.StdEncoding.EncodeToString(part)))
	}
	return append(out, guac.New("end", id))
}

// holding reports whether in, from the browser, belongs to a clipboard
// stream being held.
func (st *streams) holding(in guac.Instruction) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(in.Args) > 0 && st.pastes[in.Args[0]] != nil
}

// fromBrowser reports whether in, from the browser, goes to guacd;
// release is a held clipboard stream that goes to guacd whole.
func (st *streams) fromBrowser(in guac.Instruction, g Grant) (pass bool, release []guac.Instruction) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.pasteMax > 0 && len(in.Args) > 0 {
		if h := st.pastes[in.Args[0]]; h != nil {
			switch {
			case in.Opcode == "blob" && len(in.Args) == 2:
				h.add(in.Args[1], st.pasteMax)
			case in.Opcode == "end" && len(in.Args) == 1:
				delete(st.pastes, in.Args[0])
				delete(st.in, in.Args[0])
				if h.fits(st.pasteMax) {
					return false, h.instructions()
				}
			}
			return false, nil
		}
	}
	return st.browser(in, g), nil
}

func (st *streams) browser(in guac.Instruction, g Grant) bool {
	numeric := func(args []string, n int) bool {
		if len(args) < n {
			return false
		}
		for _, a := range args[:n] {
			if _, err := strconv.Atoi(a); err != nil {
				return false
			}
		}
		return true
	}
	switch in.Opcode {
	case "mouse":
		return numeric(in.Args, 3)
	case "key":
		return numeric(in.Args, 2)
	case "touch":
		return numeric(in.Args, 7)
	case "sync", "nop", "disconnect":
		return true
	case "size":
		if !numeric(in.Args, 2) {
			return false
		}
		for _, a := range in.Args[:2] {
			if n, _ := strconv.Atoi(a); n < minDesktopPixels || n > maxDesktopPixels {
				return false
			}
		}
		return true
	case "ack":
		// Acknowledgements of guacd's streams (images): flow control.
		return len(in.Args) == 3
	case "clipboard":
		if len(in.Args) != 2 || !g.MayPaste() || len(st.in) >= maxHeld {
			return false
		}
		st.in[in.Args[0]] = true
		if st.pasteMax > 0 {
			if st.pastes == nil {
				st.pastes = map[string]*heldClip{}
			}
			st.pastes[in.Args[0]] = &heldClip{open: in}
			return false
		}
		return true
	case "blob":
		return len(in.Args) == 2 && st.in[in.Args[0]]
	case "end":
		if len(in.Args) != 1 || !st.in[in.Args[0]] {
			return false
		}
		delete(st.in, in.Args[0])
		return true
	}
	return false
}

// fromGuacd reports whether in, from guacd, goes to the browser; refuse
// is an acknowledgement to send guacd for a stream it holds back; release
// is a held clipboard stream that goes to the browser whole.
func (st *streams) fromGuacd(in guac.Instruction, g Grant) (pass bool, refuse *guac.Instruction, release []guac.Instruction) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.copyMax > 0 && len(in.Args) > 0 {
		if h := st.copies[in.Args[0]]; h != nil {
			switch {
			case in.Opcode == "blob" && len(in.Args) == 2:
				h.add(in.Args[1], st.copyMax)
			case in.Opcode == "end":
				delete(st.copies, in.Args[0])
				if h.fits(st.copyMax) {
					return false, nil, h.instructions()
				}
			}
			return false, nil, nil
		}
		if in.Opcode == "clipboard" && g.MayCopy() {
			if len(st.copies) >= maxHeld {
				refuse = st.holdBack(in)
				return false, refuse, nil
			}
			if st.copies == nil {
				st.copies = map[string]*heldClip{}
			}
			st.copies[in.Args[0]] = &heldClip{open: in}
			return false, nil, nil
		}
	}
	pass, refuse = st.guacd(in, g)
	return pass, refuse, nil
}

// holdBack keeps the stream in opens from the browser, and returns the
// acknowledgement that refuses it to guacd.
func (st *streams) holdBack(in guac.Instruction) *guac.Instruction {
	if len(in.Args) == 0 {
		return nil
	}
	st.blocked[in.Args[0]] = true
	ack := guac.New("ack", in.Args[0], "refused by BastionOS", statusForbidden)
	return &ack
}

func (st *streams) guacd(in guac.Instruction, g Grant) (pass bool, refuse *guac.Instruction) {
	switch in.Opcode {
	case "file", "pipe":
		return false, st.holdBack(in)
	case "clipboard":
		if !g.MayCopy() {
			return false, st.holdBack(in)
		}
	case "blob", "end":
		if len(in.Args) > 0 && st.blocked[in.Args[0]] {
			if in.Opcode == "end" {
				delete(st.blocked, in.Args[0])
			}
			return false, nil
		}
	}
	return true, nil
}

// desktopRefusal is why a desktop did not open: the reason of the
// connection's end, and the code and message the user is shown.
type desktopRefusal struct{ reason, code, msg string }

// openedDesktop is a desktop guacd has connected, started and recorded.
type openedDesktop struct {
	gc  net.Conn     // guacd
	gr  *guac.Reader // what guacd sends
	nc  net.Conn     // the target, closed by the forward when guacd's connection ends
	rec *desktopRecording
	// finish ends the recording, once.
	finish func()
	// stop ends a web session's browser and proxy (ADR-0125).
	stop func()
}

func (d *openedDesktop) close() {
	_ = d.gc.Close()
	_ = d.nc.Close()
	if d.stop != nil {
		d.stop()
	}
}

// desktopOptions are what differs between the browser and native clients.
type desktopOptions struct {
	width, height, dpi int
	// layout is guacd's server-layout; "" leaves guacd's default.
	layout string
	// images are the image types offered to guacd.
	images []string
	// noClipboard keeps the clipboard off whatever the grant allows.
	noClipboard bool
	// drive is the session's exchange drive directory, "" for none
	// (ADR-0135).
	drive string
}

// openDesktop connects guacd to the desktop of g, starts the connection
// and its recording. When it refuses, the connection has ended.
func (s *Server) openDesktop(cctx context.Context, g Grant, o desktopOptions, log *slog.Logger) (*openedDesktop, *desktopRefusal) {
	refuse := func(reason, code, msg string) (*openedDesktop, *desktopRefusal) {
		s.end(g, true, reason)
		return nil, &desktopRefusal{reason: reason, code: code, msg: msg}
	}
	if s.Guacd == "" {
		return refuse("desktops_unavailable", "UNAVAILABLE", msgNoDesktops)
	}
	password, err := s.password(cctx, g)
	if err != nil {
		log.Warn("desktop credential unavailable", "error", err.Error())
		return refuse("target_unavailable", "TARGET_UNAVAILABLE", msgDesktop)
	}
	// The jump host's credential is single-use: unwrapped once for the
	// probe and the desktop both.
	var jauth []ssh.AuthMethod
	if j := g.Jump; j != nil {
		if jauth, err = s.authMethods(cctx, j.CredentialType, j.Credential, secretPath(g.OrgID, j.AccountID, j.CredentialTemplate), j.SSHCertificate, j.Username); err != nil {
			log.Warn("jump host credential unavailable", "error", err.Error())
			return refuse("target_unavailable", "TARGET_UNAVAILABLE", msgDesktop)
		}
	}
	var rdp rdpProbe
	if g.Mode == "rdp" {
		if rdp, err = s.checkRDP(cctx, g, jauth); err != nil {
			reason, code, msg := connectFailure(err)
			log.Warn("desktop certificate refused", "error", err.Error())
			return refuse(reason, code, msg)
		}
	}
	var nc net.Conn
	var jc *ssh.Client
	var web *webBrowser
	if g.Mode == "web" {
		// The asset is reached by the browser, through the session's
		// proxy; guacd draws the browser's display.
		if web, err = s.openBrowser(cctx, g, jauth, password, o.width, o.height, log); err != nil {
			reason, code, msg := webFailure(err)
			log.Warn("web session refused", "error", err.Error())
			return refuse(reason, code, msg)
		}
		nc = web.vnc
	} else if nc, jc, err = s.dialTargetWith(cctx, g, jauth, nil); err != nil {
		reason, code, msg := connectFailure(err)
		log.Warn("desktop target connection failed", "error", err.Error())
		return refuse(reason, code, msg)
	}
	stopWeb := func() {
		if web != nil {
			web.stop()
		}
	}
	host, port, err := forward(cctx, nc, jc, log)
	if err != nil {
		_ = nc.Close()
		if jc != nil {
			_ = jc.Close()
		}
		stopWeb()
		log.Error("desktop forward unavailable", "error", err.Error())
		return refuse("target_unavailable", "UNAVAILABLE", msgUnavailable)
	}
	// Whatever happens next, the target goes with the desktop: the forward
	// closes it when guacd's connection ends, or when guacd never came.
	var d net.Dialer
	dctx, cancel := context.WithTimeout(cctx, s.dialTimeout())
	gc, err := d.DialContext(dctx, "tcp", s.Guacd)
	cancel()
	if err != nil {
		_ = nc.Close()
		stopWeb()
		log.Error("guacd unreachable: desktop refused", "error", err.Error())
		return refuse("desktops_unavailable", "UNAVAILABLE", msgNoDesktops)
	}
	od := &openedDesktop{gc: gc, nc: nc, finish: func() {}, stop: stopWeb}
	fail := func(reason, code, msg string) (*openedDesktop, *desktopRefusal) {
		od.close()
		return refuse(reason, code, msg)
	}
	od.gr = guac.NewReader(gc, guacdLimits)
	args := desktopArgs(g, password, host, port, o.width, o.height, o.dpi, rdp)
	if o.layout != "" && g.Mode == "rdp" {
		args["server-layout"] = o.layout
	}
	if o.noClipboard {
		args["disable-copy"], args["disable-paste"] = "true", "true"
	}
	if o.drive != "" && g.Mode == "rdp" {
		// The exchange drive (ADR-0135): a directory guacd shares with the
		// gateway, which copies files between it and the native client.
		// guacd's own file transfer stays off.
		args["enable-drive"] = "true"
		args["drive-name"] = DriveName
		args["drive-path"] = o.drive
		args["create-drive-path"] = "false"
	}
	if err := handshake(gc, od.gr, guacdProtocol(g.Mode), args, o.width, o.height, o.dpi, o.images); err != nil {
		log.Warn("guacd refused the desktop", "error", err.Error())
		return fail("target_unavailable", "TARGET_UNAVAILABLE", msgDesktop)
	}
	if err := s.CP.Start(cctx, g); err != nil {
		log.Warn("desktop start refused", "error", err.Error())
		return fail("control_plane_refused", "UNAVAILABLE", msgUnavailable)
	}
	if s.Recorder != nil {
		rec, err := s.Recorder.Begin(cctx, g, 1)
		if err != nil {
			log.Error("session recording unavailable: desktop refused", "error", err.Error())
			return fail("recording_unavailable", "RECORDING_UNAVAILABLE", msgRecording)
		}
		rec.Size(o.width, o.height)
		if err := rec.Start(g.Mode); err != nil {
			log.Error("session recording unavailable: desktop refused", "error", err.Error())
			rec.Finish()
			return fail("recording_unavailable", "RECORDING_UNAVAILABLE", msgRecording)
		}
		od.rec = recordDesktop(rec)
		od.finish = sync.OnceFunc(od.rec.Finish)
	}
	return od, nil
}

// browserImages are the image types the console's client draws.
var browserImages = []string{"image/png", "image/jpeg", "image/webp"}

// webDesktop runs one remote desktop, once its grant is checked. cctx ends
// at the grant's expiry, ctx at the gateway's shutdown.
func (s *Server) webDesktop(cctx, ctx context.Context, ws *websocket.Conn, g Grant, start webMessage, log *slog.Logger) {
	width, height := desktopSize(start.Width, defaultWidth), desktopSize(start.Height, defaultHeight)
	dpi := defaultDPI
	if start.DPI >= 48 && start.DPI <= 480 {
		dpi = int(start.DPI)
	}
	od, refused := s.openDesktop(cctx, g, desktopOptions{width: width, height: height, dpi: dpi, images: browserImages}, log)
	if refused != nil {
		refuseWeb(ws, refused.code, refused.msg)
		return
	}
	defer od.close()
	gc, gr, rec, finish := od.gc, od.gr, od.rec, od.finish
	defer finish()
	recorded := rec != nil
	if err := sendControl(cctx, ws, webMessage{Type: "ready", Mode: g.Mode, Asset: g.AssetName, Account: g.Username, Connection: g.ID,
		Recorded: &recorded, Actions: g.desktopActions()}); err != nil {
		finish()
		s.end(g, false, "client_disconnected")
		return
	}
	log.Info("desktop opened", "mode", g.Mode)

	done := make(chan string, 10)
	hctx, stopHeartbeat := context.WithCancel(cctx)
	defer stopHeartbeat()
	go s.heartbeat(hctx, g, done)
	// Reads end only once the exit message is sent: a read whose context
	// ends closes the WebSocket.
	life, endLife := context.WithCancel(context.Background())
	defer endLife()
	st := &streams{in: map[string]bool{}, blocked: map[string]bool{}}
	st.copyMax, st.pasteMax, _, _ = g.ClipLimits()
	var gw sync.Mutex // writes to guacd
	toGuacd := func(s string) error {
		gw.Lock()
		defer gw.Unlock()
		_ = gc.SetWriteDeadline(time.Now().Add(webWriteTimeout))
		_, err := io.WriteString(gc, s)
		return err
	}
	go func() { // the browser
		dropped := 0
		for {
			typ, data, err := ws.Read(life)
			if err != nil {
				done <- "client_disconnected"
				return
			}
			if typ != websocket.MessageBinary {
				continue // control messages: none expected from the browser
			}
			ins, err := guac.ParseAll(string(data), browserLimits)
			if err != nil {
				log.Info("desktop ended: unreadable instructions from the browser")
				done <- "client_protocol_error"
				return
			}
			var b strings.Builder
			for _, in := range ins {
				pass, release := st.fromBrowser(in, g)
				for _, r := range release {
					r.AppendTo(&b)
				}
				if pass {
					in.AppendTo(&b)
					if rec != nil && rec.Pointer(in) != nil {
						log.Error("desktop ended: recording failed")
						done <- "recording_failed"
						return
					}
				} else if release == nil && !st.holding(in) {
					if dropped++; dropped <= 10 {
						log.Info("desktop instruction from the browser held back", "opcode", in.Opcode)
					}
				}
			}
			if b.Len() > 0 && toGuacd(b.String()) != nil {
				done <- reasonGuacdClosed
				return
			}
		}
	}()
	go func() { // guacd
		var batch strings.Builder
		var outcome guacdOutcome
		var frame guacFrame
		flush := func() error {
			if batch.Len() == 0 {
				return nil
			}
			out := batch.String()
			batch.Reset()
			if rec != nil {
				if err := rec.Frames(out, frame); err != nil {
					log.Error("desktop ended: recording failed", "error", err.Error())
					return errRecording
				}
			}
			wctx, cancel := context.WithTimeout(life, webWriteTimeout)
			defer cancel()
			return ws.Write(wctx, websocket.MessageBinary, []byte(out))
		}
		for {
			in, raw, err := gr.Read()
			if err != nil {
				if errors.Is(err, guac.ErrMalformed) {
					log.Warn("desktop ended: unreadable instructions from guacd")
				}
				if flush() == nil {
					done <- reasonGuacdClosed
				} else {
					done <- "recording_failed"
				}
				return
			}
			if in.Opcode == "error" && len(in.Args) >= 2 {
				log.Info("guacd reported an error", "message", in.Args[0], "status", in.Args[1])
			}
			pass, refuse, release := st.fromGuacd(in, g)
			if refuse != nil && toGuacd(refuse.String()) != nil {
				done <- reasonGuacdClosed
				return
			}
			for _, r := range release {
				r.AppendTo(&batch)
			}
			if pass {
				frame.follow(in)
				batch.WriteString(raw)
			}
			if why := outcome.see(in); why != "" {
				// Before the browser, told of the error, leaves.
				if errors.Is(flush(), errRecording) {
					why = "recording_failed"
				}
				done <- why
				return
			}
			if batch.Len() >= desktopBatch || !gr.Buffered() {
				if err := flush(); err != nil {
					if errors.Is(err, errRecording) {
						done <- "recording_failed"
					} else {
						done <- "client_disconnected"
					}
					return
				}
			}
		}
	}()
	var reason string
	select {
	case reason = <-done:
	case <-cctx.Done():
		reason = "expired"
		if ctx.Err() != nil {
			reason = "gateway_shutdown"
		}
	}
	_ = toGuacd(guac.New("disconnect").String())
	_ = gc.Close()
	finish()
	s.end(g, desktopFailed(reason), reason)
	fctx, fcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer fcancel()
	_ = sendControl(fctx, ws, webMessage{Type: "exit", Reason: reason})
	_ = ws.Close(websocket.StatusNormalClosure, reason)
	log.Info("desktop ended", "reason", reason)
}

var errRecording = errors.New("recording failed")
