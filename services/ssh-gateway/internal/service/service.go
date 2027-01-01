// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package service wires the SSH gateway (SSH, SFTP, SCP, web terminal).
//
// The SSH listener (package proxy, EP-SSH-01) signs users in through the
// control plane and relays shells, commands and SFTP to targets, recorded;
// the web terminal listener (EP-SSH-02) opens shells for the web console.
package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/drain"
	"github.com/su2626/bastionos/libs/go/platform/health"
	"github.com/su2626/bastionos/libs/go/platform/lease"
	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/libs/go/platform/objectstore"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/preauth"
	"github.com/su2626/bastionos/libs/go/platform/proxyproto"
	"github.com/su2626/bastionos/libs/go/platform/recstorage"
	"github.com/su2626/bastionos/libs/go/platform/sessionrec"
	"github.com/su2626/bastionos/libs/go/platform/targetguard"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/ext"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/proxy"
)

// Name is the service name used in logs, metrics and /version.
const Name = "ssh-gateway"

// Setup registers readiness checks.
//
// Configuration:
//   - BASTION_CONTROLPLANE_URL: control-plane base URL; readiness requires its
//     liveness endpoint to answer, because a gateway must fail closed without
//     the control plane.
//   - BASTION_DEPENDENCIES: extra name=host:port TCP reachability checks.
//   - BASTION_TARGET_DENY, BASTION_TARGET_ALLOW_LOOPBACK
//     (libs/go/platform/targetguard, ADR-0119): the gateway never opens a
//     target session to its loopback, to link-local addresses (cloud
//     metadata) or to the services of its own stack, which it derives
//     from the settings above; BASTION_TARGET_DENY adds IP addresses,
//     CIDRs and host names to refuse, BASTION_TARGET_ALLOW_LOOPBACK=true
//     allows loopback targets (tests and development only).
//   - BASTION_INTERNAL_TLS_* and BASTION_CONTROLPLANE_INTERNAL_URL: internal
//     mTLS to the control plane (EP-PLAT-04); readiness requires the mTLS
//     path to work and the server to be the control plane.
//   - BASTION_OPENBAO_*: machine identity used to unwrap credentials handed
//     over by the control plane (ADR-0005); verified at startup.
//   - BASTION_SSH_HOST_KEY_FILE: the gateway's SSH host key (OpenSSH or
//     PKCS#8 PEM). When set, the SSH listener runs on BASTION_SSH_ADDR
//     (default :2222); it needs internal mTLS and OpenBao, without which
//     the gateway refuses to start.
//   - BASTION_S3_* (libs/go/platform/objectstore): object storage for
//     session recordings (EP-SSH-04, ADR-0023). With a bucket configured,
//     every session channel is recorded and a channel whose recording
//     cannot start is refused. BASTION_SESSION_RECORDING=required makes
//     the gateway refuse to start without a bucket. BASTION_RECORDING_DIR
//     holds the encrypted files while sessions run, and those not settled
//     yet (default: the system temporary directory). Give each gateway a
//     persistent directory of its own: what a stop of the gateway left
//     there is uploaded and reported when it starts again (ADR-0052).
//     BASTION_RECORDING_UPLOAD_PATIENCE (24h) is how long an upload the
//     bucket cannot take is retried before the recording is reported
//     failed: longer for a bucket across the Internet (ADR-0163).
//   - BASTION_SSH_CONTROLPLANE_LOSS_LIMIT (default 15m): an open connection
//     whose heartbeats the control plane has not answered for this long is
//     ended (termination requests cannot reach the gateway meanwhile). 0
//     keeps connections open however long the outage lasts; otherwise at
//     least 30s.
//   - BASTION_SSH_WEB_ADDR: with the SSH listener, also serve web terminals
//     (EP-SSH-02) on this address, for example :8090, at /terminal/ws. The
//     console's reverse proxy forwards /terminal/ there; it must keep the
//     Host header, because a WebSocket whose Origin is another host is
//     refused. BASTION_SSH_WEB_ORIGINS lists more accepted Origin hosts
//     (comma-separated, path.Match patterns), for example when the console
//     is served under another name.
//   - BASTION_SSH_GUACD_ADDR: with web terminals, also open remote desktops
//     (RDP, VNC; ADR-0067) through the guacd at this address, which must be
//     on loopback (guacd has no authentication of its own): a container
//     next to the gateway in its network namespace, for example
//     127.0.0.1:4822. Empty: no remote desktops.
//   - BASTION_SSH_BROWSER_ADDR: with remote desktops, also open web
//     sessions (ADR-0125) in the browsers of the browser service at this
//     host:port (web-browser:4823), called over internal mTLS (it accepts
//     the SSH gateway only). The session's proxy listens on the gateway's
//     address toward the service. Empty: no web sessions.
//   - BASTION_SSH_RDP_ADDR: with remote desktops, also accept native RDP
//     clients (mstsc, FreeRDP, Remmina; ADR-0109) on this address, for
//     example :3389, with a ticket from the console as their user name.
//     TLS is served with BASTION_SSH_RDP_TLS_CERT_FILE and
//     BASTION_SSH_RDP_TLS_KEY_FILE (PEM, read again when they change), the
//     certificate of the name users dial; without them, a self-signed
//     certificate derived from the SSH host key, the same on every start.
//   - BASTION_SSH_RDP_DRIVE_DIR: with native RDP clients, the directory of
//     their exchange drives (ADR-0135), shared with guacd at the same path
//     and owned by the user both run as: the drive named BastionOS on the
//     desktop, kept in step with a drive the client redirects. Empty: no
//     drive. BASTION_SSH_RDP_DRIVE_MAX_MB bounds a file copied (256).
//   - The relay entry's listener (BASTION_SSH_ENTRY_ADDR, ADR-0043) and the
//     site connectors' (BASTION_SSH_CONNECTOR_*, ADR-0042) are the
//     Enterprise build's (ADR-0111). In Community they are ignored, with a
//     warning, and connections to zones reached through a connector are
//     refused.
func Setup(a *app.App) error { return SetupWith(ext.Extensions{})(a) }

// SetupWith is Setup for a build with extensions x (ADR-0098): the
// Enterprise build's main calls it.
func SetupWith(x ext.Extensions) func(*app.App) error {
	return func(a *app.App) error { return setup(a, x) }
}

func setup(a *app.App, x ext.Extensions) error {
	a.RegisterTCPDependencies("DEPENDENCIES")
	// What is never a target (ADR-0119): the loopback, link-local
	// addresses, the stack's own services, BASTION_TARGET_DENY.
	targetguard.Setup(a.Config, a.Logger)
	bao, err := openbao.Setup(a, Name)
	if err != nil {
		return err
	}
	src, err := mtls.Setup(a)
	if err != nil {
		return err
	}
	var internal string
	if src != nil {
		internal = strings.TrimRight(a.Config.String("CONTROLPLANE_INTERNAL_URL", ""), "/")
		if !strings.HasPrefix(internal, "https://") {
			a.Config.Fail("BASTION_CONTROLPLANE_INTERNAL_URL: https:// URL required with internal mTLS")
			internal = ""
		} else {
			client := mtls.HTTPClient(src, mtls.ControlPlane, 2*time.Second)
			a.Health.Register("controlplane-mtls", health.HTTPStatusCheck(client, internal+mtls.WhoAmIPath, http.StatusOK))
		}
	}
	if keyFile := a.Config.String("SSH_HOST_KEY_FILE", ""); keyFile != "" {
		objects, err := objectstore.Setup(a)
		if err != nil {
			return err
		}
		if err := setupSSH(a, x, keyFile, src, internal, bao, objects); err != nil {
			return err
		}
	} else if a.Config.String("SSH_WEB_ADDR", "") != "" {
		a.Config.Fail("BASTION_SSH_WEB_ADDR: web terminals need the SSH listener (BASTION_SSH_HOST_KEY_FILE)")
	}
	if cp := strings.TrimRight(a.Config.String("CONTROLPLANE_URL", ""), "/"); cp != "" {
		if !strings.HasPrefix(cp, "http://") && !strings.HasPrefix(cp, "https://") {
			a.Config.Fail("BASTION_CONTROLPLANE_URL: must start with http:// or https://")
		} else {
			client := &http.Client{Timeout: 2 * time.Second}
			a.Health.Register("controlplane", health.HTTPStatusCheck(client, cp+"/healthz", http.StatusOK))
		}
	}
	return nil
}

// setupSSH starts the SSH listener. It refuses to start without what a
// connection needs: the control plane over mTLS and OpenBao to unwrap
// credentials.
func setupSSH(a *app.App, x ext.Extensions, keyFile string, src *mtls.Source, internal string, bao *openbao.Client, objects *objectstore.Store) error {
	addr := a.Config.String("SSH_ADDR", ":2222")
	switch mode := a.Config.String("SESSION_RECORDING", "auto"); mode {
	case "auto":
	case "required":
		if objects == nil {
			a.Config.Fail("BASTION_SESSION_RECORDING=required: object storage (BASTION_S3_BUCKET) is not configured")
		}
	default:
		a.Config.Fail("BASTION_SESSION_RECORDING: auto or required")
	}
	dir := a.Config.String("RECORDING_DIR", "")
	uploadPatience := a.Config.Duration("RECORDING_UPLOAD_PATIENCE", sessionrec.DefaultUploadPatience)
	webAddr := a.Config.String("SSH_WEB_ADDR", "")
	var origins []string
	for o := range strings.SplitSeq(a.Config.String("SSH_WEB_ORIGINS", ""), ",") {
		if o = strings.TrimSpace(o); o != "" {
			if _, err := path.Match(o, ""); err != nil {
				a.Config.Fail("BASTION_SSH_WEB_ORIGINS: invalid pattern %q", o)
			}
			origins = append(origins, o)
		}
	}
	guacd := a.Config.String("SSH_GUACD_ADDR", "")
	if guacd != "" {
		if !loopback(guacd) {
			a.Config.Fail("BASTION_SSH_GUACD_ADDR: a loopback address and port, for example 127.0.0.1:4822 (guacd has no authentication)")
		} else if webAddr == "" {
			a.Config.Fail("BASTION_SSH_GUACD_ADDR: remote desktops need web terminals (BASTION_SSH_WEB_ADDR)")
		}
	}
	browserAddr := a.Config.String("SSH_BROWSER_ADDR", "")
	if browserAddr != "" {
		if _, _, err := net.SplitHostPort(browserAddr); err != nil {
			a.Config.Fail("BASTION_SSH_BROWSER_ADDR: host:port, for example web-browser:4823")
		} else if guacd == "" {
			a.Config.Fail("BASTION_SSH_BROWSER_ADDR: web sessions are drawn by guacd (BASTION_SSH_GUACD_ADDR)")
		}
	}
	rdpAddr := a.Config.String("SSH_RDP_ADDR", "")
	rdpCert := a.Config.String("SSH_RDP_TLS_CERT_FILE", "")
	rdpKey := a.Config.String("SSH_RDP_TLS_KEY_FILE", "")
	driveDir := a.Config.String("SSH_RDP_DRIVE_DIR", "")
	driveMaxMB := a.Config.Int("SSH_RDP_DRIVE_MAX_MB", 256)
	if driveMaxMB < 1 || driveMaxMB > 4096 {
		a.Config.Fail("BASTION_SSH_RDP_DRIVE_MAX_MB: from 1 to 4096")
	}
	if driveDir != "" && !filepath.IsAbs(driveDir) {
		a.Config.Fail("BASTION_SSH_RDP_DRIVE_DIR: an absolute path")
	}
	switch {
	case rdpAddr != "" && guacd == "":
		a.Config.Fail("BASTION_SSH_RDP_ADDR: native RDP clients need remote desktops (BASTION_SSH_GUACD_ADDR)")
	case (rdpCert == "") != (rdpKey == ""):
		a.Config.Fail("BASTION_SSH_RDP_TLS_CERT_FILE and BASTION_SSH_RDP_TLS_KEY_FILE go together")
	}
	// Replicas (ADR-0038): this one's name, and where the others reach it
	// for live views of the connections it holds.
	instance := a.Config.String("GATEWAY_INSTANCE", "")
	if instance == "" {
		instance, _ = os.Hostname()
	}
	if x.Setup == nil {
		// Remote gateways are the Enterprise build's (ADR-0111), and so
		// are replicas and their peer links (ADR-0114).
		for _, k := range []string{"SSH_ENTRY_ADDR", "SSH_CONNECTOR_ADDR", "GATEWAY_PEER_ADDR", "GATEWAY_PEER_URL"} {
			if a.Config.String(k, "") != "" {
				a.Logger.Warn("BASTION_"+k+" ignored: this is an Enterprise function, this build is Community", "build", x.Name())
			}
		}
	}
	// A load balancer in front of the hosts (ADR-0147) sends the client's
	// address in a PROXY header; only these addresses may.
	proxyFrom, err := proxyproto.ParseFrom(a.Config.String("PROXY_PROTOCOL_FROM", ""))
	if err != nil {
		return fmt.Errorf("BASTION_PROXY_PROTOCOL_FROM: %w", err)
	}
	proxyFailed := func(remote string, err error) {
		a.Logger.Warn("connection closed: no PROXY header from a load balancer", "remote", remote, "error", err.Error())
	}
	lossLimit := a.Config.Duration("SSH_CONTROLPLANE_LOSS_LIMIT", 15*time.Minute)
	// Rotations modules ask for (ADR-0077), changed at most this many at a
	// time; 0 leaves them to other replicas.
	rotationWorkers := a.Config.Int("SSH_ROTATION_WORKERS", 2)
	if rotationWorkers < 0 || rotationWorkers > 32 {
		return errors.New("BASTION_SSH_ROTATION_WORKERS: 0 to 32")
	}
	// Account scans Infrastructure Discovery asks for (ADR-0140), made at
	// most this many at a time; 0 leaves them to other replicas.
	scanWorkers := a.Config.Int("SSH_ACCOUNT_SCAN_WORKERS", 1)
	if scanWorkers < 0 || scanWorkers > 32 {
		return errors.New("BASTION_SSH_ACCOUNT_SCAN_WORKERS: 0 to 32")
	}
	if lossLimit < 0 || (lossLimit > 0 && lossLimit < 30*time.Second) {
		a.Config.Fail("BASTION_SSH_CONTROLPLANE_LOSS_LIMIT: 0 (never) or at least 30s")
	}
	if src == nil || internal == "" {
		a.Config.Fail("BASTION_SSH_HOST_KEY_FILE: the SSH listener needs internal mTLS to the control plane (BASTION_INTERNAL_TLS_*, BASTION_CONTROLPLANE_INTERNAL_URL)")
	}
	if bao == nil {
		a.Config.Fail("BASTION_SSH_HOST_KEY_FILE: the SSH listener needs OpenBao (BASTION_OPENBAO_*) to unwrap credentials")
	}
	if a.Config.Err() != nil {
		return nil
	}
	pem, err := os.ReadFile(keyFile) // #nosec G304 -- path from operator configuration
	if err != nil {
		return errors.New("BASTION_SSH_HOST_KEY_FILE: cannot read the host key")
	}
	key, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return errors.New("BASTION_SSH_HOST_KEY_FILE: not an unencrypted private key")
	}
	cp := &proxy.HTTPControlPlane{Base: internal, Client: mtls.HTTPClient(src, mtls.ControlPlane, 15*time.Second), Instance: instance,
		Desktops: guacd != "", WebSessions: browserAddr != ""}
	// One SSH gateway serves in Community; in Enterprise, the license
	// says how many (ADR-0114, ADR-0143). Before listening: a standby
	// leaves the SSH port closed.
	// At shutdown, no new connection; open sessions go on until they end
	// or BASTION_SHUTDOWN_TIMEOUT (ADR-0059).
	gate := drain.New()
	if err := keepLease(a, cp, instance, gate); err != nil {
		return err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}
	ln = proxyproto.Listener(ln, proxyFrom, 5*time.Second, proxyFailed)
	// A gateway that stepped down and serves again opens its listeners
	// again (ADR-0149).
	relisten := func(addr string) func() (net.Listener, error) {
		return func() (net.Listener, error) {
			l, err := lc.Listen(context.Background(), "tcp", addr)
			if err != nil {
				return nil, err
			}
			return proxyproto.Listener(l, proxyFrom, 5*time.Second, proxyFailed), nil
		}
	}
	a.OnDrain(func(ctx context.Context) { gate.Run(ctx, a.Logger) })
	srv := &proxy.Server{
		Gate:                  gate,
		CP:                    cp,
		Vault:                 bao,
		HostKey:               key,
		Log:                   a.Logger,
		ControlPlaneLossLimit: lossLimit,
		Guacd:                 guacd,
	}
	if browserAddr != "" {
		srv.Browser = &proxy.BrowserClient{Addr: browserAddr, TLS: src.ClientConfig(mtls.WebBrowser),
			HTTP: mtls.HTTPClient(src, mtls.WebBrowser, 40*time.Second)}
		a.Logger.Info("web sessions enabled", "browser_service", browserAddr)
	}
	if objects != nil {
		if dir != "" {
			if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
				return errors.New("BASTION_RECORDING_DIR: not a directory")
			}
		}
		// What is recorded can be watched live (ADR-0036).
		srv.Live = proxy.NewHub()
		// The bucket an administrator chose in the console, or this one
		// (ADR-0166).
		where := &recstorage.Resolver{Own: objects, Ask: cp.RecordingStorage, Log: a.Logger}
		a.Go(where.Watch)
		rec := &proxy.S3Recorder{Keys: bao, Objects: objects, Storages: where, CP: cp, Dir: dir, Log: a.Logger, UploadPatience: uploadPatience}
		// What a previous run left unsettled in BASTION_RECORDING_DIR
		// (ADR-0052), before any new channel writes there.
		rec.Resume()
		srv.Recorder = &proxy.LiveRecorder{Inner: rec, Hub: srv.Live}
		a.Logger.Info("session recording enabled")
	} else {
		a.Logger.Warn("session recording disabled: no object storage configured (BASTION_S3_BUCKET)")
	}
	if x.Setup != nil {
		listen := func(addr string) (net.Listener, error) {
			l, err := lc.Listen(context.Background(), "tcp", addr)
			if err != nil {
				return nil, err
			}
			return proxyproto.Listener(l, proxyFrom, 5*time.Second, proxyFailed), nil
		}
		if err := x.Setup(ext.Host{App: a, Server: srv, CP: cp, MTLS: src, Gate: gate, Listen: listen}); err != nil {
			return err
		}
	}
	if rdpAddr != "" {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
		if rdpCert != "" {
			certs := &reloadingCert{certFile: rdpCert, keyFile: rdpKey}
			if _, err := certs.get(nil); err != nil {
				return errors.New("BASTION_SSH_RDP_TLS_CERT_FILE, BASTION_SSH_RDP_TLS_KEY_FILE: not a certificate and its key")
			}
			tlsConfig.GetCertificate = certs.get
		} else {
			raw, err := ssh.ParseRawPrivateKey(pem)
			if err != nil {
				return errors.New("BASTION_SSH_HOST_KEY_FILE: not an unencrypted private key")
			}
			cert, err := rdpCertificate(raw)
			if err != nil {
				return fmt.Errorf("rdp certificate: %w", err)
			}
			tlsConfig.Certificates = []tls.Certificate{cert}
			sum := sha256.Sum256(cert.Certificate[0])
			a.Logger.Info("rdp listener certificate: self-signed, from the host key", "sha256", hex.EncodeToString(sum[:]))
		}
		srv.RDPTLS = tlsConfig
		if driveDir != "" {
			srv.DriveDir, srv.DriveMaxFile = driveDir, int64(driveMaxMB)<<20
			srv.CleanDrives()
			a.Logger.Info("exchange drives of native clients", "dir", driveDir, "max_file_mb", driveMaxMB)
		}
		rl, err := lc.Listen(context.Background(), "tcp", rdpAddr)
		if err != nil {
			return err
		}
		rl = proxyproto.Listener(rl, proxyFrom, 5*time.Second, proxyFailed)
		a.Logger.Info("rdp listener", "addr", rl.Addr().String())
		a.Go(func(ctx context.Context) {
			// Connections before sign-in are limited per source, as for
			// SSH (external test of 2026-12-10, C4).
			limiter := &preauth.Limiter{}
			if err := gate.Serve(ctx, rl, relisten(rdpAddr), func(ctx context.Context, ln net.Listener) error {
				return srv.ServeRDP(ctx, preauth.Listener(gate.Listener(ln), limiter, a.Logger, "rdp", false))
			}); err != nil {
				a.Logger.Error("rdp listener stopped", "error", err.Error())
			}
		})
	}
	if rotationWorkers > 0 {
		a.Logger.Info("scheduled rotations", "workers", rotationWorkers)
		a.Go(func(ctx context.Context) { srv.RunRotations(ctx, rotationWorkers) })
	}
	if scanWorkers > 0 {
		a.Logger.Info("account scans", "workers", scanWorkers)
		a.Go(func(ctx context.Context) { srv.RunAccountScans(ctx, scanWorkers) })
	}
	a.Logger.Info("ssh listener", "addr", ln.Addr().String(), "host_key", ssh.FingerprintSHA256(key.PublicKey()))
	a.Go(func(ctx context.Context) {
		if err := gate.Serve(ctx, ln, relisten(addr), func(ctx context.Context, ln net.Listener) error {
			return srv.Serve(ctx, gate.Listener(ln))
		}); err != nil {
			a.Logger.Error("ssh listener stopped", "error", err.Error())
		}
	})
	if webAddr != "" {
		wl, err := lc.Listen(context.Background(), "tcp", webAddr)
		if err != nil {
			return err
		}
		a.Logger.Info("web terminal listener", "addr", wl.Addr().String(), "path", proxy.WebPath)
		a.Go(func(ctx context.Context) {
			// Web terminals are counted by the gate, not their listener.
			if err := gate.Serve(ctx, wl, func() (net.Listener, error) { return lc.Listen(context.Background(), "tcp", webAddr) },
				func(ctx context.Context, ln net.Listener) error { return srv.ServeWeb(ctx, ln, origins) }); err != nil {
				a.Logger.Error("web terminal listener stopped", "error", err.Error())
			}
		})
	}
	return nil
}

// loopback reports whether addr is host:port with a loopback host.
func loopback(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// reloadingCert serves the certificate of two PEM files, read again when
// either changed: a renewed certificate needs no restart.
type reloadingCert struct {
	certFile, keyFile string

	mu     sync.Mutex
	cert   *tls.Certificate
	stamps [2]time.Time
}

func (r *reloadingCert) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var stamps [2]time.Time
	for i, f := range []string{r.certFile, r.keyFile} {
		if fi, err := os.Stat(f); err == nil {
			stamps[i] = fi.ModTime()
		}
	}
	if r.cert != nil && stamps == r.stamps {
		return r.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		if r.cert != nil {
			// A renewal half written: keep serving the previous one.
			return r.cert, nil
		}
		return nil, err
	}
	r.cert, r.stamps = &cert, stamps
	return r.cert, nil
}

// keepLease takes the gateway's instance lease and keeps it while it
// serves (ADR-0114, ADR-0143): a second gateway waits for the first one's
// to expire, then fails, or waits on standby, its health served
// meanwhile; one that loses its lease steps down: no new connection, the
// open ones go on until they end.
func keepLease(a *app.App, cp *proxy.HTTPControlPlane, instance string, gate *drain.Gate) error {
	node := a.Config.String("NODE", "")
	if node != "" && !lease.ValidNode(node) {
		return errors.New("BASTION_NODE: 1 to 63 lowercase letters, digits, '-' and '.'")
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	holder := lease.Holder(node, instance+"/"+hex.EncodeToString(b[:]))
	// The control plane of a machine on standby does not answer: the
	// gateway stands by with it (ADR-0146).
	k := lease.Keeper{Log: a.Logger, Standby: a.ServeStandby,
		PeerStandby: lease.StandbyAt(strings.TrimRight(a.Config.String("CONTROLPLANE_URL", ""), "/")),
		Take:        func(ctx context.Context) error { return cp.Lease(ctx, holder, false) },
		Release:     func(ctx context.Context) error { return cp.Lease(ctx, holder, true) }}
	if err := k.Acquire(context.Background()); err != nil {
		return err
	}
	// When its machine becomes the active one again before its sessions
	// ended, it serves again (ADR-0149).
	a.Go(func(ctx context.Context) {
		k.Keep(ctx, 0, a.StepDown, func() { gate.Resume(); a.Resume() })
	})
	return nil
}
