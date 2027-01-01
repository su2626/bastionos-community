// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package service wires the native database gateway: PostgreSQL
// (ADR-0032), MySQL and MariaDB (ADR-0033), Redis and Valkey (ADR-0060),
// MongoDB (ADR-0064), SQL Server (ADR-0065), Kubernetes (ADR-0072).
package service

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/drain"
	"github.com/su2626/bastionos/libs/go/platform/health"
	"github.com/su2626/bastionos/libs/go/platform/lease"
	"github.com/su2626/bastionos/libs/go/platform/losslimit"
	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/libs/go/platform/objectstore"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/preauth"
	"github.com/su2626/bastionos/libs/go/platform/proxyproto"
	"github.com/su2626/bastionos/libs/go/platform/recstorage"
	"github.com/su2626/bastionos/libs/go/platform/sessionrec"
	"github.com/su2626/bastionos/libs/go/platform/targetguard"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
	"github.com/su2626/bastionos/services/db-gateway/internal/ext"
	"github.com/su2626/bastionos/services/db-gateway/internal/kube"
	"github.com/su2626/bastionos/services/db-gateway/internal/mongo"
	"github.com/su2626/bastionos/services/db-gateway/internal/mysql"
	"github.com/su2626/bastionos/services/db-gateway/internal/pg"
	"github.com/su2626/bastionos/services/db-gateway/internal/redis"
	"github.com/su2626/bastionos/services/db-gateway/internal/rotation"
	"github.com/su2626/bastionos/services/db-gateway/internal/workbench"
)

// Name is the service name used in logs, metrics and /version.
const Name = "db-gateway"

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
//   - BASTION_DB_POSTGRES_ADDR: the PostgreSQL listener (ADR-0032),
//     BASTION_DB_MYSQL_ADDR: the MySQL and MariaDB listener (ADR-0033),
//     BASTION_DB_REDIS_ADDR: the Redis and Valkey listener (ADR-0060),
//     BASTION_DB_MONGODB_ADDR: the MongoDB listener (ADR-0064) and
//     BASTION_DB_SQLSERVER_ADDR: the SQL Server listener (ADR-0065) and
//     BASTION_DB_KUBERNETES_ADDR: the Kubernetes API listener (ADR-0072),
//     with their certificate for clients in BASTION_DB_TLS_CERT_FILE and
//     BASTION_DB_TLS_KEY_FILE. They need internal mTLS and OpenBao.
//   - BASTION_S3_* (libs/go/platform/objectstore), BASTION_RECORDING_DIR,
//     BASTION_RECORDING_UPLOAD_PATIENCE (how long an upload is retried,
//     15m) and BASTION_SESSION_RECORDING (auto, required): the streams of
//     Kubernetes exec and attach are recorded like SSH sessions
//     (ADR-0084); required refuses to start without a bucket, auto relays
//     them unrecorded without one.
//   - BASTION_DB_RECORD_PARAMETERS (truncated, off; truncated by
//     default): whether the record of each execution of a prepared
//     statement shows its parameters' values, each up to 256 bytes.
//   - BASTION_DB_SERVER_TLS (prefer, require, verify-full) and
//     BASTION_DB_SERVER_CA_FILE: the link to database servers (always
//     TLS to SQL Server, whose sign-in carries the password; verified in
//     verify-full);
//     BASTION_DB_REDIS_SERVER_TLS (require, verify-full, off; require by
//     default, PT2-04) the link to Redis servers, which cannot negotiate
//     TLS: off sends the account's password in clear (AUTH);
//     BASTION_DB_MONGODB_SERVER_TLS (off, require, verify-full; off by
//     default) the link to MongoDB servers, whose SCRAM sign-in never
//     sends the password.
//   - BASTION_DB_CONTROLPLANE_LOSS_LIMIT: how long an open session
//     survives unanswered heartbeats (15m; 0 never ends it).
//   - BASTION_DB_WEB_ADDR: also serve the SQL workbench of the web console
//     (ADR-0072) on this address, for example :8091, at /sql/ws, for the
//     protocols whose listener is set among PostgreSQL, MySQL and SQL
//     Server, and for Oracle Database, which the workbench opens itself
//     (ADR-0088; BASTION_DB_SERVER_TLS: prefer asks for Oracle's native
//     encryption, require insists on it, verify-full speaks TCPS on the
//     asset's port). The console's reverse proxy forwards /sql/ there; it must
//     keep the Host header, because a WebSocket whose Origin is another
//     host is refused. BASTION_DB_WEB_ORIGINS lists more accepted Origin
//     hosts (comma-separated, path.Match patterns).
//     BASTION_DB_EXPORT_MAX_MB bounds each export of the workbench
//     (ADR-0093; 256, 0 for none).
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
	pgAddr := a.Config.String("DB_POSTGRES_ADDR", "")
	myAddr := a.Config.String("DB_MYSQL_ADDR", "")
	redisAddr := a.Config.String("DB_REDIS_ADDR", "")
	mongoAddr := a.Config.String("DB_MONGODB_ADDR", "")
	sqlAddr := a.Config.String("DB_SQLSERVER_ADDR", "")
	oraAddr := a.Config.String("DB_ORACLE_ADDR", "")
	if x.Setup == nil {
		// SQL Server and Oracle Database are the Enterprise build's
		// (ADR-0111).
		for k, v := range map[string]*string{"DB_SQLSERVER_ADDR": &sqlAddr, "DB_ORACLE_ADDR": &oraAddr} {
			if *v != "" {
				a.Logger.Warn("BASTION_"+k+" ignored: SQL Server and Oracle Database are Enterprise functions, this build is Community", "build", x.Name())
				*v = ""
			}
		}
	}
	kubeAddr := a.Config.String("DB_KUBERNETES_ADDR", "")
	webAddr := a.Config.String("DB_WEB_ADDR", "")
	var origins []string
	for o := range strings.SplitSeq(a.Config.String("DB_WEB_ORIGINS", ""), ",") {
		if o = strings.TrimSpace(o); o != "" {
			if _, err := path.Match(o, ""); err != nil {
				a.Config.Fail("BASTION_DB_WEB_ORIGINS: invalid pattern %q", o)
			}
			origins = append(origins, o)
		}
	}
	if webAddr != "" && pgAddr == "" && myAddr == "" && sqlAddr == "" {
		a.Config.Fail("BASTION_DB_WEB_ADDR: the SQL workbench needs the PostgreSQL, MySQL or SQL Server listener")
	}
	if pgAddr != "" || myAddr != "" || redisAddr != "" || mongoAddr != "" || sqlAddr != "" || kubeAddr != "" || oraAddr != "" {
		if err := setupListeners(a, x, listeners{pgAddr, myAddr, redisAddr, mongoAddr, sqlAddr, kubeAddr, oraAddr, webAddr, origins}, src, internal, bao); err != nil {
			return err
		}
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

// listeners are the addresses of the protocols' listeners; "" for none.
type listeners struct {
	postgres, mysql, redis, mongodb, sqlserver, kubernetes string
	// oracle is the listener of Oracle's thin clients (ADR-0110).
	oracle string
	// web is the SQL workbench's address, origins its accepted Origin
	// hosts.
	web     string
	origins []string
}

func setupListeners(a *app.App, x ext.Extensions, l listeners, src *mtls.Source, internal string, bao *openbao.Client) error {
	setting := "BASTION_DB_POSTGRES_ADDR"
	switch {
	case l.postgres != "":
	case l.mysql != "":
		setting = "BASTION_DB_MYSQL_ADDR"
	case l.redis != "":
		setting = "BASTION_DB_REDIS_ADDR"
	case l.mongodb != "":
		setting = "BASTION_DB_MONGODB_ADDR"
	case l.sqlserver != "":
		setting = "BASTION_DB_SQLSERVER_ADDR"
	case l.oracle != "":
		setting = "BASTION_DB_ORACLE_ADDR"
	default:
		setting = "BASTION_DB_KUBERNETES_ADDR"
	}
	certFile := a.Config.String("DB_TLS_CERT_FILE", "")
	keyFile := a.Config.String("DB_TLS_KEY_FILE", "")
	if certFile == "" || keyFile == "" {
		a.Config.Fail("%s: clients must use TLS: set BASTION_DB_TLS_CERT_FILE and BASTION_DB_TLS_KEY_FILE", setting)
	}
	if src == nil || internal == "" {
		a.Config.Fail("%s: the listener needs internal mTLS to the control plane (BASTION_INTERNAL_TLS_*, BASTION_CONTROLPLANE_INTERNAL_URL)", setting)
	}
	if bao == nil {
		a.Config.Fail("%s: the listener needs OpenBao (BASTION_OPENBAO_*) to unwrap credentials", setting)
	}
	lossLimit := a.Config.Duration("DB_CONTROLPLANE_LOSS_LIMIT", 15*time.Minute)
	if lossLimit < 0 || (lossLimit > 0 && lossLimit < 30*time.Second) {
		a.Config.Fail("BASTION_DB_CONTROLPLANE_LOSS_LIMIT: 0 (never) or at least 30s")
	}
	paramValues, err := dbcore.ParseParamValues(a.Config.String("DB_RECORD_PARAMETERS", "truncated"))
	if err != nil {
		a.Config.Fail("BASTION_DB_RECORD_PARAMETERS: %v", err)
	}
	upstream := dbcore.Upstream{Mode: a.Config.String("DB_SERVER_TLS", dbcore.UpstreamPrefer)}
	switch upstream.Mode {
	case dbcore.UpstreamPrefer, dbcore.UpstreamRequire, dbcore.UpstreamVerifyFull:
	default:
		a.Config.Fail("BASTION_DB_SERVER_TLS: prefer, require or verify-full")
	}
	redisUpstream := dbcore.Upstream{Mode: a.Config.String("DB_REDIS_SERVER_TLS", redis.UpstreamRequire)}
	switch redisUpstream.Mode {
	case redis.UpstreamOff, redis.UpstreamRequire, redis.UpstreamVerifyFull:
	default:
		a.Config.Fail("BASTION_DB_REDIS_SERVER_TLS: off, require or verify-full")
	}
	mongoUpstream := dbcore.Upstream{Mode: a.Config.String("DB_MONGODB_SERVER_TLS", mongo.UpstreamOff)}
	switch mongoUpstream.Mode {
	case mongo.UpstreamOff, mongo.UpstreamRequire, mongo.UpstreamVerifyFull:
	default:
		a.Config.Fail("BASTION_DB_MONGODB_SERVER_TLS: off, require or verify-full")
	}
	// Database rotations modules ask for (ADR-0139), changed at most this
	// many at a time; 0 leaves them to other replicas.
	rotationWorkers := a.Config.Int("DB_ROTATION_WORKERS", 2)
	if rotationWorkers < 0 || rotationWorkers > 32 {
		a.Config.Fail("BASTION_DB_ROTATION_WORKERS: 0 to 32")
	}
	caFile := a.Config.String("DB_SERVER_CA_FILE", "")
	if a.Config.Err() != nil {
		return nil
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) // #nosec G304 -- a path from the operator's configuration
		if err != nil {
			return errors.New("BASTION_DB_SERVER_CA_FILE: cannot read the file")
		}
		upstream.Roots = x509.NewCertPool()
		if !upstream.Roots.AppendCertsFromPEM(pem) {
			return errors.New("BASTION_DB_SERVER_CA_FILE: no PEM certificate in the file")
		}
		redisUpstream.Roots = upstream.Roots
		mongoUpstream.Roots = upstream.Roots
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return errors.New("BASTION_DB_TLS_CERT_FILE, BASTION_DB_TLS_KEY_FILE: cannot load the certificate and its key")
	}
	clientTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	httpClient := mtls.HTTPClient(src, mtls.ControlPlane, 15*time.Second)
	// The installation's loss limit, heard with the heartbeat answers of
	// any listener (ADR-0047).
	heard := &losslimit.Heard{}
	// One database gateway serves in Community; in Enterprise, the
	// license says how many (ADR-0114, ADR-0143).
	// At shutdown, no new connection; open sessions go on until they end
	// or BASTION_SHUTDOWN_TIMEOUT (ADR-0059).
	gate := drain.New()
	if err := keepLease(a, &dbcore.HTTPControlPlane{Base: internal, Client: httpClient}, gate); err != nil {
		return err
	}
	a.OnDrain(func(ctx context.Context) { gate.Run(ctx, a.Logger) })
	// Connections before sign-in are limited per source, as on the SSH
	// gateway (external test of 2026-12-10, C4), with more room: a client
	// may open a few connections at once. Each protocol server clears its
	// sign-in deadline once the client has signed in, which ends the
	// count. Kubernetes (HTTP, long-lived watches) is left out.
	signingIn := &preauth.Limiter{PerSource: 32, Burst: 64}
	// A load balancer in front of the hosts (ADR-0147) sends the client's
	// address in a PROXY header; only these addresses may.
	proxyFrom, err := proxyproto.ParseFrom(a.Config.String("PROXY_PROTOCOL_FROM", ""))
	if err != nil {
		return fmt.Errorf("BASTION_PROXY_PROTOCOL_FROM: %w", err)
	}
	listen := func(name, addr, serverTLS string, serve func(context.Context, net.Listener) error) error {
		var lc net.ListenConfig
		open := func() (net.Listener, error) {
			ln, err := lc.Listen(context.Background(), "tcp", addr)
			if err != nil {
				return nil, err
			}
			return proxyproto.Listener(ln, proxyFrom, 5*time.Second, func(remote string, err error) {
				a.Logger.Warn("connection closed: no PROXY header from a load balancer", "listener", name, "remote", remote, "error", err.Error())
			}), nil
		}
		ln, err := open()
		if err != nil {
			return err
		}
		a.Logger.Info(name+" listener", "addr", ln.Addr().String(), "server_tls", serverTLS)
		// A gateway that stepped down and serves again opens its
		// listeners again (ADR-0149).
		a.Go(func(ctx context.Context) {
			if err := gate.Serve(ctx, ln, open, func(ctx context.Context, ln net.Listener) error {
				limited := gate.Listener(ln)
				if name != "kubernetes" {
					limited = preauth.Listener(limited, signingIn, a.Logger, name, true)
				}
				return serve(ctx, limited)
			}); err != nil {
				a.Logger.Error(name+" listener stopped", "error", err.Error())
			}
		})
		return nil
	}
	// The SQL workbench reaches each protocol server over an in-memory
	// listener served beside its TCP one.
	pipes := map[string]*workbench.Pipe{}
	// Each protocol served rotates its accounts' passwords too, through the
	// same link to its servers (ADR-0139).
	engines := map[string]dbcore.RotationEngine{}
	serve := func(name, addr, serverTLS string, run func(context.Context, net.Listener) error) error {
		if err := listen(name, addr, serverTLS, run); err != nil {
			return err
		}
		if l.web == "" || (name != workbench.PostgreSQL && name != workbench.MySQL && name != workbench.SQLServer) {
			return nil
		}
		pipe := workbench.NewPipe()
		pipes[name] = pipe
		a.Go(func(ctx context.Context) {
			if err := run(ctx, pipe); err != nil {
				a.Logger.Error(name+" workbench listener stopped", "error", err.Error())
			}
		})
		return nil
	}
	if l.postgres != "" {
		srv := &pg.Server{
			CP:                    &dbcore.HTTPControlPlane{Base: internal, Client: httpClient, Protocol: "postgresql", LossLimits: heard},
			Vault:                 bao,
			TLS:                   clientTLS,
			Log:                   a.Logger,
			ControlPlaneLossLimit: lossLimit,
			Upstream:              upstream,
			ParamValues:           paramValues,
		}
		if err := serve("postgresql", l.postgres, upstream.Mode, srv.Serve); err != nil {
			return err
		}
		engines["postgresql"] = srv.Rotation()
	}
	if l.mysql != "" {
		srv := &mysql.Server{
			CP:                    &dbcore.HTTPControlPlane{Base: internal, Client: httpClient, Protocol: "mysql", LossLimits: heard},
			Vault:                 bao,
			TLS:                   clientTLS,
			Log:                   a.Logger,
			ControlPlaneLossLimit: lossLimit,
			Upstream:              upstream,
			ParamValues:           paramValues,
		}
		if err := serve("mysql", l.mysql, upstream.Mode, srv.Serve); err != nil {
			return err
		}
		engines["mysql"] = srv.Rotation()
	}
	if l.redis != "" {
		srv := &redis.Server{
			CP:                    &dbcore.HTTPControlPlane{Base: internal, Client: httpClient, Protocol: "redis", LossLimits: heard},
			Vault:                 bao,
			TLS:                   clientTLS,
			Log:                   a.Logger,
			ControlPlaneLossLimit: lossLimit,
			Upstream:              redisUpstream,
		}
		if err := listen("redis", l.redis, redisUpstream.Mode, srv.Serve); err != nil {
			return err
		}
	}
	if l.mongodb != "" {
		srv := &mongo.Server{
			CP:                    &dbcore.HTTPControlPlane{Base: internal, Client: httpClient, Protocol: "mongodb", LossLimits: heard},
			Vault:                 bao,
			TLS:                   clientTLS,
			Log:                   a.Logger,
			ControlPlaneLossLimit: lossLimit,
			Upstream:              mongoUpstream,
		}
		if err := listen("mongodb", l.mongodb, mongoUpstream.Mode, srv.Serve); err != nil {
			return err
		}
		engines["mongodb"] = srv.Rotation()
	}
	var wb *workbench.Server
	var wbListener net.Listener
	if l.web != "" {
		var lc net.ListenConfig
		ln, err := lc.Listen(context.Background(), "tcp", l.web)
		if err != nil {
			return err
		}
		wbListener = ln
		a.Logger.Info("sql workbench listener", "addr", ln.Addr().String())
		// Exports (ADR-0093): the most megabytes of one; 0, none.
		exportMB := a.Config.Int("DB_EXPORT_MAX_MB", workbench.DefaultExportMax>>20)
		if exportMB < 0 || exportMB > 16384 {
			a.Config.Fail("BASTION_DB_EXPORT_MAX_MB: between 0 and 16384")
		}
		exportMax := int64(exportMB) << 20
		if exportMB == 0 {
			exportMax = -1
		}
		wb = &workbench.Server{Pipes: pipes, Log: a.Logger, Gate: gate, Limits: workbench.DefaultLimits,
			CP:        &dbcore.HTTPControlPlane{Base: internal, Client: httpClient, LossLimits: heard},
			ExportMax: exportMax}
	}
	// SQL Server and Oracle Database are the Enterprise build's (ADR-0111):
	// their listeners, and Oracle in the workbench.
	if x.Setup != nil {
		cp := func(protocol string) *dbcore.HTTPControlPlane {
			return &dbcore.HTTPControlPlane{Base: internal, Client: httpClient, Protocol: protocol, LossLimits: heard}
		}
		if err := x.Setup(ext.Host{App: a, SQLServer: l.sqlserver, Oracle: l.oracle, Serve: serve, ControlPlane: cp, Vault: bao,
			TLS: clientTLS, Log: a.Logger, ControlPlaneLossLimit: lossLimit, Upstream: upstream, ParamValues: paramValues,
			Workbench: wb, Rotation: func(protocol string, e dbcore.RotationEngine) { engines[protocol] = e }}); err != nil {
			return err
		}
	}
	if rotationWorkers > 0 && len(engines) > 0 {
		w := &rotation.Worker{CP: &dbcore.HTTPControlPlane{Base: internal, Client: httpClient}, Vault: bao, Engines: engines, Log: a.Logger}
		a.Logger.Info("database rotations", "protocols", w.Protocols(), "workers", rotationWorkers)
		a.Go(func(ctx context.Context) { w.Run(ctx, rotationWorkers) })
	}
	if wb != nil {
		a.Go(func(ctx context.Context) {
			// SQL workbenches are counted by the gate, not their listener.
			reopen := func() (net.Listener, error) {
				var lc net.ListenConfig
				return lc.Listen(context.Background(), "tcp", l.web)
			}
			if err := gate.Serve(ctx, wbListener, reopen, func(ctx context.Context, ln net.Listener) error {
				return wb.Serve(ctx, ln, l.origins)
			}); err != nil {
				a.Logger.Error("sql workbench listener stopped", "error", err.Error())
			}
		})
	}
	if l.kubernetes != "" {
		// API servers are always verified, against the authority of the
		// account or the system's roots (ADR-0072).
		cp := &dbcore.HTTPControlPlane{Base: internal, Client: httpClient, Protocol: "kubernetes", LossLimits: heard}
		srv := &kube.Server{
			CP:                    cp,
			Vault:                 bao,
			TLS:                   clientTLS,
			Log:                   a.Logger,
			ControlPlaneLossLimit: lossLimit,
		}
		rec, err := streamRecorder(a, bao, cp)
		if err != nil {
			return err
		}
		if rec != nil {
			srv.Recorder = rec
		}
		if err := listen("kubernetes", l.kubernetes, dbcore.UpstreamVerifyFull, srv.Serve); err != nil {
			return err
		}
	}
	return nil
}

// streamRecorder records the streams of Kubernetes exec and attach
// (ADR-0084) in object storage, as the SSH gateway records its sessions;
// nil without a bucket (BASTION_SESSION_RECORDING=required refuses to
// start then).
func streamRecorder(a *app.App, bao *openbao.Client, cp *dbcore.HTTPControlPlane) (kube.Recorder, error) {
	objects, err := objectstore.Setup(a)
	if err != nil {
		return nil, err
	}
	switch mode := a.Config.String("SESSION_RECORDING", "auto"); mode {
	case "auto":
	case "required":
		if objects == nil {
			a.Config.Fail("BASTION_SESSION_RECORDING=required: object storage (BASTION_S3_BUCKET) is not configured")
		}
	default:
		a.Config.Fail("BASTION_SESSION_RECORDING: auto or required")
	}
	if objects == nil {
		a.Logger.Warn("kubernetes stream recording disabled: no object storage configured (BASTION_S3_BUCKET); exec and attach run unrecorded, their command recorded")
		return nil, nil
	}
	dir := a.Config.String("RECORDING_DIR", "")
	uploadPatience := a.Config.Duration("RECORDING_UPLOAD_PATIENCE", sessionrec.DefaultUploadPatience)
	if dir != "" {
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			return nil, errors.New("BASTION_RECORDING_DIR: not a directory")
		}
	}
	// The bucket an administrator chose in the console, or this one
	// (ADR-0166).
	where := &recstorage.Resolver{Own: objects, Ask: cp.RecordingStorage, Log: a.Logger}
	a.Go(where.Watch)
	rec := &sessionrec.Recorder{Keys: bao, Objects: objects, Storages: where, CP: cp, Dir: dir, Log: a.Logger, UploadPatience: uploadPatience,
		Transient: dbcore.Transient, Held: func(err error) bool { return dbcore.Code(err) == "CONNECTION_STATE" }}
	// What a previous run left unsettled in BASTION_RECORDING_DIR
	// (ADR-0052), before any new stream writes there.
	rec.Resume()
	a.Logger.Info("kubernetes stream recording enabled")
	return streams{rec}, nil
}

// streams adapts a sessionrec.Recorder to kube.Recorder.
type streams struct{ r *sessionrec.Recorder }

func (s streams) Begin(ctx context.Context, org, connection string, channel int, kind string) (kube.StreamRecording, error) {
	c, err := s.r.Begin(ctx, org, connection, channel, kind)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// keepLease takes the gateway's instance lease and keeps it while it
// serves (ADR-0114, ADR-0143): a second gateway waits for the first one's
// to expire, then fails, or waits on standby, its health served
// meanwhile; one that loses its lease steps down: no new connection, the
// open ones go on until they end.
func keepLease(a *app.App, cp *dbcore.HTTPControlPlane, gate *drain.Gate) error {
	node := a.Config.String("NODE", "")
	if node != "" && !lease.ValidNode(node) {
		return errors.New("BASTION_NODE: 1 to 63 lowercase letters, digits, '-' and '.'")
	}
	host, _ := os.Hostname()
	var b [6]byte
	_, _ = rand.Read(b[:])
	holder := lease.Holder(node, host+"/"+hex.EncodeToString(b[:]))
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
