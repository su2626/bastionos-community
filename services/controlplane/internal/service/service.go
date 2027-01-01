// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package service wires the control plane: its HTTP routes, readiness
// checks, background jobs, the internal API of the gateways and premium
// modules, and the extension points of the Enterprise build.
package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/lease"
	"github.com/su2626/bastionos/libs/go/platform/mtls"
	"github.com/su2626/bastionos/libs/go/platform/objectstore"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/libs/go/platform/targetguard"
	"github.com/su2626/bastionos/libs/go/platform/version"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/api"
	"github.com/su2626/bastionos/services/controlplane/internal/apitoken"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/clippolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/commandpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/directory"
	"github.com/su2626/bastionos/services/controlplane/internal/ext"
	"github.com/su2626/bastionos/services/controlplane/internal/gatewayapi"
	"github.com/su2626/bastionos/services/controlplane/internal/hypervisor"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/leases"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	"github.com/su2626/bastionos/services/controlplane/internal/mailnotify"
	"github.com/su2626/bastionos/services/controlplane/internal/maskpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/moduleapi"
	"github.com/su2626/bastionos/services/controlplane/internal/modules"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/radius"
	"github.com/su2626/bastionos/services/controlplane/internal/recstore"
	"github.com/su2626/bastionos/services/controlplane/internal/signin"
	"github.com/su2626/bastionos/services/controlplane/internal/sshkey"
	"github.com/su2626/bastionos/services/controlplane/internal/sso"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
	"github.com/su2626/bastionos/services/controlplane/internal/timesync"
	"github.com/su2626/bastionos/services/controlplane/internal/updates"
	"github.com/su2626/bastionos/services/controlplane/internal/usagereport"
	"github.com/su2626/bastionos/services/controlplane/internal/vault"
)

// ensureRecordingKey creates the derived Transit key of recordings
// (gateways cannot), retrying in the background until OpenBao answers. The
// "recording-key" readiness check fails until then; it is a degraded check
// (ADR-0048), so a control plane started during an OpenBao outage still
// serves what does not need recordings. A key that exists but
// is not derived is a configuration error that retrying cannot fix: it is
// logged, and replays and recordings fail until an operator replaces it.
func ensureRecordingKey(a *app.App, keys *vault.RecordingKeys) {
	var ready atomic.Bool
	a.Health.RegisterDegraded("recording-key", func(context.Context) error {
		if !ready.Load() {
			return errors.New("not created yet")
		}
		return nil
	})
	a.Go(func(ctx context.Context) {
		for {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := keys.EnsureKey(cctx)
			cancel()
			if err == nil {
				ready.Store(true)
				return
			}
			if errors.Is(err, vault.ErrKeyNotDerived) {
				a.Logger.Error("recordings disabled", "error", err.Error())
				return
			}
			a.Logger.Warn("recording key not ready", "error", err.Error())
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	})
}

// entitlements reads the license for the module API.
type entitlements struct{ store *licensing.Store }

func (e entitlements) Entitled(ctx context.Context, module string) (bool, error) {
	st, err := e.store.State(ctx)
	if err != nil {
		return false, err
	}
	return st.Entitled(module), nil
}

// licenseSummary is what Operations & HA reads of the license (ADR-0080).
func licenseSummary(l *licensing.Store) moduleapi.LicenseState {
	return func(ctx context.Context) (moduleapi.LicenseSummary, error) {
		st, err := l.State(ctx)
		if err != nil {
			return moduleapi.LicenseSummary{}, err
		}
		out := moduleapi.LicenseSummary{Status: st.Status, Edition: string(st.Edition), SeatsUsed: st.Seats.Used, SeatsTotal: st.Seats.Entitled, Limited: st.Limited}
		if st.License != nil {
			na, gu := st.License.NotAfter, st.License.GraceUntil
			out.NotAfter, out.GraceUntil = &na, &gu
		}
		return out, nil
	}
}

// purgeGrantsEvery purges ended module grants at start and then hourly.
func purgeGrantsEvery(ctx context.Context, grants *access.Store, recorder *tasks.Recorder, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		started := time.Now()
		n, err := grants.PurgeEndedGrants(ctx, started.Add(-access.GrantPurgeAfter))
		recorder.Done(ctx, tasks.ModuleGrants, started, n, err)
		if err != nil && ctx.Err() == nil {
			log.WarnContext(ctx, "module grants not purged", "error", err.Error())
		} else if n > 0 {
			log.InfoContext(ctx, "ended module grants purged", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Name is the service name used in logs, metrics and /version.
const Name = "controlplane"

// Setup registers routes and readiness checks.
//
// Configuration:
//   - BASTION_DEPENDENCIES: comma-separated name=host:port TCP reachability checks
//     (e.g. postgres=postgres:5432,valkey=valkey:6379,nats=nats:4222).
//   - BASTION_OPENBAO_*: bundled or customer-managed OpenBao (see package
//     openbao, ADR-0007 and ADR-0018): sys/health readiness check, and with
//     a machine identity, login + preflight at startup (refuses to start on
//     missing capabilities) and token renewal.
//   - BASTION_INTERNAL_TLS_*: internal mTLS (package mtls); when set, an
//     internal listener on BASTION_INTERNAL_ADDR (default :8443) accepts only
//     the SSH and database gateways (EP-PLAT-04) and the premium modules
//     (ADR-0075). It serves the gateway API
//     (package gatewayapi): user sign-in for SSH, connection decisions with
//     wrapped credentials, connection history (EP-SSH-01).
//   - BASTION_MODULE_URLS: premium modules, id=https://host:port, comma
//     separated (ADR-0075), such as
//     access-workflow=https://access-workflow:8443. Needs the internal mTLS
//     certificates; each module is accepted only with its own identity.
//   - BASTION_DATABASE_*: PostgreSQL (see package store); adds a "database"
//     readiness check that also fails while migrations are pending, and
//     enables login and sessions (package auth).
//   - BASTION_SESSION_IDLE_TIMEOUT, BASTION_SESSION_MAX_LIFETIME: session
//     lifetimes (default 30m and 12h).
//   - BASTION_MFA_REQUIRE_ADMINS (default true): holders of an
//     administrative role must enrol a TOTP (ADR-0022).
//   - BASTION_MFA_REQUIRE_USERS (default true): every user must enrol one
//     (ADR-0089), except after an identity provider that checks the
//     second factor itself (MFA "provider").
//   - BASTION_MFA_REQUIRE_ADMIN_KEYS (default false): they must also sign
//     in to the console with a security key (ADR-0062); needs
//     BASTION_PUBLIC_URL.
//   - BASTION_MFA_SEAL (local or openbao, default local) and
//     BASTION_MFA_SEED_KEY_FILE (64 hexadecimal characters): what encrypts
//     TOTP seeds. With local, the key file is required while
//     administrators must enrol; without it, nobody can enrol.
//   - BASTION_AUDIT_CHECKPOINT_EVERY (default 1m, 10s to 1h): how often
//     the head of each audit chain is signed with OpenBao's Transit key
//     audit-checkpoints (ADR-0054); nothing is signed without OpenBao.
//   - BASTION_S3_*: object storage of session recordings (package
//     objectstore, ADR-0010, ADR-0023); with OpenBao, recordings can be
//     replayed. An "s3" readiness check follows the bucket.
//   - BASTION_TRUSTED_PROXIES: comma-separated CIDRs, addresses or host
//     names of reverse proxies allowed to set X-Forwarded-For (client
//     address for rate limiting, sign-in rules and logs). A name stands
//     for the addresses it resolves to, looked up again every 10 seconds
//     (the console's container in Compose). Empty: the connection's peer
//     address is used.
//   - BASTION_SSH_PUBLIC_HOST and BASTION_SSH_PUBLIC_PORT (default 22):
//     where native SSH clients reach the SSH gateway, shown in the console's
//     command; an empty host is the console's own host name.
//   - BASTION_RDP_PUBLIC_PORT (default 3389): where native RDP clients
//     reach the SSH gateway's RDP listener, on BASTION_SSH_PUBLIC_HOST, put
//     in the .rdp files of the console (ADR-0109).
//   - BASTION_DB_PUBLIC_HOST and BASTION_DB_PUBLIC_PORT (default 15432):
//     where database clients reach the database gateway (ADR-0032), shown
//     with connection tokens; an empty host is the console's own host name.
//     BASTION_DB_PUBLIC_MYSQL_PORT (default 13306) is the port of MySQL and
//     MariaDB clients (ADR-0033), BASTION_DB_PUBLIC_REDIS_PORT (default
//     16379) the port of Redis and Valkey clients (ADR-0060),
//     BASTION_DB_PUBLIC_MONGODB_PORT (default 17017) the port of MongoDB
//     clients (ADR-0064), BASTION_DB_PUBLIC_SQLSERVER_PORT (default 11433)
//     the port of SQL Server clients (ADR-0065),
//     BASTION_DB_PUBLIC_KUBERNETES_PORT (default 16443) the port of kubectl
//     (ADR-0072). BASTION_DB_PUBLIC_CA_FILE: the PEM certificates of the
//     authority of the gateway's certificate, put in kubeconfigs; unset,
//     kubectl trusts the system's roots.
//   - BASTION_PUBLIC_URL: the address users reach the console at (https://,
//     or http:// on a loopback address); single sign-on needs it for its
//     redirect URI (ADR-0031). Empty: single sign-on is off.
//   - BASTION_DIRECTORY_HOSTS: name=address entries, separated by commas,
//     for the LDAP or Active Directory servers that DNS does not know here.
//     Their certificates are still checked against their names (ADR-0029).
//   - BASTION_SMTP_CA_FILE: PEM certificates added to the system's roots to
//     check the SMTP relay's certificate, for a relay signed by a private
//     authority (ADR-0157). The relay itself is set in the console.
//   - BASTION_SSO_CA_FILE: PEM certificates added to the system's roots to
//     check the OpenID Connect providers' certificates, for a provider
//     signed by a private authority (ADR-0031). Read by the Enterprise
//     build.
//   - BASTION_SSO_ALLOW_HTTP_ISSUERS (default false): accept http://
//     identity providers beyond loopback. Demonstration only.
//   - BASTION_UPDATE_CHECK (default true): twice a day, the control plane
//     reads BASTION_LATEST of the public installer (BASTION_LATEST_URL,
//     https://, default updates.DefaultURL) to tell administrators a newer
//     one is out (ADR-0107). false: no outbound call at all.
//   - BASTION_USAGE_REPORT (default: BASTION_UPDATE_CHECK): with an
//     Enterprise license, the license and three counts sent once a day to
//     BASTION_CONTROL_CENTER_URL (https://, default
//     usagereport.DefaultControlCenter) (ADR-0133). A connected license
//     needs it: without a signed answer for 14 days, the Enterprise
//     functions close (ADR-0162). An isolated license sends nothing,
//     whatever the setting.
//   - BASTION_OUTBOUND_PROXY (http:// or https://, credentials allowed) and
//     BASTION_OUTBOUND_CA_FILE (PEM, added to the system's roots, for a
//     proxy that inspects TLS): how the two calls above and the download of
//     the Enterprise archive leave a network without direct Internet
//     access. No other call uses them. Unset: HTTPS_PROXY and NO_PROXY.
//   - BASTION_CONNECTION_LOST_AFTER (default 16m, 0 turns it off): an open
//     connection no gateway has reported for that long is ended as
//     gateway_lost (ADR-0039). Keep it above the gateways' control-plane
//     loss limit (BASTION_SSH_CONTROLPLANE_LOSS_LIMIT,
//     BASTION_DB_CONTROLPLANE_LOSS_LIMIT, 15m by default).
func Setup(a *app.App) error { return SetupWith(ext.Extensions{})(a) }

// SetupWith is Setup for a build that adds extensions to the core
// (ADR-0098): the Enterprise build's main calls it with its own.
func SetupWith(x ext.Extensions) func(*app.App) error {
	return func(a *app.App) error { return setup(a, x) }
}

func setup(a *app.App, x ext.Extensions) error {
	a.RegisterTCPDependencies("DEPENDENCIES")
	a.Logger.Info("build", "edition_build", x.Name())
	if license.DevRootTrusted {
		a.Logger.Warn("development build: licenses signed with the publicly known development root are accepted; never run this image in production")
	}
	srv := &api.Server{Service: Name, Version: version.Get(Name).Version}
	// The hypervisors an administrator reads to import their machines
	// (ADR-0121) are reached through the target guard (ADR-0119): never
	// the loopback, link-local, multicast or unspecified addresses, nor
	// the services of the stack the control plane is configured with
	// (BASTION_DATABASE_URL, BASTION_OPENBAO_ADDR, BASTION_NATS_URL,
	// BASTION_VALKEY_URL, BASTION_S3_ENDPOINT, BASTION_DEPENDENCIES) and
	// BASTION_TARGET_DENY.
	guard := targetguard.Setup(a.Config, a.Logger)
	srv.Hypervisors = &hypervisor.Reader{Dial: guard.DialContext}
	var proxyHosts []string
	for _, c := range a.Config.List("TRUSTED_PROXIES") {
		if p, err := netip.ParsePrefix(c); err == nil {
			srv.TrustedProxies = append(srv.TrustedProxies, p.Masked())
		} else if ip, err := netip.ParseAddr(c); err == nil {
			srv.TrustedProxies = append(srv.TrustedProxies, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
		} else if api.ValidProxyHost(c) {
			proxyHosts = append(proxyHosts, c)
		} else {
			a.Config.Fail("BASTION_TRUSTED_PROXIES: %q is not a CIDR, an address or a host name", c)
		}
	}
	if len(proxyHosts) > 0 {
		srv.TrustedProxyHosts = &api.ProxyHosts{Names: proxyHosts}
	}
	srv.SSHPublicHost = a.Config.String("SSH_PUBLIC_HOST", "")
	if srv.SSHPublicPort = a.Config.Int("SSH_PUBLIC_PORT", 22); srv.SSHPublicPort < 1 || srv.SSHPublicPort > 65535 {
		a.Config.Fail("BASTION_SSH_PUBLIC_PORT: %d is not a port", srv.SSHPublicPort)
	}
	if srv.RDPPublicPort = a.Config.Int("RDP_PUBLIC_PORT", 3389); srv.RDPPublicPort < 1 || srv.RDPPublicPort > 65535 {
		a.Config.Fail("BASTION_RDP_PUBLIC_PORT: %d is not a port", srv.RDPPublicPort)
	}
	srv.DBPublicHost = a.Config.String("DB_PUBLIC_HOST", "")
	if srv.DBPublicPort = a.Config.Int("DB_PUBLIC_PORT", 15432); srv.DBPublicPort < 1 || srv.DBPublicPort > 65535 {
		a.Config.Fail("BASTION_DB_PUBLIC_PORT: %d is not a port", srv.DBPublicPort)
	}
	if srv.DBPublicMySQLPort = a.Config.Int("DB_PUBLIC_MYSQL_PORT", 13306); srv.DBPublicMySQLPort < 1 || srv.DBPublicMySQLPort > 65535 {
		a.Config.Fail("BASTION_DB_PUBLIC_MYSQL_PORT: %d is not a port", srv.DBPublicMySQLPort)
	}
	if srv.DBPublicRedisPort = a.Config.Int("DB_PUBLIC_REDIS_PORT", 16379); srv.DBPublicRedisPort < 1 || srv.DBPublicRedisPort > 65535 {
		a.Config.Fail("BASTION_DB_PUBLIC_REDIS_PORT: %d is not a port", srv.DBPublicRedisPort)
	}
	if srv.DBPublicMongoDBPort = a.Config.Int("DB_PUBLIC_MONGODB_PORT", 17017); srv.DBPublicMongoDBPort < 1 || srv.DBPublicMongoDBPort > 65535 {
		a.Config.Fail("BASTION_DB_PUBLIC_MONGODB_PORT: %d is not a port", srv.DBPublicMongoDBPort)
	}
	if srv.DBPublicSQLServerPort = a.Config.Int("DB_PUBLIC_SQLSERVER_PORT", 11433); srv.DBPublicSQLServerPort < 1 || srv.DBPublicSQLServerPort > 65535 {
		a.Config.Fail("BASTION_DB_PUBLIC_SQLSERVER_PORT: %d is not a port", srv.DBPublicSQLServerPort)
	}
	if srv.DBPublicOraclePort = a.Config.Int("DB_PUBLIC_ORACLE_PORT", 12484); srv.DBPublicOraclePort < 1 || srv.DBPublicOraclePort > 65535 {
		a.Config.Fail("BASTION_DB_PUBLIC_ORACLE_PORT: %d is not a port", srv.DBPublicOraclePort)
	}
	if srv.DBPublicKubernetesPort = a.Config.Int("DB_PUBLIC_KUBERNETES_PORT", 16443); srv.DBPublicKubernetesPort < 1 || srv.DBPublicKubernetesPort > 65535 {
		a.Config.Fail("BASTION_DB_PUBLIC_KUBERNETES_PORT: %d is not a port", srv.DBPublicKubernetesPort)
	}
	if f := a.Config.String("DB_PUBLIC_CA_FILE", ""); f != "" {
		b, err := os.ReadFile(f) // #nosec G304 -- a path the operator sets
		if err != nil || !pemCertificates(b) {
			a.Config.Fail("BASTION_DB_PUBLIC_CA_FILE: %q is not a readable file of PEM certificates", f)
		} else {
			srv.DBPublicCA = string(b)
		}
	}
	if !publicHost(srv.DBPublicHost) {
		a.Config.Fail("BASTION_DB_PUBLIC_HOST: %q is not a host name or address", srv.DBPublicHost)
	}
	if !publicHost(srv.SSHPublicHost) {
		a.Config.Fail("BASTION_SSH_PUBLIC_HOST: %q is not a host name or address", srv.SSHPublicHost)
	}
	publicURL := strings.TrimRight(a.Config.String("PUBLIC_URL", ""), "/")
	if publicURL != "" && !sso.CheckIssuer(publicURL, false) {
		a.Config.Fail("BASTION_PUBLIC_URL: %q must be an https:// address (http:// only on loopback)", publicURL)
	}
	// A newer release, for the administrators (ADR-0107): read by the
	// control plane in the background; off without Internet access.
	vendor := outboundTransport(a.Config)
	updateURL := a.Config.String("LATEST_URL", updates.DefaultURL)
	if err := updates.CheckURL(updateURL); err != nil {
		a.Config.Fail("BASTION_LATEST_URL: %s", err.Error())
	}
	srv.Updates = updates.New(srv.Version, updateURL, a.Config.Bool("UPDATE_CHECK", true))
	srv.Updates.Client.Transport = vendor
	srv.Updates.Log = a.Logger
	a.Go(srv.Updates.Run)
	// The usage report of an Enterprise installation (ADR-0133): once a
	// day to the Control Center; off with the update check when the
	// installation has no Internet access, unless set on its own.
	controlCenter := a.Config.String("CONTROL_CENTER_URL", usagereport.DefaultControlCenter)
	if err := usagereport.CheckURL(controlCenter); err != nil {
		a.Config.Fail("BASTION_CONTROL_CENTER_URL: %s", err.Error())
	}
	usageEnabled := a.Config.Bool("USAGE_REPORT", a.Config.Bool("UPDATE_CHECK", true))
	usage := usagereport.New(controlCenter, usageEnabled, func(ctx context.Context) (*usagereport.Report, error) {
		if srv.License == nil {
			return nil, nil
		}
		return srv.License.DailyReport(ctx, srv.Version)
	})
	usage.Record = func(ctx context.Context, rep *usagereport.Report, a usagereport.Answer) error {
		return srv.License.RecordContact(ctx, rep, a)
	}
	usage.Due = func(ctx context.Context) string {
		if srv.License == nil {
			return ""
		}
		return srv.License.FirstContactDue(ctx)
	}
	usage.Client.Transport = vendor
	srv.LicenseImported, srv.DailyContactOff = usage.Wake, !usage.Enabled()
	usage.Log = a.Logger
	authCfg := auth.LoadConfig(a.Config)
	var db *store.DB
	var svc *auth.Service
	var az *authz.Service
	if cfg := store.LoadConfig(a.Config); cfg != nil && a.Config.Err() == nil {
		var err error
		if db, err = store.Open(context.Background(), cfg); err != nil {
			return err
		}
		if svc, err = auth.New(context.Background(), db, authCfg, a.Logger); err != nil {
			return err
		}
		dir := iam.New(db)
		srv.Auth, srv.Directory, srv.IAM = svc, dir, dir
		srv.APITokens = apitoken.New(db)
		srv.SSHKeys = sshkey.New(db)
		az = authz.New(db)
		srv.Authz, srv.Idempotency, srv.Audit = az, idempotency.New(db), audit.NewStore(db)
		srv.Inventory = inventory.New(db)
		srv.License = licensing.New(db)
		srv.Inventory.Admit = srv.License.AdmitAsset
		srv.Features = srv.License
		srv.Panic = panicmode.New(db)
		// Background tasks record their passes for the console (ADR-0128).
		recorder := tasks.New(db, a.Logger)
		srv.Tasks = recorder
		srv.Updates.Tasks = recorder
		usage.Tasks = recorder
		a.Go(usage.Run)
		srv.Access = access.New(db)
		srv.Access.Tasks = recorder
		// Access policies that end within a week are announced once
		// (ADR-0127).
		policies := srv.Access
		a.Go(func(ctx context.Context) { policies.AnnounceEndingEvery(ctx, a.Logger.WarnContext) })
		// Sign-in rules (ADR-0137); BASTION_SIGN_IN_RULES=off ignores them,
		// should they lock everyone out.
		srv.SignIn = signin.New(db)
		srv.SignIn.Tasks = recorder
		switch a.Config.String("SIGN_IN_RULES", "on") {
		case "on":
		case "off":
			srv.SignIn.Off = true
			a.Logger.Warn("sign-in rules are ignored (BASTION_SIGN_IN_RULES=off): every sign-in is allowed")
		default:
			a.Config.Fail("BASTION_SIGN_IN_RULES: on or off")
		}
		svc.Rules = srv.SignIn
		signIn := srv.SignIn
		a.Go(func(ctx context.Context) { signIn.ExpireDueEvery(ctx, a.Logger.WarnContext) })
		a.Go(func(ctx context.Context) { signIn.BindGroups(ctx, a.Logger.WarnContext) })
		srv.CommandPolicies = commandpolicy.New(db)
		srv.MaskingPolicies = maskpolicy.New(db)
		srv.ClipboardPolicies = clippolicy.New(db)
		a.Health.Register("database", func(ctx context.Context) error {
			if err := db.Ping(ctx); err != nil {
				return errors.New("unreachable")
			}
			if err := db.RequireCurrent(ctx); err != nil {
				return err
			}
			return db.RequireExtensionCurrent(ctx, x.Migrations)
		})
	}
	var instances *leases.Policy
	// The gateways' calls, which a control plane stepping down serves on
	// for (ADR-0149).
	calls := &gatewayCalls{}
	if db != nil {
		// One control plane serves in Community; in Enterprise, the
		// license says how many (ADR-0114, ADR-0143).
		instances = &leases.Policy{Store: leases.New(db), Mode: leaseMode(x, srv.Features)}
		// "Test the failover" (ADR-0145): this instance gives its lease up
		// and steps down; a standby takes over. Each request is read once:
		// an instance that serves again (ADR-0149) does not hand over again.
		handover := make(chan struct{}, 1)
		srv.Handover = func() {
			select {
			case handover <- struct{}{}:
			default:
			}
		}
		srv.HABundled = a.Config.String("HA_BUNDLED", "") == "yes"
		var onStandby func(context.Context)
		if x.OnStandby != nil {
			onStandby = func(ctx context.Context) { x.OnStandby(ctx, a, db) }
		}
		if err := keepLease(a, instances, handover, onStandby, calls); err != nil {
			return err
		}
	}
	bao, err := openbao.Setup(a, Name)
	if err != nil {
		return err
	}
	var kv *vault.KV
	if bao != nil {
		kv = vault.New(bao)
		srv.Vault = kv
		// Sealing with the full freeze, unsealing from the panic page
		// (ADR-0047).
		srv.OpenBao = bao
	}
	var seal mfa.Sealer
	if db != nil {
		// TOTP seeds (ADR-0022, amended): sealed by a local key by default,
		// or by OpenBao Transit when chosen. Seeds sealed by the other one
		// still open while it is configured.
		var err error
		seal, err = mfaSealer(a, bao, authCfg.RequireAdminMFA || authCfg.RequireUserMFA)
		if err != nil {
			return err
		}
		if seal != nil {
			svc.Admin = az.HoldsAnyRole
		}
		srv.MFA = mfa.New(db, seal)
		// RADIUS as the second factor (ADR-0102): its shared secret is
		// sealed like the seeds.
		srv.RADIUS = radius.New(db, seal)
		// The hosts' clock (ADR-0156): applied by the bastionos command.
		srv.TimeSync = timesync.New(db)
		// E-mail notifications (ADR-0157): the relay's password is sealed
		// like the seeds; BASTION_SMTP_CA_FILE adds the authority of a
		// relay with a private certificate.
		srv.Mail = mailnotify.New(db, seal, targetguard.DialContext, publicURL)
		srv.Mail.Log = a.Logger.WarnContext
		if f := a.Config.String("SMTP_CA_FILE", ""); f != "" {
			pem, err := os.ReadFile(f) // #nosec G304 -- a path the operator sets
			if err != nil {
				return fmt.Errorf("BASTION_SMTP_CA_FILE: %w", err)
			}
			roots, err := mailnotify.RootsFrom(pem)
			if err != nil {
				return fmt.Errorf("BASTION_SMTP_CA_FILE: %w", err)
			}
			srv.Mail.SetRoots(roots)
		}
		a.Go(srv.Mail.Run)
		srv.MFA.SetRemote(srv.RADIUS)
		svc.RemoteFactor = srv.RADIUS.Active
		if a.Config.String("MFA_SEAL", "local") == "openbao" {
			// Sealed, OpenBao could not check a code: nobody could sign in
			// to unseal it or lift the freeze (ADR-0047).
			srv.OpenBaoSealRefusal = "Second factors are kept in OpenBao (BASTION_MFA_SEAL=openbao): sealing it would lock everyone out."
		}
		// Security keys and passkeys (ADR-0056) need the console's address.
		if publicURL != "" {
			if err := srv.MFA.SetWebAuthn(publicURL); err != nil {
				a.Logger.Warn("security keys are off", "error", err.Error())
			}
		}
		if authCfg.RequireAdminKeys && !srv.MFA.WebAuthnAvailable() {
			return errors.New("BASTION_MFA_REQUIRE_ADMIN_KEYS needs security keys: set BASTION_PUBLIC_URL to the console's address, with a host name (ADR-0062)")
		}
		// LDAP and Active Directory synchronization (EP-IAM-04, ADR-0029):
		// bind passwords in OpenBao; scheduled runs in the background.
		srv.Directories = directory.New(db)
		srv.Directories.Tasks = srv.Tasks
		if kv != nil {
			srv.Directories.Vault = kv
		}
		srv.Directories.Log = a.Logger.WarnContext
		if srv.Directories.Hosts, err = directory.ParseHosts(a.Config.List("DIRECTORY_HOSTS")); err != nil {
			a.Config.Fail("BASTION_DIRECTORY_HOSTS: %v", err)
		}
		a.Go(srv.Directories.Schedule)
		// Single sign-on (ADR-0031, ADR-0058) and SCIM provisioning
		// (ADR-0103) are the Enterprise build's (ADR-0098): its Setup sets
		// srv.SSO and srv.SCIM and mounts the SCIM endpoints.
		// Directory users prove their password to their directory
		// (ADR-0030); users of an identity provider have no local password
		// (ADR-0031).
		svc.External = ExternalPassword(srv.Directories, func() sso.Service { return srv.SSO }, srv.Features)
		// Those who sign in with an SSH key must still be in it, or have
		// used their identity provider lately (ADR-0161).
		svc.Present = KeyHolderPresent(srv.Directories, sshkey.New(db), func() sso.Service { return srv.SSO }, srv.Features)
		// Signed audit checkpoints (EP-AUD-04, ADR-0054): with OpenBao
		// only, the signing key stays there.
		every := a.Config.Duration("AUDIT_CHECKPOINT_EVERY", audit.DefaultCheckpointEvery)
		if every < 10*time.Second || every > time.Hour {
			a.Config.Fail("BASTION_AUDIT_CHECKPOINT_EVERY: between 10s and 1h")
		}
		srv.AuditCheckpointEvery = every
		if bao != nil {
			signer, anchors := vault.NewCheckpointSigner(bao), vault.NewCheckpointAnchors(bao)
			srv.AuditKeys, srv.AuditAnchors = signer, anchors
			cp := audit.NewCheckpointer(db, signer, anchors)
			cp.Every, cp.Log, cp.Tasks = every, a.Logger.WarnContext, srv.Tasks
			a.Go(cp.Run)
		}
		// The audit export to log platforms (ADR-0050) is the Enterprise
		// build's (ADR-0098): its Setup sets srv.AuditExport.
		// Connections through the gateways (EP-SSH-01, EP-SSH-05).
		srv.Connections = connect.New(db, srv.Inventory)
		srv.Connections.Tasks = srv.Tasks
		srv.Connections.Permissions = srv.Authz
		if kv != nil {
			srv.Connections.Vault = kv
			srv.Connections.Secrets = kv
			// Client certificates of database connections (ADR-0090).
			srv.Connections.Certificates = bao
			srv.DatabaseCAs = bao
			// SSH certificates of SSH connections (ADR-0120).
			srv.Connections.SSHCertificates = bao
			srv.SSHCAs = bao
			// Password rotations nobody reports (ADR-0070).
			a.Go(func(ctx context.Context) { srv.Connections.SweepRotationsEvery(ctx, a.Logger.WarnContext) })
		}
		// Connections whose gateway was lost (ADR-0039).
		lostAfter := a.Config.Duration("CONNECTION_LOST_AFTER", connect.DefaultLostAfter)
		if lostAfter < 0 || (lostAfter > 0 && lostAfter < 2*time.Minute) {
			a.Config.Fail("BASTION_CONNECTION_LOST_AFTER: 0 (never) or at least 2m")
		}
		// The wait follows the installation's loss limit when one is set
		// (ADR-0047).
		srv.Connections.GatewayLossLimit = srv.Panic.GatewayLossLimit
		a.Go(srv.KeepSealed)
		conns := srv.Connections
		a.Go(func(ctx context.Context) { conns.SweepLostEvery(ctx, lostAfter, a.Logger.WarnContext) })
		// Command reviews nobody decided (ADR-0076).
		a.Go(func(ctx context.Context) { conns.ExpireReviewsEvery(ctx, a.Logger.WarnContext) })
		a.Go(func(ctx context.Context) { conns.ExpireConnReviewsEvery(ctx, a.Logger.WarnContext) })
		// Session recordings (EP-SSH-04, ADR-0023): replay needs the bucket
		// and OpenBao.
		objects, err := objectstore.Setup(a)
		if err != nil {
			return err
		}
		// The history of the assets deleted with it (ADR-0164).
		if objects != nil {
			conns.Objects = objects
		}
		a.Go(func(ctx context.Context) { conns.EraseHistoryEvery(ctx, a.Logger) })
		// Without a bucket nothing is recorded: the key is not needed and
		// the control plane does not wait for it.
		if bao != nil && objects != nil {
			keys := vault.NewRecordingKeys(bao)
			ensureRecordingKey(a, keys)
			srv.Connections.Replayer = &connect.Replayer{Objects: objects, Keys: keys}
		}
		// The storage of recordings chosen in the console (ADR-0166): its
		// secret is sealed like the seeds.
		var recSeal recstore.Sealer
		if seal != nil {
			recSeal = seal
		}
		recs := recstore.New(db, recSeal, objects, targetguard.DialContext, a.Logger)
		recs.Ready = func() bool { return conns.Replayer != nil }
		srv.RecordingStorage, conns.Storages = recs, recs
		if objects != nil {
			a.Health.RegisterDegraded("recording-storage", recs.Check)
			a.Go(recs.Run)
			a.Go(func(ctx context.Context) { conns.PurgeRequestedEvery(ctx, a.Logger) })
		}
		// Search in recordings (ADR-0122): their text is indexed in the
		// database unless turned off.
		switch search := a.Config.String("RECORDING_SEARCH", "on"); search {
		case "on", "off":
			srv.Connections.RecordingSearch = search == "on"
		default:
			a.Config.Fail("BASTION_RECORDING_SEARCH: on or off")
		}
		a.Go(func(ctx context.Context) { conns.IndexTextEvery(ctx, a.Logger) })
	}
	if srv.Inventory != nil {
		srv.Inventory.Log = a.Logger
	}
	src, err := mtls.Setup(a)
	if err != nil {
		return err
	}
	// Premium modules (ADR-0075): reached over the internal mTLS network,
	// each accepted only with its own identity.
	moduleURLs, err := modules.ParseURLs(a.Config.String("MODULE_URLS", ""))
	if err != nil {
		a.Config.Fail("BASTION_MODULE_URLS: %s", err.Error())
	}
	if len(moduleURLs) > 0 {
		if src == nil {
			a.Config.Fail("BASTION_MODULE_URLS needs the internal mTLS certificates (BASTION_INTERNAL_TLS_*)")
		} else {
			srv.Modules = modules.New(moduleURLs, func(id string) *http.Client {
				return mtls.HTTPClient(src, modules.SPIFFEPath(id), 20*time.Second)
			})
		}
	}
	if src != nil {
		internal := http.NewServeMux()
		internal.HandleFunc("GET "+mtls.WhoAmIPath, mtls.WhoAmIHandler)
		if db != nil {
			// Gateways authenticate users and get connections here (EP-SSH-01).
			(&gatewayapi.Handler{Auth: svc, MFA: srv.MFA, Connect: srv.Connections, Authz: srv.Authz, Connectors: srv.Inventory,
				Relays: srv.Inventory, LossLimit: srv.Panic.GatewayLossLimit, Leases: gatewayLeases(instances), Log: a.Logger,
				SignIn: srv.SignIn, SSHKeys: srv.SSHKeys, Users: srv.IAM, Access: srv.Access, RecordingStorage: srv.RecordingStorage.Location}).Register(internal)
			// Premium modules grant access and read what their rules name
			// here (ADR-0075).
			(&moduleapi.Handler{DB: db, Access: srv.Access, License: entitlements{srv.License}, Log: a.Logger,
				Rotations: srv.Connections, Scans: srv.Connections, Authz: srv.Authz, Inventory: srv.Inventory, Panic: srv.Panic, Roles: srv.Authz,
				Version: srv.Version, Health: func(ctx context.Context) (string, map[string]string, bool) { return srv.Health(ctx) },
				LicenseState: licenseSummary(srv.License), Secrets: moduleSecrets(kv), PublicURL: publicURL,
				Recordings: srv.Connections, Scopes: srv.Authz}).Register(internal)
		}
		addr := a.Config.String("INTERNAL_ADDR", ":8443")
		if err := mtls.ServeInternal(a, src, addr, calls.wrap(internal), mtls.SSHGateway, mtls.DBGateway, mtls.Entry, mtls.Module); err != nil {
			return err
		}
	}
	if db != nil {
		// Ended module grants are purged a week after their end.
		grants, recorder := srv.Access, srv.Tasks
		a.Go(func(ctx context.Context) { purgeGrantsEvery(ctx, grants, recorder, a.Logger) })
	}
	srv.Health = func(ctx context.Context) (string, map[string]string, bool) {
		rep, ready := a.Health.Evaluate(ctx)
		return rep.Status, rep.Checks, ready
	}
	if x.Setup != nil {
		if err := x.Setup(ext.Host{App: a, Server: srv, DB: db, Mux: a.Mux, KV: kv, Seal: seal, PublicURL: publicURL}); err != nil {
			return fmt.Errorf("%s build: %w", x.Name(), err)
		}
	}
	if err := api.Mount(a.Mux, srv, a.Logger); err != nil {
		return err
	}
	// A request that came through an access relay reaches the API's closed
	// list and nothing else on the public mux, whoever registered it
	// (ADR-0043).
	mux := a.Mux
	a.Wrap = func(http.Handler) http.Handler { return api.GuardRelay(mux) }
	return nil
}

// keepLease takes the control plane's instance lease and keeps it while
// it serves (ADR-0114, ADR-0143): a second control plane waits for the
// first one's to expire, then fails, or waits on standby; one that loses
// its lease steps down.
//
// A control plane that steps down on a named machine (BASTION_NODE) serves
// on while the gateways of its machine still call it, for the sessions
// they hold until these end, and serves again as the active one if its
// lease comes back meanwhile (ADR-0149).
func keepLease(a *app.App, p *leases.Policy, handover <-chan struct{}, onStandby func(context.Context), calls *gatewayCalls) error {
	holder, err := holderName(a)
	if err != nil {
		return err
	}
	node := lease.NodeOf(holder)
	standby := a.ServeStandby
	if onStandby != nil {
		// The build's work while standing by, stopped at take-over.
		standby = func() func() {
			stop := a.ServeStandby()
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); onStandby(ctx) }()
			return func() { cancel(); <-done; stop() }
		}
	}
	k := lease.Keeper{Log: a.Logger, Standby: standby, Handover: handover,
		Take:    func(ctx context.Context) error { return p.Take(ctx, leases.KindControlPlane, holder) },
		Release: func(ctx context.Context) error { return p.Release(ctx, leases.KindControlPlane, holder) }}
	if err := k.Acquire(context.Background()); err != nil {
		return err
	}
	if node == "" {
		a.Go(func(ctx context.Context) {
			if err := k.Run(ctx); err != nil {
				a.StepDown(err)
			}
		})
		return nil
	}
	var stepping atomic.Bool
	a.OnDrain(func(ctx context.Context) {
		if !stepping.Load() {
			return // a shutdown: the gateways stop with the machine
		}
		a.Logger.Info("serving the gateways of this machine until their sessions end")
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for !calls.quiet(gatewayQuiet) {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
		a.Logger.Info("the gateways of this machine hold no session any more")
	})
	a.Go(func(ctx context.Context) {
		// The instance that took over holds the lease within its TTL.
		k.Keep(ctx, lease.TTL, func(err error) { stepping.Store(true); a.StepDown(err) },
			func() { stepping.Store(false); a.Resume() })
	})
	return nil
}

// gatewayQuiet is how long the gateways of a machine have not called its
// control plane, but for their leases, once they hold no session: they
// report each open connection every few seconds, and their site links
// every 30 s.
const gatewayQuiet = 45 * time.Second

// gatewayCalls is when a gateway last called the internal API, but for
// its lease (ADR-0149).
type gatewayCalls struct{ last atomic.Int64 }

func (g *gatewayCalls) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, gatewayapi.Prefix+"/") && r.URL.Path != gatewayapi.LeasePath {
			g.last.Store(time.Now().UnixNano())
		}
		h.ServeHTTP(w, r)
	})
}

// quiet reports whether no gateway called for d.
func (g *gatewayCalls) quiet(d time.Duration) bool {
	return time.Since(time.Unix(0, g.last.Load())) >= d
}

// leaseMode is how many instances of each service serve (ADR-0143): one
// in the Community build; in the Enterprise build, as its LeaseMode reads
// the license.
func leaseMode(x ext.Extensions, features api.FeatureGate) func(ctx context.Context) (leases.Mode, error) {
	if !x.Replicas || x.LeaseMode == nil || features == nil {
		return nil
	}
	return x.LeaseMode(features)
}

// holderName names this process as a lease holder: BASTION_NODE, the
// machine it runs on, when set (ADR-0143), then instanceName.
func holderName(a *app.App) (string, error) {
	node := a.Config.String("NODE", "")
	if node != "" && !lease.ValidNode(node) {
		return "", errors.New("BASTION_NODE: 1 to 63 lowercase letters, digits, '-' and '.'")
	}
	return lease.Holder(node, instanceName()), nil
}

// instanceName names this process among the instances of its service:
// its host name and a random suffix.
func instanceName() string {
	host, _ := os.Hostname()
	var b [6]byte
	_, _ = rand.Read(b[:])
	return host + "/" + hex.EncodeToString(b[:])
}

// gatewayLeases is nil, every gateway instance served, when p is: no
// database.
func gatewayLeases(p *leases.Policy) gatewayapi.Leases {
	if p == nil {
		return nil
	}
	return p
}

// publicHost reports whether h is empty or a DNS name or IP address the
// console can print in a shell command as it is: letters, digits, '.', '-',
// and ':' or brackets for IPv6.
func publicHost(h string) bool {
	if len(h) > 253 {
		return false
	}
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(".-:[]", r):
		default:
			return false
		}
	}
	return true
}

// ExternalPassword decides for users whose password is not local:
// directory users prove it to their directory (ADR-0030), users of an
// identity provider have none and are told to use single sign-on
// (ADR-0031).
func ExternalPassword(dirs *directory.Store, providers func() sso.Service, features api.FeatureGate) func(context.Context, uuid.UUID, string) (bool, error) {
	return func(ctx context.Context, user uuid.UUID, password string) (bool, error) {
		linked, err := dirs.Verify(ctx, user, password)
		if linked || err != nil {
			return linked, err
		}
		// While the license does not open single sign-on, a user of an
		// identity provider signs in with the local password an
		// administrator gave them (ADR-0098).
		if features != nil {
			if open, err := features.Opens(ctx, license.FeatureSSO); err != nil || !open {
				return false, err
			}
		}
		ps := providers()
		if ps == nil { // Community build: no identity provider
			return false, nil
		}
		owned, err := ps.Owns(ctx, user)
		if err != nil || !owned {
			return false, err
		}
		return true, &sso.Refusal{Reason: sso.RefusedUseSSO}
	}
}

// KeyHolderPresent decides for users who sign in with an SSH key and whose
// password is not local (ADR-0161): a directory is asked whether it still
// holds its user; an identity provider must be active, have signed its user
// in within sshkey.SSOWindow and, when it can be asked, still accept them.
// Like ExternalPassword, it
// leaves alone the users of a provider while single sign-on is closed.
func KeyHolderPresent(dirs *directory.Store, keys *sshkey.Service, providers func() sso.Service, features api.FeatureGate) func(context.Context, uuid.UUID) (bool, error) {
	return func(ctx context.Context, user uuid.UUID) (bool, error) {
		held, err := dirs.Present(ctx, user)
		if held || err != nil {
			return held, err
		}
		if features != nil {
			if open, err := features.Opens(ctx, license.FeatureSSO); err != nil || !open {
				return false, err
			}
		}
		if providers() == nil { // Community build: no identity provider
			return false, nil
		}
		linked, active, last, err := keys.SSOLogin(ctx, user)
		switch {
		case err != nil || !linked:
			return false, err
		case !active:
			return true, &sso.Refusal{Reason: sso.RefusedProviderDisabled}
		case time.Since(last) > sshkey.SSOWindow:
			return true, &sso.Refusal{Reason: sso.RefusedSSOTooOld}
		}
		return true, providers().Check(ctx, user)
	}
}

// pemCertificates reports whether b holds PEM certificates only.
func pemCertificates(b []byte) bool {
	n := 0
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if _, err := x509.ParseCertificate(blk.Bytes); blk.Type != "CERTIFICATE" || err != nil {
			return false
		}
		n++
	}
	return n > 0 && len(bytes.TrimSpace(b)) == 0
}

// moduleSecrets is kv for the module API, nil without OpenBao (not a nil
// *vault.KV in the interface).
func moduleSecrets(kv *vault.KV) moduleapi.ModuleSecrets {
	if kv == nil {
		return nil
	}
	return kv
}
