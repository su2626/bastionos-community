// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package api serves the public REST API /api/v1 from the generated
// contract (api/openapi/bastionos.v1.yaml, ADR-0017, EP-PLAT-03).
//
// Every request is validated against the contract before reaching a
// handler (parameters, bodies, formats, patterns, unknown fields): invalid
// input is answered with a VALIDATION_FAILED problem and never reaches
// business code. Before validation, the caller is authenticated: operations
// that are not public answer UNAUTHENTICATED without a valid session, and
// CSRF_FAILED for a state-changing request without the session's CSRF
// token (ADR-0019).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/legacy"
	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/apitoken"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/auditexport"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/branding"
	"github.com/su2626/bastionos/services/controlplane/internal/clippolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/commandpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/directory"
	"github.com/su2626/bastionos/services/controlplane/internal/ha"
	"github.com/su2626/bastionos/services/controlplane/internal/hypervisor"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
	"github.com/su2626/bastionos/services/controlplane/internal/mailnotify"
	"github.com/su2626/bastionos/services/controlplane/internal/maskpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/mfa"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
	"github.com/su2626/bastionos/services/controlplane/internal/radius"
	"github.com/su2626/bastionos/services/controlplane/internal/recstore"
	"github.com/su2626/bastionos/services/controlplane/internal/scim"
	"github.com/su2626/bastionos/services/controlplane/internal/signin"
	"github.com/su2626/bastionos/services/controlplane/internal/smsalert"
	"github.com/su2626/bastionos/services/controlplane/internal/sshkey"
	"github.com/su2626/bastionos/services/controlplane/internal/sso"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
	"github.com/su2626/bastionos/services/controlplane/internal/timesync"
	"github.com/su2626/bastionos/services/controlplane/internal/updates"
)

// BasePath is the prefix of every public API route.
const BasePath = "/api/v1"

// MaxBodyBytes bounds request bodies before they are decoded: schema limits
// such as maxLength only apply after decoding and do not bound memory.
const MaxBodyBytes = 1 << 20

// HealthFunc evaluates readiness: per-check states and whether the service
// is ready.
type HealthFunc func(ctx context.Context) (status string, checks map[string]string, ready bool)

// Server implements the generated strict server interface.
type Server struct {
	// Tasks reads the background tasks (ADR-0128); nil without a database.
	Tasks   *tasks.Recorder
	Service string
	Version string
	Health  HealthFunc
	// Auth, Directory, IAM, Authz and Idempotency are nil when no
	// database is configured: every operation that needs a session then
	// answers UNAUTHENTICATED.
	Auth Authenticator
	// APITokens are the users' API tokens (EP-IAM-07, ADR-0141); nil
	// without a database: a bearer token is then refused.
	APITokens *apitoken.Service
	// SSHKeys are the users' SSH keys (ADR-0161); nil without a database.
	SSHKeys     *sshkey.Service
	Directory   Directory
	IAM         *iam.Store
	Authz       *authz.Service
	Idempotency *idempotency.Store
	Audit       *audit.Store
	// AuditKeys gives the public keys of the audit checkpoint signing key
	// (ADR-0054); nil without OpenBao: checkpoints are then not signed.
	AuditKeys audit.KeySource
	// AuditAnchors hold the latest signed event of each organization
	// outside the database; nil with AuditKeys.
	AuditAnchors audit.Anchors
	// AuditCheckpointEvery is how often checkpoints are signed.
	AuditCheckpointEvery time.Duration
	Inventory            *inventory.Store
	// Hypervisors reads Proxmox VE and VMware vSphere for the Community
	// import (ADR-0121); nil is a reader through the target guard.
	Hypervisors *hypervisor.Reader
	Access      *access.Store
	// CommandPolicies serves the command policies (EP-CMD-01).
	CommandPolicies *commandpolicy.Store
	// MaskingPolicies serves the masking policies (ADR-0108).
	MaskingPolicies *maskpolicy.Store
	// ClipboardPolicies serves the clipboard policies (ADR-0160).
	ClipboardPolicies *clippolicy.Store
	// Connections is the connection history (EP-SSH-01, EP-SSH-05).
	Connections *connect.Service
	// MFA manages second factors; its operations answer 503 without
	// OpenBao Transit.
	MFA *mfa.Store
	// Vault stores account secrets in OpenBao; nil when OpenBao machine
	// authentication is not configured (secret endpoints answer 503).
	Vault inventory.Vault
	// Directories are the LDAP and Active Directory synchronizations
	// (EP-IAM-04, ADR-0029).
	Directories *directory.Store
	// SSO is single sign-on through OpenID Connect and SAML providers
	// (ADR-0031, ADR-0058), set by the Enterprise build; nil in Community.
	SSO sso.Service
	// SCIM provisions users and groups from identity providers (ADR-0103),
	// set by the Enterprise build; nil in Community.
	SCIM scim.Tokens
	// AuditExport sends the audit events to log platforms (ADR-0050), set
	// by the Enterprise build; nil in Community.
	AuditExport auditexport.Service
	// SMSAlerts are the security alerts by SMS (ADR-0101), set by the
	// Enterprise build; nil in Community: the operations answer
	// EDITION_REQUIRED.
	SMSAlerts smsalert.Service
	// HA joins hosts to the installation (ADR-0144), set by the Enterprise
	// build; nil in Community.
	HA ha.Service
	// HABundled: the installation runs its own replicated PostgreSQL,
	// OpenBao and object storage (BASTION_HA_BUNDLED=yes, ADR-0146), so a
	// witness host can join.
	HABundled bool
	// Handover makes this control plane give its lease up and step down
	// (ADR-0144, "test the failover"); nil without a database.
	Handover func()
	// RADIUS is the RADIUS second factor (ADR-0102).
	RADIUS *radius.Store
	// TimeSync is the hosts' time synchronization (ADR-0156).
	TimeSync *timesync.Store
	// Mail is the SMTP relay and the e-mail notifications (ADR-0157).
	Mail *mailnotify.Service
	// RecordingStorage is the storage of recordings chosen in the console
	// (ADR-0166); nil without a database.
	RecordingStorage *recstore.Service
	// SignIn holds the sign-in rules and their reviews (ADR-0137); nil
	// without a database.
	SignIn *signin.Store
	// Panic is panic mode (ADR-0027, ADR-0046): while the installation is
	// frozen, every change answers 423 FROZEN.
	Panic *panicmode.Store
	// OpenBao seals OpenBao during a full freeze and unseals it from the
	// panic page (ADR-0047); nil when OpenBao is not configured.
	OpenBao OpenBaoSeal
	// DatabaseCAs keeps the authority of each database's client
	// certificates (ADR-0091); nil without OpenBao or its PKI mount.
	DatabaseCAs DatabaseCAs
	// SSHCAs keeps the SSH certificate authority of each organization
	// (ADR-0120); nil without OpenBao.
	SSHCAs SSHCAs
	// OpenBaoSealRefusal, when not empty, is why this installation must
	// not seal OpenBao: sealing would lock everyone out (second factors
	// kept in OpenBao).
	OpenBaoSealRefusal string
	sealMu             sync.Mutex
	sealAt             time.Time
	seal               *openbao.SealStatus
	sealErr            string // last failure of KeepSealed
	// License is the installation's license (EP-LIC-02).
	License *licensing.Store
	// LicenseImported, when set, is called after an import: the daily
	// contact with the Control Center happens now (ADR-0162).
	LicenseImported func()
	// DailyContactOff is true when the configuration turns that contact
	// off, for the console to say why a connected license closes.
	DailyContactOff bool
	// Updates is the background check for a newer release (ADR-0107);
	// nil answers disabled.
	Updates *updates.Checker
	// Features refuses changes to the Enterprise functions the license
	// does not open (ADR-0098); nil opens them all (tests of the API).
	Features FeatureGate
	// CustomRoles defines and changes custom roles (ADR-0045), set by the
	// Enterprise build; nil in Community: what exists keeps working.
	CustomRoles authz.CustomRoleEditor
	// SupervisionLinks makes supervisors oversee others (ADR-0069), set by
	// the Enterprise build; nil in Community: links that exist keep their
	// effect.
	SupervisionLinks authz.SupervisionLinkEditor
	// RemoteGateways is true in the Enterprise build, which holds the site
	// connector, the access relay and the relay entry, and the SSH
	// gateway's listeners for them (ADR-0042, ADR-0043, ADR-0111). False in
	// Community: connectors and relays cannot be declared or changed; those
	// declared keep being listed and can be deleted.
	RemoteGateways bool
	// Organizations creates organizations, set by the Enterprise build
	// (multi-org, ADR-0113). Nil in Community: the installation keeps the
	// one organization made when it was installed (migration 0082), which
	// can be renamed but not joined by others.
	Organizations OrganizationCreator
	// DatabaseProtocols is true in the Enterprise build, whose database
	// gateway holds the SQL Server and Oracle Database protocols (ADR-0065,
	// ADR-0110, ADR-0111). False in Community: assets cannot be set to
	// them; those that exist keep being listed and can be disabled.
	DatabaseProtocols bool
	// Branding keeps the console's branding (ADR-0104): the Enterprise
	// build's extension point, nil in the Community build.
	Branding branding.Store
	// Modules reaches the premium modules (ADR-0075); nil when none is
	// configured.
	Modules ModuleForwarder
	// TrustedProxies may set X-Forwarded-For (BASTION_TRUSTED_PROXIES).
	TrustedProxies []netip.Prefix
	// TrustedProxyHosts are proxies trusted by name, whatever private
	// range their clients come from: the stack's own hops (the console's
	// nginx, the HTTPS front). Nil: none.
	TrustedProxyHosts *ProxyHosts
	// SSHPublicHost and SSHPublicPort are where native SSH clients reach
	// the SSH gateway (BASTION_SSH_PUBLIC_HOST, BASTION_SSH_PUBLIC_PORT);
	// an empty host is the console's own. A zero port is 22.
	SSHPublicHost string
	SSHPublicPort int
	// RDPPublicPort is where native RDP clients reach the SSH gateway's
	// RDP listener (BASTION_RDP_PUBLIC_PORT, ADR-0109), on SSHPublicHost.
	RDPPublicPort int
	// DBPublicHost and DBPublicPort are where database clients reach the
	// database gateway (BASTION_DB_PUBLIC_HOST, BASTION_DB_PUBLIC_PORT);
	// an empty host is the console's own. A zero port is 15432.
	DBPublicHost string
	DBPublicPort int
	// DBPublicMySQLPort is where MySQL and MariaDB clients reach it
	// (BASTION_DB_PUBLIC_MYSQL_PORT).
	DBPublicMySQLPort int
	// DBPublicRedisPort is where Redis and Valkey clients reach it
	// (BASTION_DB_PUBLIC_REDIS_PORT).
	DBPublicRedisPort int
	// DBPublicMongoDBPort is where MongoDB clients reach it
	// (BASTION_DB_PUBLIC_MONGODB_PORT).
	DBPublicMongoDBPort int
	// DBPublicSQLServerPort is where SQL Server clients reach it
	// (BASTION_DB_PUBLIC_SQLSERVER_PORT).
	DBPublicSQLServerPort int
	// DBPublicOraclePort is where Oracle's thin clients reach it
	// (BASTION_DB_PUBLIC_ORACLE_PORT, ADR-0110).
	DBPublicOraclePort int
	// DBPublicKubernetesPort is where kubectl reaches it (ADR-0072).
	DBPublicKubernetesPort int
	// DBPublicCA is the authority of the gateway's certificate, PEM, for
	// kubeconfigs; "" when clients trust it already.
	DBPublicCA string
	Log        *slog.Logger
}

var _ apigen.StrictServerInterface = (*Server)(nil)

// GetSystemHealth implements GET /system/health.
func (s *Server) GetSystemHealth(ctx context.Context, _ apigen.GetSystemHealthRequestObject) (apigen.GetSystemHealthResponseObject, error) {
	status, checks, ready := s.Health(ctx)
	body := apigen.SystemHealth{Service: s.Service, Checks: map[string]apigen.SystemHealthChecks{}}
	body.Status = apigen.SystemHealthStatus(status)
	// The version and the dependencies only to a signed-in session: without
	// one, they would tell anyone which known vulnerabilities to try
	// (PT-04). Load balancers and the installer read the status alone.
	if p, ok := PrincipalFrom(ctx); ok && p.MFA == auth.MFAComplete {
		body.Version = s.Version
		for k, v := range checks {
			body.Checks[k] = apigen.SystemHealthChecks(v)
		}
	}
	noStore := "no-store"
	if !ready {
		return apigen.GetSystemHealth503JSONResponse{Body: body, Headers: apigen.GetSystemHealth503ResponseHeaders{CacheControl: &noStore}}, nil
	}
	return apigen.GetSystemHealth200JSONResponse{Body: body, Headers: apigen.GetSystemHealth200ResponseHeaders{CacheControl: &noStore}}, nil
}

func newProblem(status int, code, title, detail string) apigen.Problem {
	p := apigen.Problem{
		Type:   "https://bastion-os.com/problems/" + strings.ToLower(strings.ReplaceAll(code, "_", "-")),
		Title:  title,
		Status: status,
		Code:   code,
	}
	if detail != "" {
		p.Detail = &detail
	}
	return p
}

// WriteProblem writes an RFC 9457 problem.
func WriteProblem(w http.ResponseWriter, p apigen.Problem) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}

// Mount registers the API on mux: contract validation, then the generated
// router and the strict handlers.
func Mount(mux *http.ServeMux, s *Server, log *slog.Logger) error {
	s.Log = log
	validate, err := s.validator()
	if err != nil {
		return err
	}
	strict := apigen.NewStrictHandlerWithOptions(s, nil, apigen.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, _ error) {
			WriteProblem(w, newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "The request body could not be decoded."))
		},
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Error("api handler failed", "path", r.URL.Path, "error", err.Error())
			WriteProblem(w, newProblem(http.StatusInternalServerError, "INTERNAL", "Internal error", ""))
		},
	})
	inner := http.NewServeMux()
	apigen.HandlerWithOptions(strict, apigen.StdHTTPServerOptions{
		BaseURL:    BasePath,
		BaseRouter: inner,
		ErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, _ error) {
			WriteProblem(w, newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "Invalid parameter."))
		},
	})
	mux.Handle(apiPattern, validate(inner))
	return nil
}

// validator returns a middleware that authenticates each request and
// checks it against the embedded contract.
func (s *Server) validator() (func(http.Handler) http.Handler, error) {
	spec, err := apigen.GetSpec()
	if err != nil {
		return nil, err
	}
	spec.Servers = openapi3.Servers{{URL: BasePath}}
	router, err := legacy.NewRouter(spec)
	if err != nil {
		return nil, err
	}
	opts := &openapi3filter.Options{
		AuthenticationFunc: openapi3filter.NoopAuthenticationFunc,
		MultiError:         true,
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Every answer of the API is the caller's own: none is kept in
			// a browser's disk cache (W5-WEB-01). An operation that may be
			// cached sets its own Cache-Control.
			w.Header().Set("Cache-Control", "no-store")
			route, params, err := router.FindRoute(r)
			switch {
			case isMethodNotAllowed(err) || (err != nil && pathExists(router, r)):
				WriteProblem(w, newProblem(http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", ""))
				return
			case err != nil:
				WriteProblem(w, newProblem(http.StatusNotFound, "NOT_FOUND", "Not found", ""))
				return
			}
			// A refusal (403) of this operation is logged, whoever answers
			// it: this middleware or the handler (ASVS 16.3.2).
			sw := &statusWriter{ResponseWriter: w}
			w = sw
			defer func() {
				if sw.status == http.StatusForbidden {
					s.logDenied(r, route, params)
				}
			}()
			var ok bool
			if r, ok = s.relayRequest(w, r, route.Operation.OperationID, params); !ok {
				return
			}
			if r, ok = s.authenticate(w, r, route.Operation, requiresSession(route.Operation, spec), mfaStep(route.Operation), keyStep(route.Operation),
				approvalStep(route.Operation)); !ok {
				return
			}
			if blocked, err := s.frozenWrite(r, route.Operation, spec); err != nil {
				s.Log.Error("panic state lookup failed", "error", err.Error())
				WriteProblem(w, newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Temporarily unavailable", ""))
				return
			} else if blocked {
				WriteProblem(w, frozenProblem())
				return
			}
			if r.ContentLength > MaxBodyBytes {
				WriteProblem(w, tooLarge())
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
			if nul, err := hasNUL(r); isTooLarge(err) {
				WriteProblem(w, tooLarge())
				return
			} else if nul {
				WriteProblem(w, newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "Text may not contain a NUL character."))
				return
			}
			// The edition gate reads the body: disabling what exists stays
			// possible once the feature closes (ADR-0098 §2).
			if p, err := s.featureClosed(r.Context(), editionFeature(route.Operation)); err != nil {
				s.Log.Error("license lookup failed", "error", err.Error())
				WriteProblem(w, newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Temporarily unavailable", ""))
				return
			} else if p != nil {
				if off, err := disableOnly(r); isTooLarge(err) {
					WriteProblem(w, tooLarge())
					return
				} else if !off {
					WriteProblem(w, *p)
					return
				}
			}
			// Community keeps one organization usable (ADR-0116).
			if ro, err := s.readOnlyOrgWrite(r, route.Operation.OperationID, params); isTooLarge(err) {
				WriteProblem(w, tooLarge())
				return
			} else if err != nil {
				s.Log.Error("organization edition lookup failed", "error", err.Error())
				WriteProblem(w, newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Temporarily unavailable", ""))
				return
			} else if ro {
				WriteProblem(w, readOnlyOrgProblem())
				return
			}
			in := &openapi3filter.RequestValidationInput{Request: r, PathParams: params, Route: route, Options: opts}
			if err := openapi3filter.ValidateRequest(r.Context(), in); err != nil {
				if isTooLarge(err) {
					WriteProblem(w, tooLarge())
					return
				}
				p := newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "The request does not match the API contract.")
				p.Errors = validationErrors(err)
				WriteProblem(w, p)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}

// statusWriter remembers the status of the answer.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// logDenied records a refused request: who asked, in which organization,
// and the operation by its route pattern. Neither the raw URL, the query
// nor the body is logged: they may hold names or secrets.
func (s *Server) logDenied(r *http.Request, route *routers.Route, params map[string]string) {
	attrs := []any{"method", r.Method, "route", route.Path, "operation", route.Operation.OperationID}
	if p, ok := PrincipalFrom(r.Context()); ok {
		attrs = append(attrs, "user_id", p.User.ID.String(), "username", p.User.Username)
	}
	// Only a well-formed identifier: the parameter is the caller's text.
	if org, err := uuid.Parse(params["orgId"]); err == nil {
		attrs = append(attrs, "org_id", org.String())
	}
	if c := clientFrom(r.Context()); c.Address != "" {
		attrs = append(attrs, "client_address", c.Address)
	}
	s.Log.WarnContext(r.Context(), "authorization denied", attrs...)
}

func tooLarge() apigen.Problem {
	return newProblem(http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Request body too large",
		fmt.Sprintf("Request bodies are limited to %d bytes.", MaxBodyBytes))
}

// isTooLarge finds an http.MaxBytesError inside the validator's
// MultiError, which errors.As cannot traverse through RequestError.
func isTooLarge(err error) bool {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return true
	}
	if multi, ok := err.(openapi3.MultiError); ok { //nolint:errorlint // validator container
		for _, e := range multi {
			if isTooLarge(e) {
				return true
			}
		}
	}
	var re *openapi3filter.RequestError
	return errors.As(err, &re) && re.Err != nil && isTooLarge(re.Err)
}

// pathExists reports whether another method is routed for the request's
// path. The legacy router only detects a method mismatch on literal paths,
// not on templated ones such as /orgs/{orgId}.
func pathExists(router routers.Router, r *http.Request) bool {
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if m == r.Method {
			continue
		}
		probe := r.Clone(r.Context())
		probe.Method = m
		if _, _, err := router.FindRoute(probe); err == nil {
			return true
		}
	}
	return false
}

// isMethodNotAllowed reports whether the router matched the path but not
// the method. The legacy router returns a fresh RouteError carrying the
// sentinel's text, so errors.Is cannot match it.
func isMethodNotAllowed(err error) bool {
	if errors.Is(err, routers.ErrMethodNotAllowed) {
		return true
	}
	var re *routers.RouteError
	return errors.As(err, &re) && re.Reason == routers.ErrMethodNotAllowed.Error()
}

// validationErrors converts validator errors into field errors without
// echoing submitted values.
func validationErrors(err error) *[]struct {
	Field   string `json:"field"`
	Message string `json:"message"`
} {
	type fe = struct {
		Field   string `json:"field"`
		Message string `json:"message"`
	}
	var out []fe
	schemaErrors := func(field string, err error) bool {
		found := false
		var visit func(error)
		visit = func(err error) {
			// A direct assertion on purpose: errors.As would also unwrap a
			// RequestError into its inner MultiError and lose the field name.
			if multi, ok := err.(openapi3.MultiError); ok { //nolint:errorlint // see above
				for _, e := range multi {
					visit(e)
				}
				return
			}
			var se *openapi3.SchemaError
			if errors.As(err, &se) {
				f := field
				if p := se.JSONPointer(); len(p) > 0 {
					f += "." + strings.Join(p, ".")
				}
				// se.Reason may quote the submitted value; report only
				// which constraint failed.
				msg := "invalid value"
				if se.SchemaField != "" {
					msg = "does not satisfy " + se.SchemaField
				}
				out = append(out, fe{Field: f, Message: msg})
				found = true
			}
		}
		visit(err)
		return found
	}
	var walk func(error)
	walk = func(err error) {
		// A direct assertion on purpose: errors.As would also unwrap a
		// RequestError into its inner MultiError and lose the field name.
		if multi, ok := err.(openapi3.MultiError); ok { //nolint:errorlint // see above
			for _, e := range multi {
				walk(e)
			}
			return
		}
		var re *openapi3filter.RequestError
		if errors.As(err, &re) {
			field := "body"
			if re.Parameter != nil {
				field = re.Parameter.In + "." + re.Parameter.Name
			}
			if !schemaErrors(field, re.Err) {
				out = append(out, fe{Field: field, Message: "invalid"})
			}
			return
		}
		var sec *openapi3filter.SecurityRequirementsError
		if errors.As(err, &sec) {
			out = append(out, fe{Field: "security", Message: "invalid credentials"})
			return
		}
		out = append(out, fe{Field: "request", Message: "invalid"})
	}
	walk(err)
	return &out
}

// frozenWrite reports whether a request must be refused because the
// installation is frozen (ADR-0046): every state-changing operation but
// the public ones (signing in), those open to a pending second factor
// (session, sign-out, second factor, a required first security key) and
// those marked x-bastionos-panic-allowed.
func (s *Server) frozenWrite(r *http.Request, op *openapi3.Operation, spec *openapi3.T) (bool, error) {
	if s.Panic == nil || safeMethod(r.Method) || !requiresSession(op, spec) || mfaStep(op) {
		return false, nil
	}
	// An administrator who must register a first security key (ADR-0062)
	// may do so during a freeze, as they may set up their app.
	if p, ok := PrincipalFrom(r.Context()); ok && keyStep(op) && p.MFA == auth.MFAEnrollKey {
		return false, nil
	}
	if allowed, _ := op.Extensions["x-bastionos-panic-allowed"].(bool); allowed {
		return false, nil
	}
	f, err := s.Panic.InstallationFrozen(r.Context())
	return f != nil, err
}
