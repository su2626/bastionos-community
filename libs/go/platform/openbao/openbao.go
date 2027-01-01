// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package openbao holds the connection settings shared by every BastionOS
// component that talks to OpenBao, whether it is the OpenBao bundled for
// development or an OpenBao cluster already operated by the customer
// (ADR-0018).
//
// Configuration (all optional unless ADDR is set):
//
//	BASTION_OPENBAO_ADDR              base URL, https:// required unless ALLOW_HTTP
//	BASTION_OPENBAO_ALLOW_HTTP        true only for the bundled dev OpenBao
//	BASTION_OPENBAO_CA_FILE           PEM bundle trusted in addition to system roots
//	BASTION_OPENBAO_TLS_SERVER_NAME   overrides the TLS server name (SNI, verification)
//	BASTION_OPENBAO_NAMESPACE         OpenBao namespace BastionOS lives in ("" = root)
//	BASTION_OPENBAO_AUTH_METHOD       kubernetes | approle | jwt | cert
//	BASTION_OPENBAO_AUTH_MOUNT        auth mount path (default: the method name)
//	BASTION_OPENBAO_AUTH_ROLE         role name for this component
//	BASTION_OPENBAO_KV_MOUNT          KV v2 mount for account secrets (default bastionos-kv)
//	BASTION_OPENBAO_TRANSIT_MOUNT     Transit mount (default bastionos-transit)
//
// Machine identity, by method (files are re-read at every login, so an agent
// or the kubelet can rotate them):
//
//	kubernetes, jwt  BASTION_OPENBAO_JWT_FILE (kubernetes default: the projected
//	                 token /var/run/secrets/bastionos/openbao/token)
//	approle          BASTION_OPENBAO_APPROLE_ROLE_ID_FILE, BASTION_OPENBAO_APPROLE_SECRET_ID_FILE
//	cert             BASTION_OPENBAO_CLIENT_CERT_FILE, BASTION_OPENBAO_CLIENT_KEY_FILE
//
// BASTION_OPENBAO_STARTUP_TIMEOUT (default 60s) bounds login retries at start.
//
// No token is ever configured: components authenticate with their machine
// identity. A root token is never needed by BastionOS.
package openbao

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/config"
)

// AuthMethods lists the supported machine authentication methods.
var AuthMethods = []string{"kubernetes", "approle", "jwt", "cert"}

// Config describes how to reach and use one OpenBao cluster.
type Config struct {
	Addr          string
	CAFile        string
	TLSServerName string
	Namespace     string
	AuthMethod    string
	AuthMount     string
	AuthRole      string
	KVMount       string
	TransitMount  string
	// PKIMount and PKIRole issue the client certificates the database
	// gateway presents to servers (ADR-0090).
	PKIMount string
	PKIRole  string
	// SSHMount signs the ephemeral SSH user certificates of certificate
	// accounts (ADR-0120): one issuer and role per organization.
	SSHMount string

	JWTFile        string
	RoleIDFile     string
	SecretIDFile   string
	ClientCertFile string
	ClientKeyFile  string
	StartupTimeout time.Duration

	// Nodes are the base URLs of the cluster's nodes, when the deployment
	// knows them (BASTION_OPENBAO_NODES). A full freeze seals each of them
	// (ADR-0047). Without them, or when OpenBao lists more, its own list
	// is used.
	Nodes []string

	// AllowSeal adds sys/seal to the control plane's policy, for an
	// OpenBao no other application uses (ADR-0047). Only the policy command
	// sets it: the preflight check never requires it.
	AllowSeal bool
}

// DefaultKubernetesTokenFile is where the Helm chart projects a short-lived
// service account token whose audience is OpenBao.
const DefaultKubernetesTokenFile = "/var/run/secrets/bastionos/openbao/token" // #nosec G101 -- a file path, not a credential

// mountRE accepts OpenBao mount and namespace paths such as "bastionos-kv"
// or "team-a/pam": path segments of letters, digits, '-', '_' and '.'.
var mountRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)

// roleRE accepts the name of a PKI role.
var roleRE = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$`)

func validPath(p string) bool {
	if !mountRE.MatchString(p) {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// Load reads the OpenBao settings. It returns nil when BASTION_OPENBAO_ADDR
// is unset (OpenBao not configured for this component). Errors are reported
// through l.
func Load(l *config.Loader) *Config {
	addr := strings.TrimRight(l.String("OPENBAO_ADDR", ""), "/")
	if addr == "" {
		return nil
	}
	c := &Config{
		Addr:          addr,
		CAFile:        l.String("OPENBAO_CA_FILE", ""),
		TLSServerName: l.String("OPENBAO_TLS_SERVER_NAME", ""),
		Namespace:     strings.Trim(l.String("OPENBAO_NAMESPACE", ""), "/"),
		AuthMethod:    l.String("OPENBAO_AUTH_METHOD", ""),
		AuthRole:      l.String("OPENBAO_AUTH_ROLE", ""),
		KVMount:       strings.Trim(l.String("OPENBAO_KV_MOUNT", "bastionos-kv"), "/"),
		TransitMount:  strings.Trim(l.String("OPENBAO_TRANSIT_MOUNT", "bastionos-transit"), "/"),
		// Empty turns database client certificates off (StringOrEmpty).
		PKIMount: strings.Trim(l.StringOrEmpty("OPENBAO_PKI_MOUNT", DefaultPKIMount), "/"),
		PKIRole:  l.String("OPENBAO_PKI_ROLE", DefaultPKIRole),
		// Empty turns SSH certificates off (StringOrEmpty).
		SSHMount: strings.Trim(l.StringOrEmpty("OPENBAO_SSH_MOUNT", DefaultSSHMount), "/"),
	}
	c.AuthMount = strings.Trim(l.String("OPENBAO_AUTH_MOUNT", c.AuthMethod), "/")
	jwtDefault := ""
	if c.AuthMethod == "kubernetes" {
		jwtDefault = DefaultKubernetesTokenFile
	}
	c.JWTFile = l.String("OPENBAO_JWT_FILE", jwtDefault)
	c.RoleIDFile = l.String("OPENBAO_APPROLE_ROLE_ID_FILE", "")
	c.SecretIDFile = l.String("OPENBAO_APPROLE_SECRET_ID_FILE", "")
	c.ClientCertFile = l.String("OPENBAO_CLIENT_CERT_FILE", "")
	c.ClientKeyFile = l.String("OPENBAO_CLIENT_KEY_FILE", "")
	c.StartupTimeout = l.Duration("OPENBAO_STARTUP_TIMEOUT", 60*time.Second)

	u, err := url.Parse(addr)
	switch {
	case err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "":
		l.Fail("BASTION_OPENBAO_ADDR: must be a base URL such as https://openbao.example:8200")
	case u.Scheme == "https":
	case u.Scheme == "http" && l.Bool("OPENBAO_ALLOW_HTTP", false):
	case u.Scheme == "http":
		l.Fail("BASTION_OPENBAO_ADDR: https:// is required (plain http is allowed only for the bundled dev OpenBao with BASTION_OPENBAO_ALLOW_HTTP=true)")
	default:
		l.Fail("BASTION_OPENBAO_ADDR: must start with http:// or https://")
	}
	if u != nil && u.Host != "" {
		for n := range strings.SplitSeq(l.String("OPENBAO_NODES", ""), ",") {
			if n = strings.TrimSpace(n); n == "" {
				continue
			}
			node, err := nodeURL(n, u)
			if err != nil {
				l.Fail("BASTION_OPENBAO_NODES: %v", err)
				continue
			}
			c.Nodes = append(c.Nodes, node)
		}
	}
	if c.AuthMethod != "" && !slices.Contains(AuthMethods, c.AuthMethod) {
		l.Fail("BASTION_OPENBAO_AUTH_METHOD: must be one of %s", strings.Join(AuthMethods, ", "))
	}
	if c.AuthMethod != "" && c.AuthRole == "" {
		l.Fail("BASTION_OPENBAO_AUTH_ROLE: required with BASTION_OPENBAO_AUTH_METHOD")
	}
	for _, need := range map[string][][2]string{
		"kubernetes": {{"JWT_FILE", c.JWTFile}},
		"jwt":        {{"JWT_FILE", c.JWTFile}},
		"approle":    {{"APPROLE_ROLE_ID_FILE", c.RoleIDFile}, {"APPROLE_SECRET_ID_FILE", c.SecretIDFile}},
		"cert":       {{"CLIENT_CERT_FILE", c.ClientCertFile}, {"CLIENT_KEY_FILE", c.ClientKeyFile}},
	}[c.AuthMethod] {
		if need[1] == "" {
			l.Fail("BASTION_OPENBAO_%s: required with BASTION_OPENBAO_AUTH_METHOD=%s", need[0], c.AuthMethod)
		}
	}
	for key, v := range map[string]string{"NAMESPACE": c.Namespace, "AUTH_MOUNT": c.AuthMount, "KV_MOUNT": c.KVMount, "TRANSIT_MOUNT": c.TransitMount, "PKI_MOUNT": c.PKIMount, "SSH_MOUNT": c.SSHMount} {
		if v != "" && !validPath(v) {
			l.Fail("BASTION_OPENBAO_%s: invalid path", key)
		}
	}
	if c.PKIMount != "" && !roleRE.MatchString(c.PKIRole) {
		l.Fail("BASTION_OPENBAO_PKI_ROLE: letters, digits, '-', '_' or '.'")
	}
	if c.CAFile != "" {
		if _, err := c.rootCAs(); err != nil {
			l.Fail("BASTION_OPENBAO_CA_FILE: %v", err)
		}
	}
	return c
}

// nodeURL returns the base URL of a node given as a URL or as an address,
// which takes the scheme and the port of base. The scheme is always base's:
// a node is trusted the way the configured address is.
func nodeURL(s string, base *url.URL) (string, error) {
	if !strings.Contains(s, "://") {
		if ip := net.ParseIP(s); ip != nil || !strings.Contains(s, ":") {
			port := base.Port()
			if port == "" {
				s = base.Scheme + "://" + strings.TrimSuffix(net.JoinHostPort(s, ""), ":")
			} else {
				s = base.Scheme + "://" + net.JoinHostPort(s, port)
			}
		} else {
			s = base.Scheme + "://" + s
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return "", errors.New("must be addresses or base URLs, separated by commas")
	}
	if u.Scheme != base.Scheme {
		return "", fmt.Errorf("must use %s, as BASTION_OPENBAO_ADDR does", base.Scheme)
	}
	return u.Scheme + "://" + u.Host, nil
}

func (c *Config) rootCAs() (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool() // distroless static images have no system pool file
	}
	if c.CAFile == "" {
		return pool, nil
	}
	pem, err := os.ReadFile(c.CAFile) // #nosec G304 -- path from operator configuration
	if err != nil {
		return nil, fmt.Errorf("cannot read file")
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no PEM certificate found")
	}
	return pool, nil
}

// HTTPClient returns a client that verifies the OpenBao server certificate
// against the system roots plus CAFile, with TLS 1.2 as the minimum.
func (c *Config) HTTPClient(timeout time.Duration) (*http.Client, error) {
	pool, err := c.rootCAs()
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: c.TLSServerName}
	if c.AuthMethod == "cert" {
		// Loaded on every handshake so that a renewed certificate is used
		// without a restart.
		tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := tls.LoadX509KeyPair(c.ClientCertFile, c.ClientKeyFile)
			if err != nil {
				return nil, errors.New("cannot load OpenBao client certificate")
			}
			return &cert, nil
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		// Never follow redirects: a standby redirecting to another address
		// must not silently move traffic (and later, tokens) elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}
