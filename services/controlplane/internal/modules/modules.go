// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package modules reaches the premium modules (ADR-0075): separate
// services on the internal mTLS network, each identified by the SPIFFE ID
// module/<id>. The control plane forwards the console's module operations
// to them with the caller in headers, which a module trusts only from the
// control plane's certificate.
package modules

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
)

// Module IDs: those of the premium manifests (bastionos-premium/modules).
const (
	AccessWorkflow          = "access-workflow"
	SecretsAutopilot        = "secrets-autopilot"
	InfrastructureDiscovery = "infrastructure-discovery"
	ComplianceCenter        = "compliance-center"
	OperationsHA            = "operations-ha"
	SecurityIntelligence    = "security-intelligence"
)

// Known lists every module ID, in display order.
var Known = []string{AccessWorkflow, SecretsAutopilot, InfrastructureDiscovery, ComplianceCenter, OperationsHA, SecurityIntelligence}

// Headers naming the caller of a forwarded operation.
const (
	HeaderOrg         = "X-Bastion-Org"
	HeaderUser        = "X-Bastion-User"
	HeaderUserName    = "X-Bastion-User-Name"
	HeaderPermissions = "X-Bastion-Permissions"
	HeaderRequestID   = "X-Request-Id"
)

// SPIFFEPath is the path of a module's SPIFFE ID (module/<id>).
func SPIFFEPath(id string) string { return "module/" + id }

// ParseURLs reads BASTION_MODULE_URLS: id=https://host:port, comma
// separated. Only known IDs and https URLs without credentials, query or
// fragment are accepted.
func ParseURLs(spec string) (map[string]*url.URL, error) {
	out := map[string]*url.URL{}
	for item := range strings.SplitSeq(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		id, raw, ok := strings.Cut(item, "=")
		if !ok || !slices.Contains(Known, id) {
			return nil, fmt.Errorf("modules: %q is not id=url with a known module id", item)
		}
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("modules: %s given twice", id)
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("modules: %s needs an https URL", id)
		}
		u.Path = strings.TrimSuffix(u.Path, "/")
		out[id] = u
	}
	return out, nil
}

// Caller is who a forwarded operation acts for.
type Caller struct {
	Org         uuid.UUID
	User        uuid.UUID
	Username    string
	Permissions []string
}

// Response is a module's answer.
type Response struct {
	Status int
	Body   []byte
	// ContentType: set when DoAs received the file it asked for.
	ContentType string
}

// ErrUnavailable means the module is not configured, cannot be reached, or
// answered something that is not JSON.
var ErrUnavailable = errors.New("module unavailable")

// MaxResponse bounds a module's answer.
const MaxResponse = 4 << 20

// Registry holds the configured modules and an mTLS client for each.
type Registry struct {
	urls    map[string]*url.URL
	clients map[string]*http.Client
}

// New returns a registry of the modules at urls; client returns the HTTP
// client that reaches module id (mTLS, accepting only its identity).
func New(urls map[string]*url.URL, client func(id string) *http.Client) *Registry {
	r := &Registry{urls: urls, clients: map[string]*http.Client{}}
	for id := range urls {
		r.clients[id] = client(id)
	}
	return r
}

// Configured reports whether module id is reachable from this installation.
func (r *Registry) Configured(id string) bool {
	if r == nil {
		return false
	}
	_, ok := r.urls[id]
	return ok
}

// Do sends an operation to module id at path (below /module/v1) for c,
// with body as JSON when it is not nil.
func (r *Registry) Do(ctx context.Context, id, method, path string, query url.Values, c Caller, body any) (Response, error) {
	return r.DoAs(ctx, id, method, path, query, c, body, "")
}

// DoAs is Do for an operation whose 200 answer is a file of media type
// accept (such as application/pdf) rather than JSON; every other answer
// is still JSON. An empty accept is Do.
func (r *Registry) DoAs(ctx context.Context, id, method, path string, query url.Values, c Caller, body any, accept string) (Response, error) {
	if !r.Configured(id) {
		return Response{}, ErrUnavailable
	}
	u := *r.urls[id]
	u.Path += "/module/v1" + path
	u.RawQuery = query.Encode()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return Response{}, err
		}
		rd = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return Response{}, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if accept != "" {
		req.Header.Set("Accept", accept+", application/problem+json")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	req.Header.Set(HeaderOrg, c.Org.String())
	req.Header.Set(HeaderUser, c.User.String())
	req.Header.Set(HeaderUserName, url.QueryEscape(c.Username))
	req.Header.Set(HeaderPermissions, strings.Join(c.Permissions, ","))
	if rid := audit.CorrelationFrom(ctx); rid != "" {
		req.Header.Set(HeaderRequestID, rid)
	}
	res, err := r.clients[id].Do(req)
	if err != nil {
		return Response{}, fmt.Errorf("%w: %s", ErrUnavailable, err.Error())
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, MaxResponse+1))
	if err != nil || len(b) > MaxResponse {
		return Response{}, fmt.Errorf("%w: unreadable answer", ErrUnavailable)
	}
	if res.StatusCode != http.StatusNoContent {
		mt, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if accept != "" && res.StatusCode == http.StatusOK && mt == accept {
			return Response{Status: res.StatusCode, Body: b, ContentType: mt}, nil
		}
		if (mt != "application/json" && mt != "application/problem+json") || !json.Valid(b) {
			return Response{}, fmt.Errorf("%w: answer of status %d is not JSON", ErrUnavailable, res.StatusCode)
		}
	}
	return Response{Status: res.StatusCode, Body: b}, nil
}

// StreamTimeout bounds a streamed answer (a video, ADR-0136).
const StreamTimeout = time.Hour

// Stream sends a GET to module id at path for c and returns its answer
// unread, for a file too large for DoAs: the caller reads and closes the
// body. Only a 200 of media type accept is returned; any other answer is
// read as DoAs reads it and returned as a Response with a nil body.
func (r *Registry) Stream(ctx context.Context, id, path string, c Caller, accept string) (*http.Response, Response, error) {
	if !r.Configured(id) {
		return nil, Response{}, ErrUnavailable
	}
	u := *r.urls[id]
	u.Path += "/module/v1" + path
	ctx, cancel := context.WithTimeout(ctx, StreamTimeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		cancel()
		return nil, Response{}, err
	}
	req.Header.Set("Accept", accept+", application/problem+json")
	req.Header.Set(HeaderOrg, c.Org.String())
	req.Header.Set(HeaderUser, c.User.String())
	req.Header.Set(HeaderUserName, url.QueryEscape(c.Username))
	req.Header.Set(HeaderPermissions, strings.Join(c.Permissions, ","))
	if rid := audit.CorrelationFrom(ctx); rid != "" {
		req.Header.Set(HeaderRequestID, rid)
	}
	// The client's timeout bounds whole answers; a stream is bounded by
	// StreamTimeout.
	hc := *r.clients[id]
	hc.Timeout = 0
	res, err := hc.Do(req)
	if err != nil {
		cancel()
		return nil, Response{}, fmt.Errorf("%w: %s", ErrUnavailable, err.Error())
	}
	mt, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode == http.StatusOK && mt == accept {
		res.Body = &cancelOnClose{ReadCloser: res.Body, cancel: cancel}
		return res, Response{Status: http.StatusOK, ContentType: mt}, nil
	}
	defer cancel()
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, MaxResponse+1))
	if err != nil || len(b) > MaxResponse || ((mt != "application/json" && mt != "application/problem+json") || !json.Valid(b)) {
		return nil, Response{}, fmt.Errorf("%w: answer of status %d is not JSON", ErrUnavailable, res.StatusCode)
	}
	return nil, Response{Status: res.StatusCode, Body: b}, nil
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}
