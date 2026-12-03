// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package kube

import (
	"net/http"
	"net/url"
	"strings"
)

// request is what the gateway makes of one Kubernetes API request: the
// text it records and command policies read, kubectl-like (ADR-0072), and
// why it is refused whatever the cluster's RBAC says, if it is.
type request struct {
	text    string
	refused string
	watch   bool
	// stream is an exec or an attach: it upgrades to a stream.
	stream bool
}

// describe renders a request for path (the API path, after the cluster's
// prefix) and query.
func describe(method, path string, q url.Values) request {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for _, seg := range segs {
		// A path the API server might read otherwise than the gateway
		// does is refused: what it names must be what is recorded.
		if seg == "." || seg == ".." || (seg == "" && len(segs) > 1) {
			return request{refused: "BastionOS relays only plain request paths, without empty, . or .. segments"}
		}
	}
	var group, rest []string
	switch {
	case len(segs) >= 2 && segs[0] == "api":
		// /api/v1/...
		rest = segs[2:]
	case len(segs) >= 3 && segs[0] == "apis":
		// /apis/<group>/<version>/...
		group, rest = segs[1:2], segs[3:]
	default:
		return raw(method, path, q)
	}
	if len(rest) == 0 {
		return raw(method, path, q)
	}
	watch := q.Get("watch") == "true" || q.Get("watch") == "1"
	if rest[0] == "watch" {
		// The deprecated /watch/ form.
		watch, rest = true, rest[1:]
	}
	var ns string
	// /namespaces/<ns>/<resource>... names a resource of a namespace;
	// /namespaces/<name>/status and /finalize, the namespace's own
	// subresources.
	if len(rest) >= 3 && rest[0] == "namespaces" && (len(rest) > 3 || (rest[2] != "status" && rest[2] != "finalize")) {
		ns, rest = rest[1], rest[2:]
	}
	if len(rest) == 0 {
		return raw(method, path, q)
	}
	if rest[0] == "proxy" {
		// The proxy paths of old API servers, /api/v1/proxy/...
		return request{refused: "the API server's proxy is not available through BastionOS: it opens a tunnel the gateway cannot record"}
	}
	resource := rest[0]
	if len(group) == 1 {
		resource += "." + group[0]
	}
	var name, sub string
	if len(rest) >= 2 {
		name = rest[1]
	}
	if len(rest) >= 3 {
		sub = strings.Join(rest[2:], "/")
	}
	r := request{watch: watch}
	switch sub {
	case "portforward":
		r.refused = "port-forward is not available through BastionOS: it opens a tunnel the gateway cannot record"
	case "proxy":
		r.refused = "the API server's proxy is not available through BastionOS: it opens a tunnel the gateway cannot record"
	}
	if strings.HasPrefix(sub, "proxy/") {
		r.refused = "the API server's proxy is not available through BastionOS: it opens a tunnel the gateway cannot record"
	}
	var verb string
	switch {
	case sub == "exec" || sub == "attach":
		verb, r.stream = sub, true
	case sub == "log" && method == http.MethodGet:
		verb = "logs"
	case method == http.MethodGet && watch:
		verb = "watch"
	case method == http.MethodGet || method == http.MethodHead:
		verb = "get"
	case method == http.MethodPost && sub == "eviction":
		verb = "evict"
	case method == http.MethodPost:
		verb = "create"
	case method == http.MethodPut:
		verb = "replace"
	case method == http.MethodPatch:
		verb = "patch"
	case method == http.MethodDelete && name == "":
		verb = "delete --all"
	case method == http.MethodDelete:
		verb = "delete"
	default:
		verb = strings.ToLower(method)
	}
	var b strings.Builder
	b.WriteString(verb)
	b.WriteByte(' ')
	if name != "" {
		b.WriteString(quote(resource + "/" + name))
	} else {
		b.WriteString(quote(resource))
	}
	if sub != "" && sub != "exec" && sub != "attach" && sub != "log" {
		b.WriteString(" --subresource=" + quote(sub))
	}
	if ns != "" {
		b.WriteString(" -n " + quote(ns))
	}
	for _, f := range []struct{ key, flag string }{
		{"labelSelector", "-l"}, {"fieldSelector", "--field-selector"}, {"container", "-c"},
	} {
		if v := q.Get(f.key); v != "" {
			b.WriteString(" " + f.flag + " " + quote(v))
		}
	}
	if sub == "log" && (q.Get("follow") == "true" || q.Get("follow") == "1") {
		b.WriteString(" -f")
	}
	if cmd := q["command"]; sub == "exec" && len(cmd) > 0 {
		b.WriteString(" --")
		for _, a := range cmd {
			b.WriteString(" " + quote(a))
		}
	}
	r.text = b.String()
	return r
}

// raw renders a request outside the resource paths: discovery, /version,
// /openapi, health checks.
func raw(method, path string, q url.Values) request {
	verb := "get"
	switch method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		verb = "create"
	case http.MethodPut:
		verb = "replace"
	case http.MethodPatch:
		verb = "patch"
	case http.MethodDelete:
		verb = "delete"
	default:
		verb = strings.ToLower(method)
	}
	p := "/" + strings.Trim(path, "/")
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	return request{text: verb + " --raw " + quote(p)}
}

// quote writes s as a shell word: as is when it is one, in single quotes
// otherwise.
func quote(s string) string {
	if s == "" {
		return "''"
	}
	if strings.IndexFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-_./:=,@%+", r)
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
