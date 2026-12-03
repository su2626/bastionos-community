// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package kube

import (
	"net/url"
	"testing"
)

func TestDescribe(t *testing.T) {
	for _, c := range []struct {
		method, path, query string
		want                string
		refused, watch      bool
	}{
		{"GET", "/api/v1/namespaces/prod/pods", "", "get pods -n prod", false, false},
		{"GET", "/api/v1/namespaces/prod/pods", "labelSelector=app%3Dweb&limit=500", "get pods -n prod -l app=web", false, false},
		{"GET", "/api/v1/namespaces/prod/pods", "watch=true&resourceVersion=12", "watch pods -n prod", false, true},
		{"GET", "/api/v1/watch/namespaces/prod/pods", "", "watch pods -n prod", false, true},
		{"GET", "/api/v1/nodes/node-1", "", "get nodes/node-1", false, false},
		{"GET", "/api/v1/namespaces", "", "get namespaces", false, false},
		{"GET", "/api/v1/namespaces/prod", "", "get namespaces/prod", false, false},
		{"PUT", "/api/v1/namespaces/prod/finalize", "", "replace namespaces/prod --subresource=finalize", false, false},
		{"PATCH", "/api/v1/namespaces/prod/status", "", "patch namespaces/prod --subresource=status", false, false},
		{"GET", "/api/v1/namespaces/prod/pods/web-1/status", "", "get pods/web-1 --subresource=status -n prod", false, false},
		{"GET", "/apis/apps/v1/namespaces/prod/deployments/web", "", "get deployments.apps/web -n prod", false, false},
		{"DELETE", "/apis/apps/v1/namespaces/prod/deployments/web", "", "delete deployments.apps/web -n prod", false, false},
		{"DELETE", "/api/v1/namespaces/prod/pods", "labelSelector=app%3Dweb", "delete --all pods -n prod -l app=web", false, false},
		{"POST", "/api/v1/namespaces/prod/configmaps", "", "create configmaps -n prod", false, false},
		{"PUT", "/api/v1/namespaces/prod/configmaps/c", "", "replace configmaps/c -n prod", false, false},
		{"PATCH", "/apis/apps/v1/namespaces/prod/deployments/web/scale", "", "patch deployments.apps/web --subresource=scale -n prod", false, false},
		{"POST", "/api/v1/namespaces/prod/pods/web-1/eviction", "", "evict pods/web-1 --subresource=eviction -n prod", false, false},
		{"GET", "/api/v1/namespaces/prod/pods/web-1/log", "container=app&follow=true", "logs pods/web-1 -n prod -c app -f", false, false},
		{"POST", "/api/v1/namespaces/prod/pods/web-1/exec", "command=sh&command=-c&command=id%3B+rm+-rf+%2F&container=app&stdin=true",
			"exec pods/web-1 -n prod -c app -- sh -c 'id; rm -rf /'", false, false},
		{"GET", "/api/v1/namespaces/prod/pods/web-1/attach", "container=app", "attach pods/web-1 -n prod -c app", false, false},
		{"POST", "/api/v1/namespaces/prod/pods/web-1/portforward", "ports=5432", "", true, false},
		{"GET", "/api/v1/namespaces/prod/services/web/proxy", "", "", true, false},
		{"GET", "/api/v1/namespaces/prod/services/web:80/proxy/admin", "", "", true, false},
		{"GET", "/api/v1/nodes/node-1/proxy/metrics", "", "", true, false},
		{"GET", "/api/v1/namespaces/prod/pods/x/../../services/web/proxy", "", "", true, false},
		{"GET", "/api/v1/namespaces/prod/pods/./web/portforward", "", "", true, false},
		{"GET", "/api/v1//namespaces/prod/pods", "", "", true, false},
		{"GET", "/api/v1/proxy/namespaces/prod/services/web", "", "", true, false},
		{"GET", "/version", "", "get --raw /version", false, false},
		{"GET", "/healthz", "verbose=1", "get --raw '/healthz?verbose=1'", false, false},
		{"GET", "/apis", "", "get --raw /apis", false, false},
		{"GET", "/apis/apps/v1", "", "get --raw /apis/apps/v1", false, false},
		{"GET", "/api/v1/namespaces/it's/pods", "", "get pods -n 'it'\\''s'", false, false},
	} {
		q, err := url.ParseQuery(c.query)
		if err != nil {
			t.Fatal(err)
		}
		got := describe(c.method, c.path, q)
		if (got.refused != "") != c.refused {
			t.Errorf("%s %s: refused %q", c.method, c.path, got.refused)
			continue
		}
		if c.refused {
			continue
		}
		if got.text != c.want || got.watch != c.watch {
			t.Errorf("%s %s?%s = %q (watch %v), want %q", c.method, c.path, c.query, got.text, got.watch, c.want)
		}
	}
}

func TestSplitPath(t *testing.T) {
	target, rest, ok := splitPath("/clusters/alice%23deploy@k8s/api/v1/pods")
	if !ok || target != "alice#deploy@k8s" || rest != "/api/v1/pods" {
		t.Fatalf("splitPath = %q %q %v", target, rest, ok)
	}
	for _, p := range []string{"/api/v1/pods", "/clusters/alice/api", "/clusters/%zz/api", "/clusters/"} {
		if _, _, ok := splitPath(p); ok {
			t.Errorf("splitPath(%q) accepted", p)
		}
	}
}
