// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package kube

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// TestRealCluster runs kubectl through the gateway against a real API
// server (scripts/kube-gateway-kind.sh sets it up on kind). It needs
// kubectl and BASTION_TEST_KUBE_SERVER (https://host:port),
// BASTION_TEST_KUBE_TOKEN (a service account's token),
// BASTION_TEST_KUBE_CA (the cluster's authority, PEM), and
// BASTION_TEST_KUBE_NAMESPACE with a running pod BASTION_TEST_KUBE_POD
// that has a shell.
func TestRealCluster(t *testing.T) {
	server := os.Getenv("BASTION_TEST_KUBE_SERVER")
	if server == "" {
		t.Skip("BASTION_TEST_KUBE_SERVER not set")
	}
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Fatal("kubectl is needed")
	}
	ns, pod := os.Getenv("BASTION_TEST_KUBE_NAMESPACE"), os.Getenv("BASTION_TEST_KUBE_POD")
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(u.Host)
	p, _ := strconv.Atoi(port)
	cp := &fakeCP{
		grant: dbcore.Grant{OrgID: "org", AssetName: "k8s", Address: host, Port: p, Username: "bastionos-ci",
			CredentialType: "token", ExpiresAt: time.Now().Add(time.Hour), CommandPolicies: []cmdpolicy.Rule{
				{ID: "p1", Name: "no rm", Version: 1, Priority: 1, Action: cmdpolicy.ActionDeny, Match: cmdpolicy.MatchRegex, Patterns: []string{`^rm\s+-rf`}},
			}},
		ended: map[string]string{}, policies: map[string]string{},
	}
	gwTLS := selfSigned(t)
	srv := &Server{CP: cp, Vault: fakeVault{secret: map[string]string{"token": os.Getenv("BASTION_TEST_KUBE_TOKEN"), "ca_certificate": os.Getenv("BASTION_TEST_KUBE_CA")}},
		TLS: gwTLS, Log: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))}
	// exec streams are recorded (ADR-0084): kubectl speaks WebSocket.
	rec := &fakeRecorder{}
	srv.Recorder = rec
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// The kubeconfig the console gives (web/src/lib/databases.ts).
	_, gwPort, _ := net.SplitHostPort(ln.Addr().String())
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gwTLS.Certificates[0].Certificate[0]})
	cfg := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: "bastionos-k8s"
  cluster:
    server: "https://localhost:%s/clusters/%s"
    certificate-authority-data: %s
users:
- name: %q
  user:
    token: "bdt_good"
contexts:
- name: "bastionos-k8s"
  context:
    cluster: "bastionos-k8s"
    user: %q
current-context: "bastionos-k8s"
`, gwPort, url.PathEscape(testTarget), base64.StdEncoding.EncodeToString(ca), testTarget, testTarget)
	path := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		rctx, rcancel := context.WithTimeout(ctx, 30*time.Second)
		defer rcancel()
		out, err := exec.CommandContext(rctx, kubectl, append([]string{"--kubeconfig", path}, args...)...).CombinedOutput() // #nosec G204 -- the test's own arguments
		return string(out), err
	}

	out, err := run("get", "pods", "-n", ns, "-o", "name")
	if err != nil || !strings.Contains(out, "pod/"+pod) {
		t.Fatalf("kubectl get pods: %v\n%s", err, out)
	}
	out, err = run("exec", "-n", ns, pod, "--", "id", "-un")
	if err != nil || strings.TrimSpace(out) == "" {
		t.Fatalf("kubectl exec: %v\n%s", err, out)
	}
	// What the user saw is what was recorded, once the stream is over.
	waitFor(t, func() bool {
		s := rec.all()
		if len(s) != 1 {
			return false
		}
		s[0].mu.Lock()
		defer s[0].mu.Unlock()
		return s[0].finished == 1
	})
	if s := rec.all()[0]; s.out.String() != out || !strings.HasSuffix(s.command, " -- id -un") {
		t.Fatalf("recorded %q for %q, kubectl printed %q", s.out.String(), s.command, out)
	}
	out, err = run("exec", "-n", ns, pod, "--", "rm", "-rf", "/tmp/x")
	if err == nil || !strings.Contains(out, "no rm") {
		t.Fatalf("kubectl exec rm -rf was not refused: %v\n%s", err, out)
	}
	out, err = run("get", "pods", "-n", ns, "--as", "system:admin")
	if err == nil || !strings.Contains(out, "Impersonation") {
		t.Fatalf("impersonation was not refused: %v\n%s", err, out)
	}
	out, err = run("port-forward", "-n", ns, "pod/"+pod, "0:80")
	if err == nil || !strings.Contains(out, "port-forward") {
		t.Fatalf("port-forward was not refused: %v\n%s", err, out)
	}
	// What the cluster's RBAC refuses stays refused.
	if out, err = run("get", "secrets", "-n", "kube-system"); err == nil {
		t.Fatalf("the service account read kube-system's secrets:\n%s", out)
	}

	_, cmds := cp.snapshot()
	// kubectl names the container of an exec: -c <container> may come
	// before the command.
	for _, want := range [][2]string{
		{"get pods -n " + ns, ""},
		{"exec pods/" + pod + " -n " + ns, " -- id -un"},
		{"exec pods/" + pod + " -n " + ns, " -- rm -rf /tmp/x"},
		{"get secrets -n kube-system", ""},
	} {
		found := false
		for _, c := range cmds {
			if strings.HasPrefix(c, want[0]) && strings.HasSuffix(c, want[1]) {
				found = true
			}
		}
		if !found {
			t.Errorf("no record %q...%q in %q", want[0], want[1], cmds)
		}
	}
	t.Logf("records: %q", cmds)
}
