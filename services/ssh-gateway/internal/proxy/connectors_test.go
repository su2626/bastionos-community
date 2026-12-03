// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// siteDialer plays the Enterprise build's links (ADR-0111): it reaches the
// site of connector "c1" only, refusing the destination deny.
type siteDialer struct {
	mu     sync.Mutex
	linked bool
	deny   string
	asked  []string
}

func (d *siteDialer) Dial(ctx context.Context, id, addr string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked = append(d.asked, id+" "+addr)
	switch {
	case !d.linked || id != "c1":
		return nil, ErrNoLink
	case addr == d.deny:
		return nil, fmt.Errorf("%w: %s", ErrConnectorRefused, addr)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
}

func connectorGrant(t *testing.T, target string) Grant {
	t.Helper()
	g := grantFor(t, target)
	g.Connector = &ConnectorRef{ID: "c1", Name: "site-lyon"}
	return g
}

func runID(t *testing.T, g *gateway) (string, string, error) {
	t.Helper()
	c, err := g.dial("alice#root@web-01", "alice-pw", "123456", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var out, errOut bytes.Buffer
	s := mustSession(t, c)
	s.Stdout, s.Stderr = &out, &errOut
	err = s.Run("id")
	return out.String(), errOut.String(), err
}

// A target of a zone reached through a site connector (ADR-0042): the
// gateway reaches it through the connector's site only, and checks the
// target's host key as its own.
func TestConnectorSession(t *testing.T) {
	targetKey := signer(t)
	target := targetServer(t, targetKey)
	site := &siteDialer{linked: true}
	g := startGateway(t, connectorGrant(t, target), func(s *Server) {
		s.Connectors = site
		s.Dial = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("the gateway reaches nothing of the site by itself")
		}
	})
	out, shown, err := runID(t, g)
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || exit.ExitStatus() != 3 || out != "ran: id" {
		t.Fatalf("run through the connector: %v %q %q", err, out, shown)
	}
	if g.cp.trusted != authorizedKey(targetKey) {
		t.Fatal("the target's host key was not checked as the target's")
	}
	if len(site.asked) != 1 || site.asked[0] != "c1 "+target {
		t.Fatalf("asked of the site: %v", site.asked)
	}
}

// Without a link to the connector on this replica (or without the
// Enterprise build's links at all), the user is told, and nothing is tried
// directly.
func TestConnectorNotConnected(t *testing.T) {
	for name, dialer := range map[string]ConnectorDialer{"no links": nil, "not linked": &siteDialer{}} {
		t.Run(name, func(t *testing.T) {
			direct := false
			g := startGateway(t, connectorGrant(t, targetServer(t, signer(t))), func(s *Server) {
				s.Connectors = dialer
				s.Dial = func(ctx context.Context, n, a string) (net.Conn, error) {
					direct = true
					return (&net.Dialer{}).DialContext(ctx, n, a)
				}
			})
			if _, shown, err := runID(t, g); err == nil || !strings.Contains(shown, "not connected to this gateway") {
				t.Fatalf("got %v %q", err, shown)
			}
			if r := waitEnd(t, g.cp); r != "failed:connector_not_connected" {
				t.Fatalf("end %q", r)
			}
			if direct || strings.Contains(g.cp.Calls(), "start") {
				t.Fatalf("went on: %s", g.cp.Calls())
			}
		})
	}
}

// What a connector refuses is told as such, and the gateway does not go
// around it.
func TestConnectorRefusesDestination(t *testing.T) {
	target := targetServer(t, signer(t))
	g := startGateway(t, connectorGrant(t, target), func(s *Server) { s.Connectors = &siteDialer{linked: true, deny: target} })
	if _, shown, err := runID(t, g); err == nil || !strings.Contains(shown, "does not allow this destination") {
		t.Fatalf("got %v %q", err, shown)
	}
	if r := waitEnd(t, g.cp); r != "failed:connector_refused" {
		t.Fatalf("end %q", r)
	}
}
