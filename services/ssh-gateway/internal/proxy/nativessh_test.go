// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"strings"
	"testing"
)

// A native SSH client opened by the BastionOS client gives a ticket of the
// console as its login name (ADR-0130): no password, no second factor, no
// session of its own; the ticket opens once.
func TestNativeSSHTicket(t *testing.T) {
	gr := grantFor(t, targetServer(t, signer(t)))
	gr.Mode = "ssh"
	g := startGateway(t, gr)
	c, err := g.dial(nativeTicket, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	// The test target answers "ran: <command>" and exits with 3.
	out, err := sess.Output("uptime")
	if string(out) != "ran: uptime" {
		t.Fatalf("command through a native ticket: %q %v", out, err)
	}
	_ = c.Close()
	waitEnd(t, g.cp)
	if calls := g.cp.Calls(); strings.Contains(calls, "login") || strings.Contains(calls, "mfa") || !strings.Contains(calls, "terminal") {
		t.Fatalf("calls %s", calls)
	}
	// Used: refused the second time.
	if _, err := g.dial(nativeTicket, "", "", nil); err == nil {
		t.Fatal("a used ticket opened a second connection")
	}
}

// Only shells and files open through a native SSH client: a desktop's, an
// ad hoc command's or a Telnet ticket is refused, as is a shell without
// connect.
func TestNativeSSHTicketRefusals(t *testing.T) {
	for name, edit := range map[string]func(*Grant){
		"desktop":         func(g *Grant) { g.Mode = "rdp" },
		"ad hoc command":  func(g *Grant) { g.Mode = "exec"; g.Command = "id" },
		"telnet":          func(g *Grant) { g.Mode = "telnet"; g.Protocol = "telnet" },
		"shell, no right": func(g *Grant) { g.Mode = "ssh"; g.Actions = []string{"download"} },
		"files, no right": func(g *Grant) { g.Mode = "sftp"; g.Actions = []string{"connect"} },
	} {
		t.Run(name, func(t *testing.T) {
			gr := grantFor(t, targetServer(t, signer(t)))
			edit(&gr)
			g := startGateway(t, gr)
			if c, err := g.dial(nativeTicket, "", "", nil); err == nil {
				_ = c.Close()
				t.Fatal("connection opened")
			}
			if r := waitEnd(t, g.cp); r == "" {
				t.Fatal("no end reported")
			}
		})
	}
}
