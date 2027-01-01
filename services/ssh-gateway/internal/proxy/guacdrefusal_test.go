// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/guac"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/rdpsrv/rdptest"
)

// What guacd sends before a target refuses: the pointer, on a buffer.
const beforeDesktop = "4.size,1.0,4.1024,3.768;3.img,1.1,2.15,2.-1,9.image/png,1.0,1.0;4.sync,3.123;"

func TestDesktopTargetRefuses(t *testing.T) {
	refused := guac.New("error", "Server refused connection (wrong security type?)", "519").String()
	for name, c := range map[string]struct{ sent, want string }{
		"refused":     {beforeDesktop + refused, "failed:" + reasonDesktopRefused},
		"credentials": {beforeDesktop + guac.New("error", "Authentication failure", "769").String(), "failed:" + reasonDesktopSignIn},
		"no right":    {beforeDesktop + guac.New("error", "Insufficient privileges.", "771").String(), "failed:" + reasonDesktopDenied},
		// Once the desktop was there, an error is only how it ends.
		"later": {beforeDesktop + "5.cfill,2.15,1.0,1.0,1.0,1.0,3.255;" + refused, reasonGuacdClosed},
	} {
		t.Run(name, func(t *testing.T) {
			taddr, _ := desktopTarget(t)
			gr := grantFor(t, taddr)
			gr.Mode, gr.Username = "vnc", "viewer"
			// guacd closes after the error.
			gd := startGuacd(t, c.sent+"10.disconnect;")
			gd.closing.Store(true)
			url, cp := startWeb(t, gr, func(s *Server) { s.Guacd = gd.addr })
			ws, err := dialWeb(t, url, nil)
			if err != nil {
				t.Fatal(err)
			}
			ws.send(webMessage{Type: "start", Ticket: "ticket-ok", Width: 1024, Height: 768})
			var shown strings.Builder
			for {
				m := ws.next(&shown)
				if m.Type != "exit" {
					continue
				}
				if want := strings.TrimPrefix(c.want, "failed:"); m.Reason != want {
					t.Errorf("exit %q, want %q", m.Reason, want)
				}
				break
			}
			if !strings.Contains(shown.String(), "5.error,") {
				t.Error("the browser was not told of the error")
			}
			if r := waitEnd(t, cp); r != c.want {
				t.Errorf("end %q, want %q", r, c.want)
			}
		})
	}
	t.Run("native", func(t *testing.T) {
		taddr, _ := desktopTarget(t)
		gr := grantFor(t, taddr)
		gr.Mode, gr.Username = "vnc", "viewer"
		gd := startGuacd(t, beforeDesktop+refused)
		addr, cp := startRDP(t, gr, func(s *Server) { s.Guacd = gd.addr })
		// The client may see the refusal while it still opens.
		if cl, err := rdptest.Dial(addr, rdptest.Options{User: nativeTicket, Width: 800, Height: 600, Bpp: 32}); err == nil {
			t.Cleanup(func() { _ = cl.Close() })
		}
		if r := waitEnd(t, cp); r != "failed:"+reasonDesktopRefused {
			t.Errorf("end %q", r)
		}
	})
}
