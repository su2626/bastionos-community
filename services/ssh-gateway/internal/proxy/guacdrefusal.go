// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"strings"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/guac"
)

// Why a desktop that never appeared ended. The connection is then failed,
// not closed: nobody worked on the target.
const (
	reasonDesktopRefused = "target_refused"        // the target refused, or guacd could not tell why
	reasonDesktopSignIn  = "target_sign_in_failed" // name or password
	reasonDesktopDenied  = "target_access_denied"  // the account may not open a desktop
)

// guacd's status codes for an error it reports.
const (
	guacdUnauthorized = "769" // CLIENT_UNAUTHORIZED (0x0301)
	guacdForbidden    = "771" // CLIENT_FORBIDDEN (0x0303)
)

// guacdOutcome follows what guacd sends, to tell a desktop the target
// refused from one that ended.
type guacdOutcome struct{ drawn bool }

// see returns the reason the desktop ends with when in is an error that
// comes before anything was drawn on it, "" otherwise. guacd tells an error
// before it closes, and only the first one matters.
func (o *guacdOutcome) see(in guac.Instruction) string {
	layer := -1 // the argument that names the layer drawn on
	switch in.Opcode {
	case "img":
		layer = 2
	case "png", "jpeg", "webp", "cfill":
		layer = 1
	case "error":
		if o.drawn {
			return ""
		}
		if len(in.Args) >= 2 {
			switch in.Args[1] {
			case guacdUnauthorized:
				return reasonDesktopSignIn
			case guacdForbidden:
				return reasonDesktopDenied
			}
		}
		return reasonDesktopRefused
	}
	// Negative layers are buffers: the pointer is drawn there before the
	// desktop is.
	if layer >= 0 && len(in.Args) > layer && !strings.HasPrefix(in.Args[layer], "-") {
		o.drawn = true
	}
	return ""
}

// desktopFailed reports whether reason is that of a desktop that never
// appeared.
func desktopFailed(reason string) bool {
	return reason == reasonDesktopRefused || reason == reasonDesktopSignIn || reason == reasonDesktopDenied
}
