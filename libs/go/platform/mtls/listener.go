// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 Lefeuvre IT Systems

package mtls

import (
	"crypto/tls"
	"net"
)

func newTLSListener(ln net.Listener, src *Source, allowed []string) net.Listener {
	return tls.NewListener(ln, src.ServerConfig(allowed...))
}
