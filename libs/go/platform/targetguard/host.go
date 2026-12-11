// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package targetguard

import (
	"bufio"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"strings"
)

// hostAddresses are the addresses through which a gateway in a container
// reaches its own ports and the host that runs it (PT5-NET-01): its own
// interface addresses, which serve its internal listeners (health,
// metrics, web terminal or SQL workbench), and the gateways of its
// default routes, which are the container host on a Docker bridge.
// Loopback addresses are left to classify.
func hostAddresses() []netip.Addr {
	var out []netip.Addr
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				ip := p.Addr().Unmap()
				if !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
					out = append(out, ip)
				}
			}
		}
	}
	out = append(out, routeGateways("/proc/net/route", "/proc/net/ipv6_route")...)
	return out
}

// routeGateways reads the gateways of the default routes from Linux's
// routing tables; nothing where they cannot be read.
func routeGateways(v4, v6 string) []netip.Addr {
	var out []netip.Addr
	if f, err := os.Open(v4); err == nil { // #nosec G304 -- fixed /proc path, or a test file
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			// Iface Destination Gateway Flags …, little-endian hexadecimal.
			fields := strings.Fields(sc.Text())
			if len(fields) < 3 || fields[1] != "00000000" {
				continue
			}
			b, err := hex.DecodeString(fields[2])
			if err != nil || len(b) != 4 {
				continue
			}
			ip := netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})
			if !ip.IsUnspecified() {
				out = append(out, ip)
			}
		}
		_ = f.Close()
	}
	if f, err := os.Open(v6); err == nil { // #nosec G304 -- fixed /proc path, or a test file
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			// dest destlen src srclen nexthop …, big-endian hexadecimal.
			fields := strings.Fields(sc.Text())
			if len(fields) < 5 || fields[1] != "00" || strings.Trim(fields[0], "0") != "" {
				continue
			}
			b, err := hex.DecodeString(fields[4])
			if err != nil || len(b) != 16 {
				continue
			}
			ip := netip.AddrFrom16([16]byte(b))
			if !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() {
				out = append(out, ip)
			}
		}
		_ = f.Close()
	}
	return out
}
