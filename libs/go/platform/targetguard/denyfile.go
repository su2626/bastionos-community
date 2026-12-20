// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package targetguard

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"time"
)

// fileWhat names the addresses of the deny file in refusals: in high
// availability, the control plane writes there the virtual IP and the
// addresses of the hosts that share it (ADR-0152).
const fileWhat = "a BastionOS high availability host or its virtual IP"

// fileCheck is how often the deny file is looked at again.
const fileCheck = 5 * time.Second

// denyFile is a file of addresses to refuse that another process keeps
// up to date (BASTION_TARGET_DENY_FILE): one IP address or CIDR per
// line, "#" comments. A missing file refuses nothing; a file that cannot
// be read keeps the addresses read before.
type denyFile struct {
	path     string
	checked  time.Time
	modTime  time.Time
	size     int64
	prefixes []netip.Prefix
}

// reload reads the file again when it changed since the last look and
// fileCheck passed. Called with g.mu held.
func (f *denyFile) reload(now time.Time) {
	if f == nil || f.path == "" || (!f.checked.IsZero() && now.Sub(f.checked) < fileCheck) {
		return
	}
	f.checked = now
	st, err := os.Stat(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		f.prefixes, f.modTime, f.size = nil, time.Time{}, 0
		return
	}
	if err != nil || (st.ModTime().Equal(f.modTime) && st.Size() == f.size) {
		return
	}
	// The path is the operator's setting.
	data, err := os.ReadFile(f.path) //nolint:gosec // G304: configured path
	if err != nil {
		return
	}
	f.prefixes, f.modTime, f.size = parseDenyFile(data), st.ModTime(), st.Size()
}

// parseDenyFile reads the IP addresses and CIDRs of a deny file; any
// other line is skipped.
func parseDenyFile(data []byte) []netip.Prefix {
	var out []netip.Prefix
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if p, err := netip.ParsePrefix(line); err == nil {
			out = append(out, netip.PrefixFrom(p.Addr().Unmap(), unmappedBits(p)).Masked())
			continue
		}
		if ip, err := netip.ParseAddr(line); err == nil {
			ip = ip.WithZone("").Unmap()
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return out
}

// DenyFile makes g refuse the addresses listed in path as well, read
// again as the file changes.
func (g *Guard) DenyFile(path string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.file = &denyFile{path: path}
	g.file.reload(time.Now())
}

// checkFile refuses ip when the deny file lists it.
func (g *Guard) checkFile(ip netip.Addr) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.file == nil {
		return nil
	}
	g.file.reload(time.Now())
	for _, p := range g.file.prefixes {
		if p.Contains(ip) {
			return &DeniedError{Address: ip.String(), Why: fileWhat}
		}
	}
	return nil
}
