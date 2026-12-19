// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// proxyHostsTTL is how long the addresses of a named proxy are kept: a
// container that is replaced comes back under a new address.
const proxyHostsTTL = 10 * time.Second

// ProxyHosts are reverse proxies trusted by name (BASTION_TRUSTED_PROXIES):
// each name stands for the addresses it resolves to now. In Compose the
// names are the stack's own services, so that only they are believed, not
// every client of a private range.
type ProxyHosts struct {
	Names []string
	// Lookup resolves a name; nil: the system resolver.
	Lookup func(ctx context.Context, name string) ([]netip.Addr, error)

	mu    sync.Mutex
	addrs map[string][]netip.Addr
	next  time.Time
}

// ValidProxyHost reports whether s can be a host name of
// BASTION_TRUSTED_PROXIES: letters, digits, '-', '_' and '.', as service
// and DNS names are, with a letter at least (a mistyped address is not a
// name).
func ValidProxyHost(s string) bool {
	if s == "" || len(s) > 253 || strings.HasPrefix(s, "-") || strings.HasPrefix(s, ".") {
		return false
	}
	letter := false
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letter = true
		case c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return letter
}

// Contains reports whether a is an address of one of the names now. A
// name that no longer exists is trusted no more; when the resolver cannot
// be reached, the last addresses are kept.
func (p *ProxyHosts) Contains(a netip.Addr) bool {
	if p == nil || len(p.Names) == 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if now := time.Now(); !now.Before(p.next) {
		p.refresh()
		p.next = time.Now().Add(proxyHostsTTL)
	}
	a = a.Unmap()
	for _, addrs := range p.addrs {
		for _, known := range addrs {
			if known == a {
				return true
			}
		}
	}
	return false
}

func (p *ProxyHosts) refresh() {
	lookup := p.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		}
	}
	if p.addrs == nil {
		p.addrs = make(map[string][]netip.Addr, len(p.Names))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, name := range p.Names {
		found, err := lookup(ctx, name)
		var dnsErr *net.DNSError
		switch {
		case err == nil:
			for i := range found {
				found[i] = found[i].Unmap().WithZone("")
			}
			p.addrs[name] = found
		case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			delete(p.addrs, name)
		}
	}
}
