// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package targetguard keeps the gateways from opening a target session to
// an address that is never a target (ADR-0119): the gateway's own
// loopback, the unspecified, link-local (cloud metadata services) and
// multicast ranges, and the services of the BastionOS stack itself.
// Private ranges (RFC 1918, unique local) are targets like any other: a
// bastion exists to reach them.
//
// The check runs on the IP address the socket connects to, after name
// resolution (net.Dialer.Control), so a name that resolves differently
// between a check and the connection (DNS rebinding) gains nothing.
package targetguard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ErrDenied is the error of every refusal (errors.Is).
var ErrDenied = errors.New("target address refused")

// ReasonDenied is the reason a gateway reports for a connection the guard
// refused.
const ReasonDenied = "target_address_refused"

// DeniedError tells what was refused and why.
type DeniedError struct {
	// Address is the host name or IP address refused.
	Address string
	// Why names the class of the address, for example "a loopback address".
	Why string
}

func (e *DeniedError) Error() string {
	return fmt.Sprintf("target address refused: %s is %s", e.Address, e.Why)
}

// Is makes errors.Is(err, ErrDenied) true.
func (e *DeniedError) Is(target error) bool { return target == ErrDenied }

// Message is what a client is told when the guard refused its target:
// not that the target cannot be reached now, which is not true.
const Message = "BastionOS does not connect to the address of this asset (a loopback, link-local or multicast address, or a service of BastionOS itself). Ask an administrator to correct the asset's address."

// MessageFor is Message when err is a refusal of the guard, fallback
// otherwise.
func MessageFor(err error, fallback string) string {
	if errors.Is(err, ErrDenied) {
		return Message
	}
	return fallback
}

// Reason is ReasonDenied when err is a refusal of the guard, fallback
// otherwise.
func Reason(err error, fallback string) string {
	if errors.Is(err, ErrDenied) {
		return ReasonDenied
	}
	return fallback
}

// classify names the class that makes ip unusable as a target, "" when
// none does. IPv4-mapped IPv6 addresses are read as their IPv4 address.
func classify(ip netip.Addr, allowLoopback bool) string {
	ip = ip.Unmap()
	switch {
	case ip.IsLoopback():
		if allowLoopback {
			return ""
		}
		return "a loopback address"
	case ip.IsUnspecified():
		return "the unspecified address"
	case ip.IsLinkLocalUnicast():
		return "a link-local address"
	case ip.IsMulticast():
		return "a multicast address"
	}
	return ""
}

// CheckHost refuses what can be told from an asset's address alone,
// before any resolution: an IP literal of a refused class, and localhost
// (or a name under it). It is the check made when an address is saved;
// host names are otherwise checked when a gateway connects.
func CheckHost(host string) error {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		if why := classify(ip.WithZone(""), false); why != "" {
			return &DeniedError{Address: host, Why: why}
		}
		return nil
	}
	if isLocalhost(host) {
		return &DeniedError{Address: host, Why: "a name of the loopback"}
	}
	return nil
}

func isLocalhost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// Guard dials targets, refusing the addresses that are not.
type Guard struct {
	// AllowLoopback lets targets on the loopback through: tests and
	// development on one machine only.
	AllowLoopback bool
	// Timeout bounds a connection attempt (10s by default); the context
	// of DialContext bounds it too.
	Timeout time.Duration
	// Lookup resolves a host name (net.DefaultResolver by default; tests
	// replace it).
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	names    map[string]string // refused host name, lower case -> what it is
	prefixes []deniedPrefix
	hosts    []deniedHost
	file     *denyFile

	mu      sync.Mutex
	learned []deniedHost // SetLearned
}

type deniedPrefix struct {
	prefix netip.Prefix
	what   string
}

type deniedHost struct {
	name string
	what string
	ips  []netip.Addr // last successful resolution
	// known: the name resolved once, or the resolver said it does not
	// exist. tried: the last attempt.
	known bool
	tried time.Time
	// optional: a service that may not run in this installation (a
	// premium module, the TLS front, the portal's entry, DenyIfPresent).
	// Its name is resolved as an absolute name, so that no search domain
	// of the host lends it a customer's address, and a failed resolution
	// never holds other connections back: a service that does not run
	// has no address to refuse.
	optional bool
	// fixed: an IP address, not a name to resolve.
	fixed bool
}

// refresh is how long the addresses of the denied host names are kept.
const refresh = 30 * time.Second

// Deny adds a destination to refuse: an IP address, a CIDR, a host name,
// or one of those within a URL or a host:port. what names it in refusals
// and logs ("the control plane"). A host name is refused by name, and by
// the addresses it resolves to, resolved again as they age. An empty or
// unreadable entry is an error.
func (g *Guard) Deny(entry, what string) error {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return errors.New("empty entry")
	}
	if p, err := netip.ParsePrefix(entry); err == nil {
		g.prefixes = append(g.prefixes, deniedPrefix{netip.PrefixFrom(p.Addr().Unmap(), unmappedBits(p)).Masked(), what})
		return nil
	}
	// A PostgreSQL URL may list several hosts (host1:5432,host2:5432,
	// ADR-0146): each is denied.
	if scheme, rest, ok := strings.Cut(entry, "://"); ok {
		authority, _, _ := strings.Cut(rest, "/")
		authority, _, _ = strings.Cut(authority, "?")
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			authority = authority[at+1:]
		}
		if strings.Contains(authority, ",") {
			for _, h := range strings.Split(authority, ",") {
				if err := g.Deny(scheme+"://"+h, what); err != nil {
					return err
				}
			}
			return nil
		}
	}
	host := hostOf(entry)
	if host == "" {
		return fmt.Errorf("%q: not an IP address, a CIDR, a host name or a URL", entry)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.WithZone("").Unmap()
		g.prefixes = append(g.prefixes, deniedPrefix{netip.PrefixFrom(ip, ip.BitLen()), what})
		return nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if g.names == nil {
		g.names = map[string]string{}
	}
	if _, ok := g.names[host]; ok {
		return nil
	}
	g.names[host] = what
	g.hosts = append(g.hosts, deniedHost{name: host, what: what})
	return nil
}

// DenyIfPresent adds a service of the stack that may not run in this
// installation, by host name: it is refused by name, and by the addresses
// the name resolves to (as an absolute name) while it runs. Unlike a name
// given to Deny, a name that does not resolve holds no connection back.
// An IP address or a CIDR is given to Deny.
func (g *Guard) DenyIfPresent(entry, what string) error {
	entry = strings.TrimSpace(entry)
	host := hostOf(entry)
	if host == "" {
		return g.Deny(entry, what)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return g.Deny(entry, what)
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if g.names == nil {
		g.names = map[string]string{}
	}
	if _, ok := g.names[host]; ok {
		return nil
	}
	g.names[host] = what
	g.hosts = append(g.hosts, deniedHost{name: host, what: what, optional: true, known: true})
	return nil
}

// SetLearned replaces the destinations learnt while the gateway runs (the
// recordings' storage chosen in the console, ADR-0166): URLs, host:port
// pairs, hosts or IP addresses. They are refused like those of
// DenyIfPresent: a name that does not resolve holds no connection back.
func (g *Guard) SetLearned(what string, entries ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	next := []deniedHost{}
	for _, e := range entries {
		host := strings.ToLower(strings.TrimSuffix(hostOf(strings.TrimSpace(e)), "."))
		if host == "" {
			continue
		}
		h := deniedHost{name: host, what: what, optional: true, known: true}
		if ip, err := netip.ParseAddr(host); err == nil {
			// Never resolved: its address is known.
			h.ips, h.fixed = []netip.Addr{ip.WithZone("").Unmap()}, true
		} else if i := slices.IndexFunc(g.learned, func(o deniedHost) bool { return o.name == host }); i >= 0 {
			h = g.learned[i] // with the addresses it resolved to
		}
		next = append(next, h)
	}
	g.learned = next
}

// SetLearned replaces what the installed guard learnt.
func SetLearned(what string, entries ...string) {
	if g := installed.Load(); g != nil {
		g.SetLearned(what, entries...)
	}
}

// named lists the denied host names, the learnt ones included (g.mu held).
func (g *Guard) named() []*deniedHost {
	out := make([]*deniedHost, 0, len(g.hosts)+len(g.learned))
	for i := range g.hosts {
		out = append(out, &g.hosts[i])
	}
	for i := range g.learned {
		out = append(out, &g.learned[i])
	}
	return out
}

func unmappedBits(p netip.Prefix) int {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return p.Bits() - 96
	}
	return p.Bits()
}

// hostOf extracts the host of a URL, a host:port or a bare host.
func hostOf(s string) string {
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		return u.Hostname()
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	if s == "" || strings.ContainsAny(s, "/ @?#") {
		return ""
	}
	return s
}

// Denied lists what Deny added, for the log line at startup.
func (g *Guard) Denied() []string {
	var out []string
	for _, p := range g.prefixes {
		out = append(out, p.prefix.String())
	}
	for _, h := range g.hosts {
		out = append(out, h.name)
	}
	return out
}

func (g *Guard) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if g.Lookup != nil {
		return g.Lookup(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// retry is how long a denied host name whose resolution failed waits
// before another attempt, and lookupTimeout bounds each attempt.
const (
	retry         = time.Second
	lookupTimeout = 2 * time.Second
)

// resolve refreshes the addresses of the denied host names that aged.
// Each name has its own deadline, apart from the caller's context: a
// cancelled dial does not leave a name unresolved. A name that fails to
// resolve keeps its last addresses; one that never resolved stays
// unknown, and is tried again at the next dial (see unknown). Only the
// resolver's answer that the name does not exist counts as "no address".
func (g *Guard) resolve() {
	g.mu.Lock()
	defer g.mu.Unlock()
	type answer struct {
		ips []netip.Addr
		err error
	}
	var due []*deniedHost
	for _, h := range g.named() {
		if h.fixed {
			continue
		}
		wait := refresh
		if !h.known {
			wait = retry
		}
		if !h.tried.IsZero() && time.Since(h.tried) < wait {
			continue
		}
		due = append(due, h)
	}
	// The names are resolved together: each lookup has its own deadline,
	// and a resolver that does not answer costs one deadline, not one per
	// name.
	answers := make([]answer, len(due))
	var wg sync.WaitGroup
	for k, h := range due {
		name := h.name
		if h.optional {
			name += "."
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
			defer cancel()
			ips, err := g.lookup(ctx, name)
			answers[k] = answer{ips, err}
		}()
	}
	wg.Wait()
	now := time.Now()
	for k, h := range due {
		ips, err := answers[k].ips, answers[k].err
		h.tried = now
		var dns *net.DNSError
		switch {
		case err == nil && len(ips) > 0:
			for j := range ips {
				ips[j] = ips[j].WithZone("").Unmap()
			}
			h.ips, h.known = ips, true
		case err == nil, errors.As(err, &dns) && dns.IsNotFound, h.optional:
			// No such name here: nothing to refuse by address. Addresses
			// seen before are kept.
			h.known = true
		}
	}
}

// unknown refuses every direct connection while the addresses of a denied
// host name were never learnt (resolver out of reach): without them an
// IP address cannot be told from that service's.
func (g *Guard) unknown(address string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, h := range g.hosts {
		if !h.known {
			return &DeniedError{Address: address, Why: "not checkable: the address of " + h.what + " (" + h.name + ") could not be resolved yet"}
		}
	}
	return nil
}

// CheckIP refuses an IP address of a refused class, in a denied range or
// held by a denied host.
func (g *Guard) CheckIP(ip netip.Addr) error {
	ip = ip.WithZone("").Unmap()
	if why := classify(ip, g.AllowLoopback); why != "" {
		return &DeniedError{Address: ip.String(), Why: why}
	}
	if g.AllowLoopback && ip.IsLoopback() {
		// Development on one machine: the stack's services are on the
		// loopback too, and so are the targets.
		return nil
	}
	if err := g.unknown(ip.String()); err != nil {
		return err
	}
	for _, p := range g.prefixes {
		if p.prefix.Contains(ip) {
			return &DeniedError{Address: ip.String(), Why: p.what}
		}
	}
	if err := g.checkFile(ip); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, h := range g.named() {
		for _, x := range h.ips {
			if x == ip {
				return &DeniedError{Address: ip.String(), Why: h.what + " (" + h.name + ")"}
			}
		}
	}
	return nil
}

// Check refuses a host before any connection: by name, or as CheckIP for
// an IP literal. A host name that passes is still checked on the address
// it resolves to when DialContext connects.
func (g *Guard) Check(host string) error {
	host = strings.Trim(host, "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		return g.CheckIP(ip)
	}
	if isLocalhost(host) && !g.AllowLoopback {
		return &DeniedError{Address: host, Why: "a name of the loopback"}
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if what, ok := g.names[name]; ok {
		return &DeniedError{Address: host, Why: what}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, h := range g.learned {
		if h.name == name {
			return &DeniedError{Address: host, Why: h.what}
		}
	}
	return nil
}

// DialContext connects to a target like net.Dialer.DialContext, unless
// the guard refuses its address: the error is then a *DeniedError.
func (g *Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	g.resolve()
	if err := g.Check(host); err != nil {
		return nil, err
	}
	timeout := g.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	// The refusal of Control, kept apart: the dialer may wrap or replace
	// it when several addresses are tried.
	var denied atomic.Pointer[DeniedError]
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return &DeniedError{Address: address, Why: "not an IP address"}
			}
			if err := g.CheckIP(ap.Addr()); err != nil {
				var de *DeniedError
				if errors.As(err, &de) {
					if de.Address != host {
						de.Address = host + " (" + de.Address + ")"
					}
					denied.CompareAndSwap(nil, de)
				}
				return err
			}
			return nil
		}}
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		if de := denied.Load(); de != nil {
			return nil, de
		}
		return nil, err
	}
	return c, nil
}

// installed is the guard of the process: the one a gateway's setup made.
var installed atomic.Pointer[Guard]

// unset serves until a guard is installed (unit tests, whose targets
// listen on the loopback): everything refused but the loopback.
var unset = &Guard{AllowLoopback: true}

// Install makes g the guard of DialContext for the whole process.
func Install(g *Guard) { installed.Store(g) }

// Default is the installed guard.
func Default() *Guard {
	if g := installed.Load(); g != nil {
		return g
	}
	return unset
}

// DialContext dials with the installed guard. It is the default dialer of
// every gateway server that connects to targets directly.
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return Default().DialContext(ctx, network, addr)
}

// Settings is what a gateway knows of its own stack and of its operator's
// wishes.
type Settings struct {
	// Internal maps what a service is ("the control plane") to where the
	// gateway reaches it: URLs, host:port pairs or hosts. Empty values
	// are skipped.
	Internal map[string][]string
	// Deny is the operator's list (BASTION_TARGET_DENY): IP addresses,
	// CIDRs and host names.
	Deny []string
	// AllowLoopback is BASTION_TARGET_ALLOW_LOOPBACK.
	AllowLoopback bool
	// Host lists the gateway's own addresses and its container host
	// (BASTION_TARGET_DENY_HOST, hostAddresses), refused as targets.
	Host []netip.Addr
	// IfPresent lists the services of the stack that may not run here
	// (BASTION_TARGET_DENY_IF_PRESENT): premium modules, the TLS front,
	// the portal's entry. See DenyIfPresent.
	IfPresent []string
	// DenyFile is BASTION_TARGET_DENY_FILE: a file of addresses to refuse
	// that the control plane keeps (the high availability hosts and their
	// virtual IP, ADR-0152), read again as it changes.
	DenyFile string
}

// New builds a guard from settings. It logs what it refuses, and warns
// when the loopback is allowed. An unreadable entry of Deny is an error;
// an unreadable internal address is skipped (its own setting reports it).
func New(s Settings, log *slog.Logger) (*Guard, error) {
	g := &Guard{AllowLoopback: s.AllowLoopback}
	for what, addrs := range s.Internal {
		for _, a := range addrs {
			if strings.TrimSpace(a) == "" {
				continue
			}
			_ = g.Deny(a, what)
		}
	}
	for _, ip := range s.Host {
		_ = g.Deny(ip.String(), "the gateway itself or its container host")
	}
	for _, d := range s.Deny {
		if err := g.Deny(d, "refused by BASTION_TARGET_DENY"); err != nil {
			return nil, fmt.Errorf("BASTION_TARGET_DENY: %w", err)
		}
	}
	for _, d := range s.IfPresent {
		if err := g.DenyIfPresent(d, "a BastionOS service ("+hostOf(strings.TrimSpace(d))+")"); err != nil {
			return nil, fmt.Errorf("BASTION_TARGET_DENY_IF_PRESENT: %w", err)
		}
	}
	if s.DenyFile != "" {
		g.DenyFile(s.DenyFile)
	}
	if log != nil {
		log.Info("target address guard: loopback, unspecified, link-local and multicast addresses are refused as targets, and these destinations",
			"denied", g.Denied(), "deny_file", s.DenyFile)
		if g.AllowLoopback {
			log.Warn("BASTION_TARGET_ALLOW_LOOPBACK is set: targets on the gateway's loopback are allowed. For tests and development only, never in production")
		}
	}
	return g, nil
}

// internalKeys are the settings (BASTION_<key>) that tell a service of
// the stack where another one is. A gateway holds only some of them; the
// others cost nothing to read.
var internalKeys = []struct{ key, what string }{
	{"CONTROLPLANE_URL", "the BastionOS control plane"},
	{"CONTROLPLANE_INTERNAL_URL", "the BastionOS control plane"},
	{"OPENBAO_ADDR", "the BastionOS secret store"},
	{"S3_ENDPOINT", "the BastionOS object storage"},
	{"DATABASE_URL", "the BastionOS database"},
	{"NATS_URL", "the BastionOS message bus"},
	{"VALKEY_URL", "the BastionOS cache"},
	{"REDIS_URL", "the BastionOS cache"},
	{"SSH_GUACD_ADDR", "the BastionOS desktop service"},
	{"SSH_BROWSER_ADDR", "the BastionOS browser service"},
	{"GATEWAY_PEER_URL", "a BastionOS gateway"},
}

// Setup builds the guard of a gateway from its configuration and installs
// it for the process:
//
//   - what the gateway is configured to reach of its own stack is refused
//     as a target: the hosts of BASTION_CONTROLPLANE_URL,
//     BASTION_CONTROLPLANE_INTERNAL_URL, BASTION_OPENBAO_ADDR,
//     BASTION_S3_ENDPOINT, BASTION_SSH_GUACD_ADDR, BASTION_SSH_BROWSER_ADDR, BASTION_GATEWAY_PEER_URL
//     and of each BASTION_DEPENDENCIES entry (and BASTION_DATABASE_URL,
//     BASTION_NATS_URL, BASTION_VALKEY_URL, BASTION_REDIS_URL when set);
//   - BASTION_TARGET_DENY: more to refuse, a comma-separated list of IP
//     addresses, CIDRs and host names (the services of the stack the
//     gateway is not configured with: its database, cache, message bus);
//   - BASTION_TARGET_DENY_HOST (false; true in the Compose file): refuse
//     the gateway's own interface addresses (its internal listeners) and
//     the gateways of its default routes (on a Docker bridge, the host
//     that runs the stack). Off where a gateway shares the host's network
//     and its router is a target;
//   - BASTION_TARGET_DENY_IF_PRESENT: the services of the stack that may
//     not run in this installation (premium modules, the TLS front, the
//     portal's entry, the retention jobs), by host name: refused while
//     they run, and holding nothing back when they do not (DenyIfPresent);
//   - BASTION_HA_NODES, BASTION_HA_WITNESS (name=address, "everything
//     included"): the high availability hosts are refused;
//   - BASTION_TARGET_DENY_FILE: a file of IP addresses and CIDRs to
//     refuse, read again as it changes; in high availability the control
//     plane writes the virtual IP and its hosts there (ADR-0152);
//   - BASTION_TARGET_ALLOW_LOOPBACK (false): allow targets on the
//     gateway's loopback. For tests and development only.
func Setup(cfg interface {
	String(key, def string) string
	List(key string) []string
	Bool(key string, def bool) bool
	Fail(format string, args ...any)
}, log *slog.Logger) *Guard {
	s := Settings{Internal: map[string][]string{}, Deny: cfg.List("TARGET_DENY"), IfPresent: cfg.List("TARGET_DENY_IF_PRESENT"), AllowLoopback: cfg.Bool("TARGET_ALLOW_LOOPBACK", false),
		DenyFile: cfg.String("TARGET_DENY_FILE", "")}
	for _, k := range internalKeys {
		if v := cfg.String(k.key, ""); v != "" {
			s.Internal[k.what] = append(s.Internal[k.what], v)
		}
	}
	if cfg.Bool("TARGET_DENY_HOST", false) {
		s.Host = hostAddresses()
	}
	// The hosts of "everything included" (name=address, the witness
	// among them, ADR-0146): none is a target (ADR-0152).
	for _, item := range append(cfg.List("HA_NODES"), cfg.String("HA_WITNESS", "")) {
		if name, addr, ok := strings.Cut(item, "="); ok && addr != "" {
			what := "a BastionOS high availability host (" + name + ")"
			s.Internal[what] = append(s.Internal[what], addr)
		}
	}
	for _, item := range cfg.List("DEPENDENCIES") {
		if name, addr, ok := strings.Cut(item, "="); ok && addr != "" {
			what := "a BastionOS service (" + name + ")"
			s.Internal[what] = append(s.Internal[what], addr)
		}
	}
	g, err := New(s, log)
	if err != nil {
		cfg.Fail("%s", err.Error())
		g, _ = New(Settings{Internal: s.Internal, DenyFile: s.DenyFile}, nil)
	}
	Install(g)
	return g
}
