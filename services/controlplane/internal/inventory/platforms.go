// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/su2626/bastionos/libs/go/platform/targetguard"
)

// Category groups platforms by how sessions reach them.
const (
	CategoryHost     = "host"
	CategoryNetwork  = "network"
	CategoryDatabase = "database"
	CategoryCluster  = "cluster"
	// CategoryWeb is a web interface of administration (ADR-0125).
	CategoryWeb = "web"
)

// Protocol is a protocol an asset is reached with, on one port.
type Protocol struct {
	Name string
	Port int
}

// Platform describes a kind of target: the protocols it accepts and their
// default ports. Platforms are defined in code, so an upgrade can add one
// without a data migration; custom platforms come later (backlog).
type Platform struct {
	ID          string
	DisplayName string
	Category    string
	// Protocols lists the accepted protocols with their default ports; the
	// first ones, up to Defaults, are given to a new asset that names none.
	Protocols []Protocol
	Defaults  int
}

var platforms = []Platform{
	{ID: "linux", DisplayName: "Linux", Category: CategoryHost, Protocols: []Protocol{{"ssh", 22}, {"vnc", 5900}, {ProtocolWeb, 443}}, Defaults: 1},
	{ID: "unix", DisplayName: "Unix", Category: CategoryHost, Protocols: []Protocol{{"ssh", 22}, {"telnet", 23}, {"vnc", 5900}, {ProtocolWeb, 443}}, Defaults: 1},
	{ID: "macos", DisplayName: "macOS", Category: CategoryHost, Protocols: []Protocol{{"ssh", 22}, {"vnc", 5900}}, Defaults: 1},
	{ID: "windows", DisplayName: "Windows", Category: CategoryHost, Protocols: []Protocol{{"rdp", 3389}, {"ssh", 22}, {ProtocolWeb, 443}}, Defaults: 1},
	{ID: "network", DisplayName: "Network device", Category: CategoryNetwork, Protocols: []Protocol{{"ssh", 22}, {"telnet", 23}, {ProtocolWeb, 443}}, Defaults: 1},
	// A web interface of administration only (ADR-0125): a hypervisor's,
	// a server's management controller (iDRAC, iLO), a firewall's, a NAS's.
	{ID: "web", DisplayName: "Web interface", Category: CategoryWeb, Protocols: []Protocol{{ProtocolWeb, 443}}, Defaults: 1},
	{ID: "postgresql", DisplayName: "PostgreSQL", Category: CategoryDatabase, Protocols: []Protocol{{"postgresql", 5432}}, Defaults: 1},
	{ID: "mysql", DisplayName: "MySQL", Category: CategoryDatabase, Protocols: []Protocol{{"mysql", 3306}}, Defaults: 1},
	{ID: "mariadb", DisplayName: "MariaDB", Category: CategoryDatabase, Protocols: []Protocol{{"mysql", 3306}}, Defaults: 1},
	// ClickHouse through its MySQL interface (ADR-0100).
	{ID: "clickhouse", DisplayName: "ClickHouse", Category: CategoryDatabase, Protocols: []Protocol{{"mysql", 9004}}, Defaults: 1},
	{ID: "sqlserver", DisplayName: "SQL Server", Category: CategoryDatabase, Protocols: []Protocol{{"sqlserver", 1433}}, Defaults: 1},
	{ID: "oracle", DisplayName: "Oracle Database", Category: CategoryDatabase, Protocols: []Protocol{{"oracle", 1521}}, Defaults: 1},
	{ID: "mongodb", DisplayName: "MongoDB", Category: CategoryDatabase, Protocols: []Protocol{{"mongodb", 27017}}, Defaults: 1},
	{ID: "redis", DisplayName: "Redis / Valkey", Category: CategoryDatabase, Protocols: []Protocol{{"redis", 6379}}, Defaults: 1},
	{ID: "kubernetes", DisplayName: "Kubernetes", Category: CategoryCluster, Protocols: []Protocol{{"kubernetes", 6443}}, Defaults: 1},
}

// Platforms returns the built-in platforms.
func Platforms() []Platform {
	out := make([]Platform, len(platforms))
	copy(out, platforms)
	return out
}

// PlatformByID returns a built-in platform.
func PlatformByID(id string) (Platform, bool) {
	for _, p := range platforms {
		if p.ID == id {
			return p, true
		}
	}
	return Platform{}, false
}

// protocols validates the protocols of an asset on p: each accepted by the
// platform, at most once, on a valid port. None selects the defaults.
func (p Platform) protocols(in []Protocol) ([]Protocol, bool) {
	if len(in) == 0 {
		return append([]Protocol(nil), p.Protocols[:p.Defaults]...), true
	}
	seen := map[string]bool{}
	for _, x := range in {
		if seen[x.Name] || x.Port < 1 || x.Port > 65535 || !p.accepts(x.Name) {
			return nil, false
		}
		seen[x.Name] = true
	}
	return in, true
}

func (p Platform) accepts(name string) bool {
	for _, x := range p.Protocols {
		if x.Name == name {
			return true
		}
	}
	return false
}

var hostLabelRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// normalizeAddress accepts an IP address or a DNS host name, without port,
// scheme or path, and returns it in canonical form (lower case, no
// trailing dot, IPv6 zone refused). Gateways connect to this address only:
// never to a host name a user supplies at connection time (ADR-0005).
//
// An address that is never a target is refused (ADR-0119): the loopback
// (127.0.0.0/8, ::1), the unspecified addresses (0.0.0.0, ::), link-local
// addresses (169.254.0.0/16, where cloud metadata services answer, and
// fe80::/10), multicast, their IPv4-mapped IPv6 forms, and localhost or a
// name under it. Private ranges are targets like any other. A host name
// is checked again on what it resolves to when a gateway connects.
func normalizeAddress(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.Zone() != "" || targetguard.CheckHost(s) != nil {
			return "", false
		}
		return ip.String(), true
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if targetguard.CheckHost(s) != nil {
		return "", false
	}
	if s == "" || len(s) > 253 {
		return "", false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if !hostLabelRE.MatchString(l) {
			return "", false
		}
	}
	// A name made of digits and dots only would be read as an IPv4 address
	// by some resolvers.
	if strings.Trim(s, "0123456789.") == "" {
		return "", false
	}
	return s, true
}

// Rotation methods: how a gateway changes the password of an account,
// chosen by its asset's platform (ADR-0139).
const (
	// RotationPasswd: passwd over SSH, keys in authorized_keys (ADR-0070,
	// ADR-0085).
	RotationPasswd = "passwd"
	// RotationWindows: PowerShell over OpenSSH for Windows.
	RotationWindows = "windows"
	// RotationDatabase: a statement of the server's own dialect, made by
	// the database gateway.
	RotationDatabase = "database"
)

// RotationMethod returns how the passwords of accounts of platform are
// rotated, "" when they are not (web interfaces, Kubernetes, Redis,
// ClickHouse, and Oracle Database, whose accounts sign in to a service the
// asset does not name).
func RotationMethod(platform string) string {
	switch platform {
	case "linux", "unix", "macos", "network":
		return RotationPasswd
	case "windows":
		return RotationWindows
	case "postgresql", "mysql", "mariadb", "sqlserver", "mongodb":
		return RotationDatabase
	}
	return ""
}

// RotationProtocol is the protocol a rotation of an account of platform
// signs in with, the one the access decision is made for: the database
// protocol of a database platform, ssh otherwise.
func RotationProtocol(platform string) string {
	if RotationMethod(platform) == RotationDatabase {
		if p, ok := PlatformByID(platform); ok {
			return p.Protocols[0].Name
		}
	}
	return "ssh"
}
