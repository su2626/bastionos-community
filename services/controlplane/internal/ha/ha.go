// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package ha is the contract of joining a host to a highly available
// installation (ADR-0144). The implementation is the Enterprise build's
// (bastionos-premium); the Community build holds none and the API then
// answers as for an installation of one host.
package ha

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/panicmode"
)

// Role is what a host runs: all the services, or only the witness.
type Role string

// The roles.
const (
	// RoleFull runs every service.
	RoleFull Role = "full"
	// RoleWitness runs the witness only.
	RoleWitness Role = "witness"
)

// NodeState is how a host looks from the control plane.
type NodeState string

const (
	// StateActive holds the control plane's lease.
	StateActive NodeState = "active"
	// StateStandby is heard from and waits for the lease.
	StateStandby NodeState = "standby"
	// StateWitness is a witness heard from.
	StateWitness NodeState = "witness"
	// StateSilent has not been heard from for over SilentAfter.
	StateSilent NodeState = "silent"
)

// SilentAfter is how long a host may stay unheard before it shows silent.
const SilentAfter = time.Minute

// JoinStatus is where a join stands.
type JoinStatus string

const (
	// JoinToken is a token not used yet.
	JoinToken JoinStatus = "token"
	// JoinRequested is a host that asked: compare the pairing code.
	JoinRequested JoinStatus = "requested"
	// JoinAccepted is accepted by an administrator, delivery pending.
	JoinAccepted JoinStatus = "accepted"
)

// TokenTTL is how long a join token may be used.
const TokenTTL = 15 * time.Minute

// TokenPrefix starts every join token.
const TokenPrefix = "bosj_"

var nodeName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

// ValidNode reports whether n may name a host (BASTION_NODE).
func ValidNode(n string) bool { return nodeName.MatchString(n) }

// Node is a host of the installation.
type Node struct {
	Name     string
	Role     Role
	State    NodeState
	Version  string
	JoinedAt *time.Time
	LastSeen time.Time
}

// Join is a token and, once used, the host's request.
type Join struct {
	ID          uuid.UUID
	Node        string
	Role        Role
	Status      JoinStatus
	PairingCode string // "" until the host asks
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// Issued is a new join token, shown once.
type Issued struct {
	Join    Join
	Token   string
	Command string // to paste on the new host
}

// Sealed is the shared files, a tar archive, encrypted to the host's
// X25519 key: X25519, HKDF-SHA256, AES-256-CBC then HMAC-SHA256 over the
// IV and the ciphertext (openssl alone opens it). Each part base64url.
type Sealed struct {
	EphemeralKey string
	IV           string
	Ciphertext   string
	MAC          string
}

// Actor is who acts in the console, for the audit.
type Actor struct {
	User iam.User
	// Session is the console session acting.
	Session uuid.UUID
	// Method is the second factor that confirmed the action, "" for none;
	// Proof marks its code used and must be committed with the action.
	Method string
	Proof  panicmode.Proof
	// Client is the caller's address.
	Client string
}

var (
	// ErrNotFound is no such join or host.
	ErrNotFound = errors.New("ha: not found")
	// ErrNodeTaken is a name a host or a pending join already has.
	ErrNodeTaken = errors.New("ha: node name taken")
	// ErrNotPending is a join not waiting for an acceptance.
	ErrNotPending = errors.New("ha: join not pending")
	// ErrToken is a token unknown, used, expired or not this join's.
	ErrToken = errors.New("ha: invalid join token")
	// ErrWaiting is a join waiting for an administrator.
	ErrWaiting = errors.New("ha: join waiting")
	// ErrRefused is a join an administrator refused.
	ErrRefused = errors.New("ha: join refused")
	// ErrGone is a bundle delivered already, or a join expired.
	ErrGone = errors.New("ha: join gone")
	// ErrNoBundle means no host published the shared files to OpenBao yet
	// (bastionos apply with BASTION_HA_HOSTS=yes).
	ErrNoBundle = errors.New("ha: no shared files published")
	// ErrNoStandby means no other full host was heard within SilentAfter, so
	// handing the active role over would leave none.
	ErrNoStandby = errors.New("ha: no standby host")
	// ErrUnknownNode means a virtual IP names a host that is not a full host
	// of the installation.
	ErrUnknownNode = errors.New("ha: unknown full host")
)

// VIPHost is one full host carrying the virtual IP (ADR-0145).
type VIPHost struct {
	Node string
	// Interface carries the address, e.g. eth0.
	Interface string
	// Address is the host's own IPv4 on that interface, the VRRP unicast
	// source and peer.
	Address string
}

// VIP is the virtual IP the full hosts share: keepalived on each machine
// holds it where the control plane is ready.
type VIP struct {
	// Address is the IPv4 with its prefix, e.g. 192.0.2.10/24.
	Address  string
	RouterID int
	Hosts    []VIPHost
}

var ifaceName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)

// Validate reports what is wrong with v, nil when it may be kept.
func (v VIP) Validate() error {
	pfx, err := netip.ParsePrefix(v.Address)
	if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 8 || pfx.Bits() > 30 {
		return fmt.Errorf("address must be an IPv4 address with its prefix (/8 to /30), e.g. 192.0.2.10/24")
	}
	// The hosts announce the address on their network (gratuitous ARP):
	// a unicast address of the network, never its own address or its
	// broadcast one, nor an address of the loopback, link-local,
	// multicast or reserved ranges.
	if a := pfx.Addr(); !unicastHost(a) || a == pfx.Masked().Addr() || a == broadcast(pfx) {
		return fmt.Errorf("address %s is not a host address of its network %s", a, pfx.Masked())
	}
	if v.RouterID < 1 || v.RouterID > 255 {
		return fmt.Errorf("router_id must lie between 1 and 255")
	}
	// One host is enough to start with: the console's address answers
	// before the others join with it (ADR-0146).
	if len(v.Hosts) < 1 || len(v.Hosts) > 8 {
		return fmt.Errorf("list 1 to 8 hosts")
	}
	nodes, addrs := map[string]bool{}, map[netip.Addr]bool{pfx.Addr(): true}
	for _, h := range v.Hosts {
		if !ValidNode(h.Node) || nodes[h.Node] {
			return fmt.Errorf("host %q is invalid or listed twice", h.Node)
		}
		nodes[h.Node] = true
		if !ifaceName.MatchString(h.Interface) {
			return fmt.Errorf("interface %q of host %s is invalid", h.Interface, h.Node)
		}
		a, err := netip.ParseAddr(h.Address)
		if err != nil || !a.Is4() || addrs[a] {
			return fmt.Errorf("address %q of host %s is invalid, taken twice or the virtual IP itself", h.Address, h.Node)
		}
		// keepalived moves the address between hosts of one network.
		if !pfx.Contains(a) {
			return fmt.Errorf("address %s of host %s is outside the virtual IP's network %s", a, h.Node, pfx.Masked())
		}
		addrs[a] = true
	}
	return nil
}

// unicastHost reports whether a may name a host of a network.
func unicastHost(a netip.Addr) bool {
	reserved := netip.MustParsePrefix("240.0.0.0/4")
	this := netip.MustParsePrefix("0.0.0.0/8")
	return a.IsGlobalUnicast() && !reserved.Contains(a) && !this.Contains(a)
}

// broadcast is the last address of the IPv4 network p.
func broadcast(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|host)
	return netip.AddrFrom4(b)
}

// CheckName names a check of the installation.
type CheckName string

const (
	// CheckHosts checks: at least two full hosts heard from.
	CheckHosts CheckName = "hosts"
	// CheckVersions checks: every host heard runs the same version.
	CheckVersions CheckName = "versions"
	// CheckActive checks: exactly one host holds the control plane's lease.
	CheckActive CheckName = "active"
	// CheckSharedFiles checks: the shared files are published to OpenBao.
	CheckSharedFiles CheckName = "shared_files"
	// CheckVIP checks: a virtual IP covers every full host.
	CheckVIP CheckName = "vip"
	// CheckWitness checks: the witness's services answer (ADR-0146).
	CheckWitness CheckName = "witness"
)

// Check is one verdict on the installation.
type Check struct {
	Name   CheckName
	OK     bool
	Detail string
}

// Service joins hosts and lists them. Implementations audit every change.
type Service interface {
	// Nodes lists the hosts; Joins the joins not ended.
	Nodes(ctx context.Context) ([]Node, error)
	Joins(ctx context.Context) ([]Join, error)
	// CreateToken makes a token for host node (ErrNodeTaken).
	CreateToken(ctx context.Context, by Actor, node string, role Role) (Issued, error)
	// Accept accepts a requested join (ErrNotFound, ErrNotPending,
	// ErrNoBundle).
	Accept(ctx context.Context, by Actor, join uuid.UUID) error
	// Refuse ends a join, whatever its status (ErrNotFound).
	Refuse(ctx context.Context, by Actor, join uuid.UUID) error
	// RemoveNode forgets a host (ErrNotFound).
	RemoveNode(ctx context.Context, by Actor, node string) error
	// Request spends token for the host's X25519 public key (32 bytes)
	// and returns the join with its pairing code (ErrToken).
	Request(ctx context.Context, token string, publicKey []byte, client string) (Join, error)
	// Bundle returns the shared files sealed to the join's key, once
	// (ErrToken, ErrWaiting, ErrRefused, ErrGone).
	Bundle(ctx context.Context, join uuid.UUID, token string, client string) (Sealed, error)

	// VIP is the virtual IP kept, nil when none (ADR-0145).
	VIP(ctx context.Context) (*VIP, error)
	// SetVIP keeps v, validated already; every listed host must be a
	// full host (ErrUnknownNode).
	SetVIP(ctx context.Context, by Actor, v VIP) error
	// ClearVIP stops managing the virtual IP (ErrNotFound).
	ClearVIP(ctx context.Context, by Actor) error
	// Checks tells whether the installation can fail over; everyServes
	// when the license lets every host serve (active/active), where no
	// host holds the lease.
	Checks(ctx context.Context, everyServes bool) ([]Check, error)
	// Failover records that by hands the active role over; the caller
	// then steps down (ErrNoStandby).
	Failover(ctx context.Context, by Actor) error
}
