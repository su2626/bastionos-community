// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// Edition of a license.
type Edition string

// Editions (ADR-0098). Each contains the previous one.
const (
	EditionCommunity Edition = "community"
	EditionBasic     Edition = "basic"
	EditionStandard  Edition = "standard"
	EditionUltimate  Edition = "ultimate"
)

// Legacy editions, still read as Basic, Standard and Ultimate (ADR-0098):
// licenses issued before the four editions, development ones included.
// The control center no longer issues them.
const (
	EditionPro        Edition = "pro"
	EditionBusiness   Edition = "business"
	EditionEnterprise Edition = "enterprise"
)

// Tier is the edition as the four editions name it: a legacy edition is
// mapped to Basic, Standard or Ultimate, an unknown one to Community.
func (e Edition) Tier() Edition {
	switch e {
	case EditionBasic, EditionPro:
		return EditionBasic
	case EditionStandard, EditionBusiness:
		return EditionStandard
	case EditionUltimate, EditionEnterprise:
		return EditionUltimate
	}
	return EditionCommunity
}

// Legacy reports whether e is one of the legacy editions.
func (e Edition) Legacy() bool {
	return e == EditionPro || e == EditionBusiness || e == EditionEnterprise
}

// rank orders the four editions.
func (e Edition) rank() int {
	switch e.Tier() {
	case EditionBasic:
		return 1
	case EditionStandard:
		return 2
	case EditionUltimate:
		return 3
	}
	return 0
}

// AtLeast reports whether e contains the edition min.
func (e Edition) AtLeast(min Edition) bool { return e.rank() >= min.rank() }

// EditionMaxAssets is the asset cap each edition carries by default in
// max_assets, 0 meaning unlimited; a Basic, Standard or Ultimate license may
// sign another (ADR-0159). The cap counts every asset of the bastion.
var EditionMaxAssets = map[Edition]int{
	EditionCommunity: 0,
	EditionBasic:     50,
	EditionStandard:  500,
	EditionUltimate:  0,
}

// MaxAssetsCap bounds the asset cap a license may sign.
const MaxAssetsCap = 1_000_000

// KnownModules lists the premium module identifiers (bastionos-premium/docs/MODULES.md).
// It must match the control center's list: a license naming another module
// is rejected.
var KnownModules = []string{
	"secrets-autopilot",
	"access-workflow",
	"compliance-center",
	"infrastructure-discovery",
	"operations-ha",
	"security-intelligence",
}

// Billing cadences.
const (
	CadenceMonthly  = "monthly"
	CadenceAnnual   = "annual"
	CadenceContract = "contract"
	CadenceNone     = "none"
)

// StandardPackSizes are the seat-pack denominations sold for Pro and Business.
var StandardPackSizes = []int{5, 10, 25}

// MaxGraceDays bounds the expiry grace period carried by a license.
const MaxGraceDays = 90

// SeatPack is an additional block of privileged human seats.
type SeatPack struct {
	SKU      string `json:"sku"`
	Quantity int    `json:"quantity"`
	Seats    int    `json:"seats"` // seats per pack
}

// AssetCap is the asset cap a license applies, 0 unlimited: its signed
// max_assets, or for a legacy edition, which signs none, the cap of the
// edition it reads as (pro as basic, business as standard), so that a
// legacy license never opens an edition's features without its cap.
func (p Payload) AssetCap() int {
	if p.Edition.Legacy() {
		return EditionMaxAssets[p.Edition.Tier()]
	}
	return p.MaxAssets
}

// Payload is the signed content of a license: the edition, its asset cap,
// the modules and the privileged seats.
type Payload struct {
	LicenseID  string  `json:"license_id"`
	CustomerID string  `json:"customer_id"`
	Edition    Edition `json:"edition"`
	// MaxAssets caps the assets of the bastion, every organization
	// together; 0 is unlimited. It must be the edition's
	// (EditionMaxAssets) unless the license sets another (ADR-0159), and 0
	// for a legacy edition.
	MaxAssets               int        `json:"max_assets,omitempty"`
	Modules                 []string   `json:"modules"`
	IncludedPrivilegedUsers int        `json:"included_privileged_users"`
	SeatPacks               []SeatPack `json:"seat_packs"`
	TotalPrivilegedUsers    int        `json:"total_privileged_users"`
	BillingCadence          string     `json:"billing_cadence"`
	NotBefore               time.Time  `json:"not_before"`
	NotAfter                time.Time  `json:"not_after"`
	GraceDays               int        `json:"grace_days"`
	InstanceBinding         string     `json:"instance_binding,omitempty"`
	IssuedAt                time.Time  `json:"issued_at"`
	Supersedes              []string   `json:"supersedes,omitempty"`
	// Connection is the license's mode towards the Control Center
	// (ADR-0162); absent from the licenses issued before it existed.
	Connection Connection `json:"connection,omitempty"`
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// ErrInvalidPayload wraps every payload validation failure.
var ErrInvalidPayload = errors.New("invalid license payload")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidPayload, fmt.Sprintf(format, args...))
}

// Validate checks the internal consistency of a payload. The control center
// runs the same checks before signing.
func (p *Payload) Validate() error {
	if !idPattern.MatchString(p.LicenseID) {
		return invalid("license_id")
	}
	if !idPattern.MatchString(p.CustomerID) {
		return invalid("customer_id")
	}
	if p.InstanceBinding != "" && !idPattern.MatchString(p.InstanceBinding) {
		return invalid("instance_binding")
	}
	for _, s := range p.Supersedes {
		if !idPattern.MatchString(s) {
			return invalid("supersedes")
		}
	}
	switch p.Edition {
	case EditionCommunity:
		if p.MaxAssets != 0 {
			return invalid("max_assets on community")
		}
	case EditionBasic, EditionStandard, EditionUltimate:
		// The edition's cap is the default; the signer may set another,
		// 0 being unlimited (ADR-0159).
		if p.MaxAssets < 0 || p.MaxAssets > MaxAssetsCap {
			return invalid("max_assets %d out of 0..%d", p.MaxAssets, MaxAssetsCap)
		}
		if p.InstanceBinding == "" {
			// A license of the four editions is always bound to one
			// installation: a copy is refused elsewhere (ADR-0098).
			return invalid("instance_binding required for %s", p.Edition)
		}
	case EditionPro, EditionBusiness, EditionEnterprise:
		if p.MaxAssets != 0 {
			return invalid("max_assets on legacy edition %s", p.Edition)
		}
	default:
		return invalid("edition %q", p.Edition)
	}
	switch p.Connection {
	case ConnectionUnset:
	case ConnectionConnected, ConnectionIsolated:
		if p.Edition != EditionBasic && p.Edition != EditionStandard && p.Edition != EditionUltimate {
			return invalid("connection on %s", p.Edition)
		}
	default:
		return invalid("connection %q", p.Connection)
	}
	seen := map[string]bool{}
	for _, m := range p.Modules {
		if !slices.Contains(KnownModules, m) {
			return invalid("unknown module %q", m)
		}
		if seen[m] {
			return invalid("duplicate module %q", m)
		}
		seen[m] = true
	}
	switch p.BillingCadence {
	case CadenceMonthly, CadenceAnnual, CadenceContract, CadenceNone:
	default:
		return invalid("billing_cadence")
	}
	if p.IncludedPrivilegedUsers < 0 || p.TotalPrivilegedUsers < 0 {
		return invalid("negative seat count")
	}
	total := p.IncludedPrivilegedUsers
	for _, sp := range p.SeatPacks {
		if sp.SKU == "" || !idPattern.MatchString(sp.SKU) || sp.Quantity <= 0 || sp.Seats <= 0 {
			return invalid("seat pack")
		}
		if (p.Edition == EditionPro || p.Edition == EditionBusiness) && !slices.Contains(StandardPackSizes, sp.Seats) {
			return invalid("seat pack size %d not sold for %s", sp.Seats, p.Edition)
		}
		total += sp.Quantity * sp.Seats
	}
	if p.Edition == EditionCommunity {
		// Community has unlimited users for core features and no seat packs.
		if len(p.SeatPacks) > 0 || p.IncludedPrivilegedUsers != 0 || p.TotalPrivilegedUsers != 0 {
			return invalid("community licenses carry no seat entitlements")
		}
	}
	if total != p.TotalPrivilegedUsers {
		return invalid("total_privileged_users %d != included + packs %d", p.TotalPrivilegedUsers, total)
	}
	if p.NotBefore.IsZero() || p.NotAfter.IsZero() || p.IssuedAt.IsZero() {
		return invalid("missing validity dates")
	}
	if !p.NotAfter.After(p.NotBefore) {
		return invalid("not_after must be after not_before")
	}
	if p.GraceDays < 0 || p.GraceDays > MaxGraceDays {
		return invalid("grace_days out of range")
	}
	return nil
}
