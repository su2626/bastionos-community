// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"fmt"
	"slices"
	"strings"
)

// Components that authenticate to OpenBao, each with its own role and
// policy (ADR-0007: one role and policy per component).
var Components = []string{"controlplane", "ssh-gateway", "db-gateway"}

// Transit key names used by BastionOS inside the Transit mount.
const (
	TransitKeyRecordings       = "recordings"        // aes256-gcm96, derived per organization, envelope encryption of recordings (ADR-0023)
	TransitKeyAuditCheckpoints = "audit-checkpoints" // ed25519, signed audit chain checkpoints
	TransitKeyMFASeeds         = "mfa-seeds"         // aes256-gcm96, TOTP seeds of users (ADR-0022)
)

// The PKI mount and role that issue database client certificates by
// default (ADR-0090).
const (
	DefaultPKIMount = "bastionos-pki"
	DefaultPKIRole  = "db-client"
)

// Requirement is one path and the capabilities a component needs on it.
// Paths are relative to the configured namespace. Requirements are the
// single source of truth for both the shipped policies (RenderPolicy) and
// the preflight check (Client.Check).
type Requirement struct {
	Path         string
	Capabilities []string
	Why          string
	// Probe is the concrete path checked with sys/capabilities-self when
	// Path contains a glob ("*" or "+"), since capabilities are reported for
	// concrete paths.
	Probe string
	// Optional marks what only one feature needs: the preflight check
	// warns when it is missing instead of failing.
	Optional bool
}

func (r Requirement) probe() string {
	if r.Probe != "" {
		return r.Probe
	}
	return r.Path
}

// selfToken lists what every component needs on its own token. They are in
// OpenBao's "default" policy too, but customers may create roles with
// token_no_default_policy.
var selfToken = []Requirement{
	{Path: "auth/token/lookup-self", Capabilities: []string{"read"}, Why: "inspect own token TTL"},
	{Path: "auth/token/renew-self", Capabilities: []string{"update"}, Why: "renew own token"},
	{Path: "auth/token/revoke-self", Capabilities: []string{"update"}, Why: "revoke own token at shutdown"},
	{Path: "sys/capabilities-self", Capabilities: []string{"update"}, Why: "preflight check of these capabilities"},
}

// Requirements returns the capabilities component needs with the mounts of c.
func Requirements(component string, c *Config) ([]Requirement, error) {
	kv, transit := c.KVMount, c.TransitMount
	var reqs []Requirement
	switch component {
	case "controlplane":
		reqs = []Requirement{
			{Path: kv + "/data/orgs/*", Capabilities: []string{"create", "read", "update", "delete"},
				Why: "privileged account secrets, per organization (write-only API, response-wrapped delivery to gateways)", Probe: kv + "/data/orgs/preflight/check"},
			{Path: kv + "/metadata/orgs/*", Capabilities: []string{"read", "list", "delete"},
				Why: "secret versions and removal of an account", Probe: kv + "/metadata/orgs/preflight/check"},
			{Path: kv + "/destroy/orgs/*", Capabilities: []string{"update"},
				Why: "destroy superseded secret versions", Probe: kv + "/destroy/orgs/preflight/check"},
			{Path: transit + "/keys/" + TransitKeyRecordings, Capabilities: []string{"read", "update"}, Why: "create and inspect the recording key"},
			{Path: transit + "/decrypt/" + TransitKeyRecordings, Capabilities: []string{"update"}, Why: "decrypt a recording data key for replay"},
			{Path: transit + "/keys/" + TransitKeyAuditCheckpoints, Capabilities: []string{"read", "update"}, Why: "create and inspect the audit signing key"},
			{Path: transit + "/sign/" + TransitKeyAuditCheckpoints, Capabilities: []string{"update"}, Why: "sign audit chain checkpoints"},
			{Path: transit + "/verify/" + TransitKeyAuditCheckpoints, Capabilities: []string{"update"}, Why: "verify audit chain checkpoints"},
			{Path: transit + "/keys/" + TransitKeyMFASeeds, Capabilities: []string{"read", "update"}, Why: "create and inspect the key of TOTP seeds"},
			{Path: transit + "/encrypt/" + TransitKeyMFASeeds, Capabilities: []string{"update"}, Why: "encrypt a user's TOTP seed at enrolment"},
			{Path: transit + "/decrypt/" + TransitKeyMFASeeds, Capabilities: []string{"update"}, Why: "decrypt a TOTP seed to check a code"},
		}
		if c.PKIMount != "" {
			reqs = append(reqs,
				Requirement{Path: c.PKIMount + "/issuer/+/issue/" + c.PKIRole, Capabilities: []string{"update"}, Optional: true,
					Probe: c.PKIMount + "/issuer/asset-preflight/issue/" + c.PKIRole,
					Why:   "issue the client certificate of one database connection from its database's authority, response-wrapped for the gateway (ADR-0090, ADR-0091)"},
				Requirement{Path: c.PKIMount + "/issuers/generate/root/internal", Capabilities: []string{"update"}, Optional: true,
					Why: "create the client certificate authority of a database when an administrator sets it up (ADR-0091)"},
				Requirement{Path: c.PKIMount + "/issuer/+", Capabilities: []string{"read", "delete"}, Optional: true,
					Probe: c.PKIMount + "/issuer/asset-preflight",
					Why:   "show a database's authority, and remove it with the database (ADR-0091)"},
				Requirement{Path: c.PKIMount + "/issuer/+/json", Capabilities: []string{"read"}, Optional: true,
					Probe: c.PKIMount + "/issuer/asset-preflight/json",
					Why:   "read a database's authority certificate (ADR-0091)"},
				Requirement{Path: c.PKIMount + "/key/+", Capabilities: []string{"delete"}, Optional: true,
					Probe: c.PKIMount + "/key/asset-preflight",
					Why:   "remove a database's authority key with the database (ADR-0091)"})
		}
		if c.SSHMount != "" {
			reqs = append(reqs,
				Requirement{Path: c.SSHMount + "/issue/+", Capabilities: []string{"update"}, Optional: true,
					Probe: c.SSHMount + "/issue/org-preflight",
					Why:   "issue the key and SSH certificate of one connection from its organization's authority, response-wrapped for the gateway (ADR-0120)"},
				Requirement{Path: c.SSHMount + "/issuers/import/+", Capabilities: []string{"update"}, Optional: true,
					Probe: c.SSHMount + "/issuers/import/org-preflight",
					Why:   "create an organization's SSH certificate authority when an administrator sets it up (ADR-0120)"},
				Requirement{Path: c.SSHMount + "/issuer/+", Capabilities: []string{"read"}, Optional: true,
					Probe: c.SSHMount + "/issuer/org-preflight",
					Why:   "read the public key of an organization's SSH certificate authority (ADR-0120)"},
				Requirement{Path: c.SSHMount + "/roles/+", Capabilities: []string{"create", "update"}, Optional: true,
					Probe: c.SSHMount + "/roles/org-preflight",
					Why:   "set the role that signs with an organization's SSH certificate authority (ADR-0120)"})
		}
		if c.AllowSeal {
			reqs = append(reqs, Requirement{Path: SealPath, Capabilities: []string{"update", "sudo"},
				Why: "seal OpenBao during a full freeze (\"Freeze BastionOS and OpenBao\", ADR-0047); never for an OpenBao other applications use"},
				Requirement{Path: HAStatusPath, Capabilities: []string{"read"},
					Why: "list the nodes of the cluster, to tell whether one still serves once OpenBao is sealed (ADR-0047)"})
		}
	case "ssh-gateway", "db-gateway":
		// Gateways never read secrets directly: they unwrap the single-use
		// response-wrapped credential handed over by the control plane
		// (ADR-0005). They encrypt recordings with fresh data keys and
		// cannot decrypt them (ADR-0023).
		reqs = []Requirement{
			{Path: "sys/wrapping/lookup", Capabilities: []string{"update"}, Why: "check what a delivered credential wraps before unwrapping it"},
			{Path: "sys/wrapping/unwrap", Capabilities: []string{"update"}, Why: "unwrap credentials delivered by the control plane"},
			{Path: transit + "/datakey/plaintext/" + TransitKeyRecordings, Capabilities: []string{"update"}, Why: "a data key for each recording"},
		}
	default:
		return nil, fmt.Errorf("unknown component %q (one of %s)", component, strings.Join(Components, ", "))
	}
	return append(reqs, selfToken...), nil
}

// RenderPolicy returns the HCL policy for component, for the customer's
// OpenBao team to review and apply in the BastionOS namespace (or root).
func RenderPolicy(component string, c *Config) (string, error) {
	reqs, err := Requirements(component, c)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	flags := ""
	if c.AllowSeal && component == "controlplane" {
		flags = " --allow-seal"
	}
	fmt.Fprintf(&b, "# BastionOS %s policy (generated: controlplane openbao policy --component %s%s).\n", component, component, flags)
	if component == "controlplane" {
		fmt.Fprintf(&b, "# KV v2 mount: %s, Transit mount: %s.\n", c.KVMount, c.TransitMount)
		if c.PKIMount != "" {
			fmt.Fprintf(&b, "# PKI mount: %s, role: %s (database client certificates, optional).\n", c.PKIMount, c.PKIRole)
		}
		if c.SSHMount != "" {
			fmt.Fprintf(&b, "# SSH mount: %s (SSH certificates, optional).\n", c.SSHMount)
		}
	}
	if c.Namespace != "" {
		fmt.Fprintf(&b, "# Apply in namespace %q.\n", c.Namespace)
	}
	b.WriteString("# Review before applying; BastionOS never writes policies itself (ADR-0018).\n")
	for _, r := range reqs {
		caps := make([]string, len(r.Capabilities))
		for i, c := range r.Capabilities {
			caps[i] = fmt.Sprintf("%q", c)
		}
		fmt.Fprintf(&b, "\n# %s\npath %q {\n  capabilities = [%s]\n}\n", r.Why, r.Path, strings.Join(caps, ", "))
	}
	return b.String(), nil
}

// Missing returns the capabilities of r absent from granted. "root" grants
// everything; "deny" grants nothing.
func (r Requirement) Missing(granted []string) []string {
	if slices.Contains(granted, "deny") {
		return slices.Clone(r.Capabilities)
	}
	if slices.Contains(granted, "root") {
		return nil
	}
	var out []string
	for _, c := range r.Capabilities {
		if !slices.Contains(granted, c) {
			out = append(out, c)
		}
	}
	return out
}
