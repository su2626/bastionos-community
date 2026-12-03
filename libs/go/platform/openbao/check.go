// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/openbao/openbao/api/v2"
)

// PathResult is the outcome of the check of one Requirement.
type PathResult struct {
	Path     string   `json:"path"`
	Required []string `json:"required"`
	Granted  []string `json:"granted"`
	Missing  []string `json:"missing,omitempty"`
}

// MountResult describes a secrets engine BastionOS expects.
type MountResult struct {
	Path     string `json:"path"`
	Expected string `json:"expected"`
	Found    string `json:"found,omitempty"`
	OK       bool   `json:"ok"`
	Detail   string `json:"detail,omitempty"`

	unreachable bool
}

// Report is the result of a preflight check. It never contains a token or
// a secret value.
type Report struct {
	Component string        `json:"component"`
	Addr      string        `json:"addr"`
	Namespace string        `json:"namespace,omitempty"`
	Login     string        `json:"login"`
	Paths     []PathResult  `json:"paths"`
	Mounts    []MountResult `json:"mounts,omitempty"`
	Problems  []string      `json:"problems,omitempty"`
	Warnings  []string      `json:"warnings,omitempty"`
	OK        bool          `json:"ok"`

	// unreachable is set when OpenBao could not be asked at all (out of
	// reach, sealed): the check says nothing about the token then.
	unreachable bool
}

// overPrivilegeProbes are paths BastionOS never needs. If the token can
// write to them, the role is broader than the shipped policy.
var overPrivilegeProbes = []string{
	"sys/policies/acl/bastionos-preflight-probe",
	"sys/mounts/bastionos-preflight-probe",
	"sys/auth/bastionos-preflight-probe",
}

// Check verifies, with the token obtained by Login, that every required
// capability is granted (via sys/capabilities-self), that the expected
// secrets engines are mounted, and that the token is not over-privileged.
// A root token fails the check: BastionOS must run with least privilege.
func (c *Client) Check(ctx context.Context) Report { return c.check(ctx, c.api) }

// check runs the preflight check with the token held by l.
func (c *Client) check(ctx context.Context, l *api.Client) Report {
	rep := Report{Component: c.component, Addr: c.cfg.Addr, Namespace: c.cfg.Namespace, Login: "ok"}
	reqs, err := Requirements(c.component, c.cfg)
	if err != nil {
		rep.Problems = append(rep.Problems, err.Error())
		return rep
	}
	probes := make([]string, 0, len(reqs)+len(overPrivilegeProbes))
	for _, r := range reqs {
		probes = append(probes, r.probe())
	}
	probes = append(probes, overPrivilegeProbes...)
	caps, err := capabilities(ctx, l, probes)
	if err != nil {
		rep.unreachable = Unreachable(err)
		rep.Problems = append(rep.Problems, "sys/capabilities-self: "+err.Error())
		return rep
	}
	for _, r := range reqs {
		granted := caps[r.probe()]
		pr := PathResult{Path: r.Path, Required: r.Capabilities, Granted: granted, Missing: r.Missing(granted)}
		switch {
		case len(pr.Missing) > 0 && r.Optional:
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s: missing %s (%s: unavailable)", r.Path, strings.Join(pr.Missing, ", "), r.Why))
		case len(pr.Missing) > 0:
			rep.Problems = append(rep.Problems, fmt.Sprintf("%s: missing %s", r.Path, strings.Join(pr.Missing, ", ")))
		}
		if slices.Contains(granted, "root") {
			rep.Problems = append(rep.Problems, "the token has root capabilities: use the role and policy shipped for "+c.component)
		}
		rep.Paths = append(rep.Paths, pr)
	}
	for _, p := range overPrivilegeProbes {
		if g := caps[p]; len(g) > 0 && !slices.Contains(g, "deny") && !slices.Contains(g, "root") {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s: granted %s, BastionOS does not need it", p, strings.Join(g, ", ")))
		}
	}
	rep.Problems = compact(rep.Problems)
	if c.component == "controlplane" {
		rep.Mounts = []MountResult{
			checkMount(ctx, l, c.cfg.KVMount, "kv", "2"),
			checkMount(ctx, l, c.cfg.TransitMount, "transit", ""),
		}
		for _, m := range rep.Mounts {
			rep.unreachable = rep.unreachable || m.unreachable
			if !m.OK {
				rep.Problems = append(rep.Problems, fmt.Sprintf("mount %s: expected %s, %s", m.Path, m.Expected, m.Detail))
			}
		}
	}
	rep.OK = len(rep.Problems) == 0
	return rep
}

func compact(in []string) []string {
	var out []string
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func capabilities(ctx context.Context, l *api.Client, paths []string) (map[string][]string, error) {
	sec, err := l.Logical().WriteWithContext(ctx, "sys/capabilities-self", map[string]any{"paths": paths})
	if err != nil {
		return nil, scrub(err)
	}
	if sec == nil || sec.Data == nil {
		return nil, fmt.Errorf("empty response")
	}
	out := make(map[string][]string, len(paths))
	for _, p := range paths {
		raw, _ := sec.Data[p].([]any)
		caps := make([]string, 0, len(raw))
		for _, v := range raw {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("unexpected response for %s", p)
			}
			caps = append(caps, s)
		}
		sort.Strings(caps)
		out[p] = caps
	}
	return out, nil
}

// checkMount uses sys/internal/ui/mounts/<path>, which any token with a
// capability under the mount may read, to confirm the engine type.
func checkMount(ctx context.Context, l *api.Client, path, typ, version string) MountResult {
	want := typ
	if version != "" {
		want += " v" + version
	}
	m := MountResult{Path: path, Expected: want}
	sec, err := l.Logical().ReadWithContext(ctx, "sys/internal/ui/mounts/"+path)
	if err != nil || sec == nil || sec.Data == nil {
		m.unreachable = err != nil && Unreachable(err)
		m.Detail = "not found or not visible to this token"
		return m
	}
	found, _ := sec.Data["type"].(string)
	m.Found = found
	if version != "" {
		if opts, ok := sec.Data["options"].(map[string]any); ok {
			if v, _ := opts["version"].(string); v != "" {
				m.Found += " v" + v
			}
		}
	}
	m.OK = m.Found == want
	if !m.OK {
		m.Detail = "found " + m.Found
	}
	return m
}
