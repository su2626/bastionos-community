// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/openbao/openbao/api/v2"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/health"
)

// Setup wires OpenBao into a service:
//   - BASTION_OPENBAO_ADDR unset: nothing.
//   - ADDR set, no AUTH_METHOD (bundled dev OpenBao without bootstrap):
//     unauthenticated sys/health readiness check only, with a warning.
//   - AUTH_METHOD set: log in with the machine identity (retrying up to
//     BASTION_OPENBAO_STARTUP_TIMEOUT), run the preflight check and refuse
//     to start when a capability is missing or the token is root
//     (ADR-0007: no start without a valid machine identity), then keep the
//     token renewed and expose an authenticated readiness check.
//
// Both checks are degraded checks (ADR-0048): while OpenBao is out of
// reach, what needs it fails closed on its own (new connections,
// recordings, secrets), and the rest of the service stays in the load
// balancer.
//
// When OpenBao stays out of reach (Unreachable) for unreachableAtStart
// during that login, the service starts anyway, degraded (ADR-0057): the
// client logs in in the background, and its first token passes the
// preflight check before any use, the service stopping (App.Fail) when it
// does not. A refusal by OpenBao (wrong identity) still stops the start.
//
// It returns the client, or nil when none is configured. The client may
// not be logged in yet: its calls then fail until it is.
func Setup(a *app.App, component string) (*Client, error) {
	cfg := Load(a.Config)
	if cfg == nil || a.Config.Err() != nil {
		return nil, nil
	}
	hc, err := cfg.HTTPClient(2 * time.Second)
	if err != nil {
		return nil, fmt.Errorf("openbao: %w", err)
	}
	a.Health.RegisterDegraded("openbao", health.OpenBaoHealthCheck(hc, cfg.Addr))
	if cfg.AuthMethod == "" {
		a.Logger.Warn("openbao machine authentication is not configured: secrets features are unavailable (development only)")
		return nil, nil
	}
	c, err := NewClient(cfg, component, a.Logger)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	err = c.loginWithRetry(ctx, cfg.StartupTimeout, unreachableAtStart)
	switch {
	case err == nil:
		rep := c.Check(ctx)
		for _, w := range rep.Warnings {
			a.Logger.Warn("openbao preflight", "warning", w)
		}
		if !rep.OK {
			c.revoke()
			return nil, fmt.Errorf("openbao preflight failed for %s: %s (run \"%s openbao check\" for the full report)",
				component, strings.Join(rep.Problems, "; "), a.Name)
		}
		a.Logger.Info("openbao preflight passed", "paths", len(rep.Paths))
		a.Go(c.Run)
	case Unreachable(err):
		// A replica that starts while OpenBao is out of reach (ADR-0057)
		// starts as one that was already running would stay: degraded,
		// what needs OpenBao failing closed. The first token is checked
		// before it is used, and the service stops if it fails the check.
		a.Logger.Warn("openbao out of reach at start: starting degraded, logging in in the background (ADR-0057)",
			"error", err.Error())
		c.vet = c.preflight(a.Logger)
		a.Go(func(ctx context.Context) {
			c.run(ctx, func(err error) {
				a.Fail(fmt.Errorf("%w (run \"%s openbao check\" for the full report)", err, a.Name))
			})
		})
	default:
		return nil, err
	}
	a.Health.RegisterDegraded("openbao-auth", c.HealthCheck)
	return c, nil
}

// preflight is the check of a first token obtained after start (vet). A
// check that OpenBao could not answer is retried with the next login; a
// failed one is a PreflightError.
func (c *Client) preflight(log *slog.Logger) func(ctx context.Context, l *api.Client) error {
	return func(ctx context.Context, l *api.Client) error {
		rep := c.check(ctx, l)
		if rep.unreachable {
			return fmt.Errorf("openbao preflight: %s", strings.Join(rep.Problems, "; "))
		}
		for _, w := range rep.Warnings {
			log.Warn("openbao preflight", "warning", w)
		}
		if !rep.OK {
			return &PreflightError{Report: rep}
		}
		log.Info("openbao preflight passed", "paths", len(rep.Paths))
		return nil
	}
}

// unreachableAtStart is how long OpenBao may stay out of reach at start
// before the service starts without it: long enough for an OpenBao started
// with the stack, short enough for a replica not to wait a whole
// BASTION_OPENBAO_STARTUP_TIMEOUT during an outage.
var unreachableAtStart = 15 * time.Second

// Command returns the "openbao" subcommand of a service binary:
//
//	openbao check [--component C]   log in and verify capabilities, mounts and privilege (exit 1 on failure)
//	openbao policy [--component C] [--allow-seal]
//	                                print the HCL policy for the configured mounts;
//	                                --allow-seal adds sys/seal to the control plane's (ADR-0047)
//
// The report is JSON on stdout and never contains a token or secret.
func Command(component string) app.Command {
	return app.Command{
		Name:    "openbao",
		Summary: "OpenBao preflight: \"openbao check\" or \"openbao policy\"",
		Run: func(ctx context.Context, env app.CommandEnv, args []string) int {
			if len(args) == 0 {
				fmt.Fprintln(env.Stderr, "usage: openbao check|policy [--component controlplane|ssh-gateway|db-gateway]")
				return 2
			}
			fs := flag.NewFlagSet("openbao "+args[0], flag.ContinueOnError)
			fs.SetOutput(env.Stderr)
			comp := fs.String("component", component, "component whose role and policy to use")
			allowSeal := false
			if args[0] == "policy" {
				fs.BoolVar(&allowSeal, "allow-seal", false, "let the control plane seal OpenBao during a full freeze; never for an OpenBao other applications use")
			}
			if err := fs.Parse(args[1:]); err != nil {
				return 2
			}
			switch args[0] {
			case "policy":
				return runPolicy(env, *comp, allowSeal)
			case "check":
				return runCheck(ctx, env, *comp)
			default:
				fmt.Fprintln(env.Stderr, "usage: openbao check|policy [--component controlplane|ssh-gateway|db-gateway]")
				return 2
			}
		},
	}
}

func runPolicy(env app.CommandEnv, component string, allowSeal bool) int {
	// Rendering needs only the mount layout, not a server or an identity.
	cfg := &Config{
		KVMount:      strings.Trim(env.Config.String("OPENBAO_KV_MOUNT", "bastionos-kv"), "/"),
		TransitMount: strings.Trim(env.Config.String("OPENBAO_TRANSIT_MOUNT", "bastionos-transit"), "/"),
		PKIMount:     strings.Trim(env.Config.StringOrEmpty("OPENBAO_PKI_MOUNT", DefaultPKIMount), "/"),
		PKIRole:      env.Config.String("OPENBAO_PKI_ROLE", DefaultPKIRole),
		SSHMount:     strings.Trim(env.Config.StringOrEmpty("OPENBAO_SSH_MOUNT", DefaultSSHMount), "/"),
		Namespace:    strings.Trim(env.Config.String("OPENBAO_NAMESPACE", ""), "/"),
		AllowSeal:    allowSeal,
	}
	for _, p := range []string{cfg.KVMount, cfg.TransitMount} {
		if !validPath(p) {
			env.Config.Fail("invalid mount path %q", p)
		}
	}
	if cfg.PKIMount != "" && (!validPath(cfg.PKIMount) || !roleRE.MatchString(cfg.PKIRole)) {
		env.Config.Fail("invalid PKI mount or role %q, %q", cfg.PKIMount, cfg.PKIRole)
	}
	if cfg.SSHMount != "" && !validPath(cfg.SSHMount) {
		env.Config.Fail("invalid SSH mount %q", cfg.SSHMount)
	}
	if cfg.Namespace != "" && !validPath(cfg.Namespace) {
		env.Config.Fail("invalid namespace %q", cfg.Namespace)
	}
	if err := env.Config.Err(); err != nil {
		env.Logger.Error("invalid configuration", "error", err.Error())
		return 1
	}
	hcl, err := RenderPolicy(component, cfg)
	if err != nil {
		env.Logger.Error("policy", "error", err.Error())
		return 2
	}
	if _, err := fmt.Fprint(env.Stdout, hcl); err != nil {
		return 1
	}
	return 0
}

func runCheck(ctx context.Context, env app.CommandEnv, component string) int {
	cfg := Load(env.Config)
	if cfg == nil {
		env.Config.Fail("BASTION_OPENBAO_ADDR: required")
	}
	if err := env.Config.Err(); err != nil {
		env.Logger.Error("invalid configuration", "error", err.Error())
		return 1
	}
	c, err := NewClient(cfg, component, env.Logger)
	if err != nil {
		env.Logger.Error("openbao", "error", err.Error())
		return 1
	}
	rep := Report{Component: component, Addr: cfg.Addr, Namespace: cfg.Namespace}
	lctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := c.Login(lctx); err != nil {
		rep.Login = "failed"
		rep.Problems = []string{err.Error()}
	} else {
		rep = c.Check(lctx)
		c.revoke()
	}
	enc := json.NewEncoder(env.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return 1
	}
	if !rep.OK {
		return 1
	}
	return 0
}
