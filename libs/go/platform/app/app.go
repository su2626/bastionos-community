// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package app wires configuration, logging, health and the HTTP server into
// a standard service entry point, so every BastionOS binary behaves the same
// way in Docker Compose and Kubernetes.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/config"
	"github.com/su2626/bastionos/libs/go/platform/health"
	"github.com/su2626/bastionos/libs/go/platform/logging"
	"github.com/su2626/bastionos/libs/go/platform/server"
	"github.com/su2626/bastionos/libs/go/platform/telemetry"
	"github.com/su2626/bastionos/libs/go/platform/version"
)

// App is passed to the service-specific setup function.
type App struct {
	Name   string
	Config *config.Loader
	Base   config.Base
	Logger *slog.Logger
	Health *health.Registry
	Mux    *http.ServeMux
	// Wrap, when set by the service's setup, wraps Mux for every request
	// of the public listener: what must hold for each handler on it,
	// whoever registered it.
	Wrap func(http.Handler) http.Handler
	// Metrics accepts service-specific Prometheus collectors.
	Metrics *telemetry.Metrics

	background []func(ctx context.Context)
	drains     []func(ctx context.Context)
	failure    chan error
	stepDown   chan error
	resume     chan struct{}
}

// Handler is what the public listener serves: Mux, behind Wrap when set.
func (a *App) Handler() http.Handler {
	if a.Wrap != nil {
		return a.Wrap(a.Mux)
	}
	return a.Mux
}

// OnDrain registers fn to run when shutdown starts (SIGTERM), before
// anything is stopped (ADR-0059): readiness already reports "draining" and
// the drain delay has passed. fn stops taking new work and returns once
// the work in progress is over, or when its context ends, at
// BASTION_SHUTDOWN_TIMEOUT. Background tasks (Go) keep running meanwhile;
// they are cancelled once every drain function has returned. A second
// signal stops the service at once.
func (a *App) OnDrain(fn func(ctx context.Context)) { a.drains = append(a.drains, fn) }

// drain runs the drain functions, if any.
func (a *App) drain(base config.Base) {
	if len(a.drains) == 0 {
		return
	}
	a.Health.SetDraining()
	a.Logger.Info("shutdown requested, draining", "drain_delay", base.DrainDelay.String(),
		"timeout", base.ShutdownTimeout.String())
	time.Sleep(base.DrainDelay)
	ctx, cancel := context.WithTimeout(context.Background(), base.ShutdownTimeout)
	defer cancel()
	a.runDrains(ctx)
}

// stepDownDrain drains for StepDown: no time limit, until ctx ends or
// Resume. It reports whether Resume ended it: the instance serves on.
func (a *App) stepDownDrain(ctx context.Context, base config.Base, err error) (resumed bool) {
	a.Health.SetDraining()
	a.Logger.Warn("stepping down: no new connection, the open ones go on until they end", "reason", err.Error())
	if len(a.drains) == 0 {
		return false
	}
	// A Resume sent before this step-down does not count.
	select {
	case <-a.resume:
	default:
	}
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-time.After(base.DrainDelay):
		case <-dctx.Done():
			return
		}
		a.runDrains(dctx)
	}()
	select {
	case <-done:
		return false
	case <-a.resume:
		cancel()
		<-done
		if ctx.Err() != nil {
			return false
		}
		a.Health.ClearDraining()
		a.Logger.Info("serving again: this instance is the active one again")
		return true
	}
}

func (a *App) runDrains(ctx context.Context) {
	var wg sync.WaitGroup
	for _, fn := range a.drains {
		wg.Go(func() { fn(ctx) })
	}
	wg.Wait()
}

// Fail stops a serving service with an error, as a failed setup would
// have: shutdown starts and the process exits with status 1. It is for a
// background task that finds, after start, a condition under which the
// service must not run. Only the first call counts.
func (a *App) Fail(err error) {
	select {
	case a.failure <- err:
	default:
	}
}

// StepDown stops a serving instance that must no longer serve, without
// cutting what it serves (ADR-0143): another instance took its lease.
// Readiness reports "draining" at once, the drain functions run with no
// time limit (open sessions go on until they end), then the process exits
// with status 1 so that it is started again, on standby or to wait for
// its turn, unless Resume ends the drain first. A signal meanwhile shuts it
// down as usual. Only the first call counts (until Resume), and none after
// Fail.
func (a *App) StepDown(err error) {
	select {
	case a.stepDown <- err:
	default:
	}
}

// Resume ends the drain of a StepDown, before the instance exits: it
// serves again, readiness included (ADR-0149). The drain functions' context
// is cancelled; each must then leave the instance able to serve (a gate
// that drained is resumed by its owner first). Nothing when the instance
// is not stepping down, or after a signal.
func (a *App) Resume() {
	select {
	case a.resume <- struct{}{}:
	default:
	}
}

// fatal is the cause of a shutdown started by Fail.
type fatal struct{ err error }

func (f fatal) Error() string { return f.err.Error() }

// Go registers fn to run in its own goroutine while the service serves.
// Its context is cancelled when shutdown starts (after the drain functions
// returned, see OnDrain); Main waits for fn to return (bounded by the
// shutdown timeout) before exiting.
func (a *App) Go(fn func(ctx context.Context)) { a.background = append(a.background, fn) }

// Setup registers routes and readiness checks for a service.
type Setup func(a *App) error

// Command is an additional one-shot subcommand of a service binary, such as
// "migrate" or "openbao check". It reads the same configuration as "serve"
// and logs to stderr; stdout is reserved for the command's own output.
type Command struct {
	Name    string
	Summary string
	Run     func(ctx context.Context, env CommandEnv, args []string) int
}

// CommandEnv is what a Command receives.
type CommandEnv struct {
	Name   string
	Config *config.Loader
	Base   config.Base
	Logger *slog.Logger
	Stdout io.Writer
	Stderr io.Writer
}

// Main is the entry point of every service binary. It returns the process
// exit code. Usage: <binary> [serve|healthcheck|version|<command>...].
func Main(name string, setup Setup, cmds ...Command) int {
	return run(name, os.Args[1:], os.Stdout, os.Stderr, setup, cmds...)
}

func usage(name string, stderr io.Writer, cmds []Command) {
	fmt.Fprintf(stderr, "usage: %s <command>\n\ncommands:\n", name)
	fmt.Fprintln(stderr, "  serve         run the service (default)")
	fmt.Fprintln(stderr, "  healthcheck   probe /readyz of the local instance (--ready: a standby fails)")
	fmt.Fprintln(stderr, "  version       print build information")
	for _, c := range cmds {
		fmt.Fprintf(stderr, "  %-13s %s\n", c.Name, c.Summary)
	}
}

func run(name string, args []string, stdout, stderr io.Writer, setup Setup, cmds ...Command) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "version":
		_ = json.NewEncoder(stdout).Encode(version.Get(name))
		return 0
	case "healthcheck":
		// Used by container HEALTHCHECK: distroless images have no curl.
		// A standby is healthy; with --ready it is not, for keepalived
		// and other checks that must find the serving instance (ADR-0143).
		ready := len(args) > 1 && args[1] == "--ready"
		return probe(config.LoadBase(config.New()).HTTPAddr, ready, stderr)
	case "serve":
	case "help", "-h", "--help":
		usage(name, stdout, cmds)
		return 0
	default:
		for _, c := range cmds {
			if c.Name == cmd {
				return runCommand(name, c, args[1:], stdout, stderr)
			}
		}
		usage(name, stderr, cmds)
		return 2
	}

	cfg := config.New()
	base := config.LoadBase(cfg)
	metricsAddr := cfg.StringOrEmpty("METRICS_ADDR", ":9090")
	logger := logging.New(stdout, name, base.LogLevel, base.LogFormat)
	logger = slog.New(telemetry.LogHandler(logger.Handler()))
	a := New(name, cfg, base, logger)
	if err := setup(a); err != nil {
		logger.Error("setup failed", "error", err.Error())
		return 1
	}
	if err := cfg.Err(); err != nil {
		logger.Error("invalid configuration", "error", err.Error())
		return 1
	}

	sig, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	go func() {
		for {
			select {
			case err := <-a.failure:
				cancel(fatal{err})
			case err := <-a.stepDown:
				// A signal ends the wait and shuts down as usual.
				if a.stepDownDrain(sig, base, err) {
					continue // serving again (Resume)
				}
				if sig.Err() != nil {
					stop()
					a.drain(base)
				}
				cancel(fatal{err})
			case <-sig.Done():
				stop() // a second signal stops the service at once
				a.drain(base)
				cancel(nil)
			case <-ctx.Done():
			}
			return
		}
	}()
	// With drain functions, the drain delay was spent before them.
	drainDelay := base.DrainDelay
	if len(a.drains) > 0 {
		drainDelay = 0
	}
	shutdownTracing, err := telemetry.SetupTracing(ctx, name, logger)
	if err != nil {
		logger.Error("opentelemetry setup failed", "error", err.Error())
		return 1
	}
	defer func() {
		if err := shutdownTracing(context.WithoutCancel(ctx)); err != nil {
			logger.Warn("opentelemetry flush failed", "error", err.Error())
		}
	}()
	if metricsAddr != "" {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", metricsAddr)
		if err != nil {
			logger.Error("metrics listener", "addr", metricsAddr, "error", err.Error())
			return 1
		}
		a.Go(func(ctx context.Context) { a.Metrics.Serve(ctx, ln, logger) })
	}
	info := version.Get(name)
	logger.Info("starting", "version", info.Version, "commit", info.Commit)
	var wg sync.WaitGroup
	for _, fn := range a.background {
		wg.Go(func() { fn(ctx) })
	}
	defer func() {
		cancel(nil) // cancel background tasks even when the server failed
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(base.ShutdownTimeout):
			logger.Warn("background tasks did not stop in time")
		}
	}()
	if err := server.Run(ctx, server.Options{
		Addr:            base.HTTPAddr,
		Handler:         telemetry.TraceServer(a.Metrics.Instrument(a.Handler()), name, true),
		Health:          a.Health,
		DrainDelay:      drainDelay,
		ShutdownTimeout: base.ShutdownTimeout,
		Logger:          logger,
	}); err != nil {
		logger.Error("server stopped with error", "error", err.Error())
		return 1
	}
	var f fatal
	if errors.As(context.Cause(ctx), &f) {
		logger.Error("stopped", "error", f.Error())
		return 1
	}
	return 0
}

func runCommand(name string, c Command, args []string, stdout, stderr io.Writer) int {
	cfg := config.New()
	base := config.LoadBase(cfg)
	logger := logging.New(stderr, name, base.LogLevel, base.LogFormat)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	return c.Run(ctx, CommandEnv{Name: name, Config: cfg, Base: base, Logger: logger, Stdout: stdout, Stderr: stderr}, args)
}

// New builds an App with the standard operational routes registered.
func New(name string, cfg *config.Loader, base config.Base, logger *slog.Logger) *App {
	a := &App{
		Name:     name,
		Config:   cfg,
		Base:     base,
		Logger:   logger,
		Health:   health.NewRegistry(2*time.Second, logger),
		Mux:      http.NewServeMux(),
		Metrics:  telemetry.NewMetrics(name),
		failure:  make(chan error, 1),
		stepDown: make(chan error, 1),
		resume:   make(chan struct{}, 1),
	}
	a.Metrics.ObserveHealth(a.Health)
	a.Mux.Handle("GET /healthz", health.LivenessHandler())
	a.Mux.Handle("GET /readyz", a.Health.ReadinessHandler())
	a.Mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(version.Get(name))
	})
	return a
}

// RegisterTCPDependencies adds a TCP reachability check for each
// "name=host:port" entry of the BASTION_<key> list. They are degraded
// checks (ADR-0048): a shared service out of reach is reported by /readyz
// and in metrics, but leaves the instance ready.
func (a *App) RegisterTCPDependencies(key string) {
	for _, item := range a.Config.List(key) {
		name, addr, ok := strings.Cut(item, "=")
		if !ok || name == "" || addr == "" {
			a.Config.Fail("%s%s: entry %q must be name=host:port", config.Prefix, key, item)
			continue
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			a.Config.Fail("%s%s: entry %q has an invalid address", config.Prefix, key, item)
			continue
		}
		a.Health.RegisterDegraded(name, health.TCPCheck(addr))
	}
}

func probe(addr string, ready bool, stderr io.Writer) int {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck: invalid BASTION_HTTP_ADDR")
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/readyz", nil)
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck: invalid request")
		return 1
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintln(stderr, "healthcheck: request failed")
		return 1
	}
	var rep struct {
		Status string `json:"status"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&rep)
	_ = resp.Body.Close()
	// A standby is a healthy container that a load balancer leaves out
	// (ADR-0143): /readyz answers 503 "standby".
	if resp.StatusCode != http.StatusOK && (ready || rep.Status != StatusStandby) {
		fmt.Fprintf(stderr, "healthcheck: status %d\n", resp.StatusCode)
		return 1
	}
	return 0
}
