// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package config loads service configuration from environment variables.
//
// Every key is prefixed with BASTION_. Secret values are never read from
// plain environment variables: they must be provided through files whose
// path is given by a *_FILE variable (see Secret), which works the same way
// with Docker Compose secrets, Kubernetes Secret volumes and OpenBao Agent.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Prefix is prepended to every environment variable name.
const Prefix = "BASTION_"

// Getenv abstracts os.LookupEnv so tests can inject values.
type Getenv func(key string) (string, bool)

// Loader reads typed values and accumulates errors so that every invalid
// setting is reported at once.
type Loader struct {
	env  Getenv
	errs []error
}

// New returns a Loader reading from the process environment.
func New() *Loader { return NewWith(os.LookupEnv) }

// NewWith returns a Loader reading from the given lookup function.
func NewWith(env Getenv) *Loader { return &Loader{env: env} }

func (l *Loader) lookup(key string) (string, bool) {
	v, ok := l.env(Prefix + key)
	if !ok {
		return "", false
	}
	v = strings.TrimSpace(v)
	return v, v != ""
}

// String returns the value of key or def when unset.
func (l *Loader) String(key, def string) string {
	if v, ok := l.lookup(key); ok {
		return v
	}
	return def
}

// StringOrEmpty is String for settings where an explicitly empty value is
// meaningful (typically "disabled"): def applies only when key is absent.
func (l *Loader) StringOrEmpty(key, def string) string {
	v, ok := l.env(Prefix + key)
	if !ok {
		return def
	}
	return strings.TrimSpace(v)
}

// Int returns the integer value of key or def when unset.
func (l *Loader) Int(key string, def int) int {
	v, ok := l.lookup(key)
	if !ok {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s%s: not an integer", Prefix, key))
		return def
	}
	return n
}

// Bool returns the boolean value of key or def when unset.
func (l *Loader) Bool(key string, def bool) bool {
	v, ok := l.lookup(key)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s%s: not a boolean", Prefix, key))
		return def
	}
	return b
}

// Duration returns the duration value of key (Go syntax, e.g. "30s") or def.
func (l *Loader) Duration(key string, def time.Duration) time.Duration {
	v, ok := l.lookup(key)
	if !ok {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		l.errs = append(l.errs, fmt.Errorf("%s%s: not a valid non-negative duration", Prefix, key))
		return def
	}
	return d
}

// List returns a comma-separated list, trimmed, without empty items.
func (l *Loader) List(key string) []string {
	v, ok := l.lookup(key)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// Secret reads a secret from the file named by BASTION_<key>_FILE.
// Setting BASTION_<key> directly is rejected to keep secrets out of
// process listings, container inspection output and crash reports.
// It returns "" when neither variable is set.
func (l *Loader) Secret(key string) string {
	if _, ok := l.lookup(key); ok {
		l.errs = append(l.errs, fmt.Errorf("%s%s: secrets must be provided with %s%s_FILE, not inline", Prefix, key, Prefix, key))
		return ""
	}
	path, ok := l.lookup(key + "_FILE")
	if !ok {
		return ""
	}
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from operator configuration
	if err != nil {
		// Do not include the error text: it may reveal file system layout only,
		// but keep the message stable and free of content.
		l.errs = append(l.errs, fmt.Errorf("%s%s_FILE: cannot read secret file", Prefix, key))
		return ""
	}
	return strings.TrimRight(string(b), "\r\n")
}

// Fail records a custom validation error.
func (l *Loader) Fail(format string, args ...any) {
	l.errs = append(l.errs, fmt.Errorf(format, args...))
}

// Err returns all accumulated errors, or nil.
func (l *Loader) Err() error { return errors.Join(l.errs...) }

// Base holds settings shared by every service.
type Base struct {
	HTTPAddr        string
	LogLevel        string
	LogFormat       string
	DrainDelay      time.Duration // time readiness reports "draining" before the listener stops
	ShutdownTimeout time.Duration // maximum time to finish in-flight requests
}

// LoadBase reads the shared settings.
func LoadBase(l *Loader) Base {
	b := Base{
		HTTPAddr:        l.String("HTTP_ADDR", ":8080"),
		LogLevel:        strings.ToLower(l.String("LOG_LEVEL", "info")),
		LogFormat:       strings.ToLower(l.String("LOG_FORMAT", "json")),
		DrainDelay:      l.Duration("DRAIN_DELAY", 5*time.Second),
		ShutdownTimeout: l.Duration("SHUTDOWN_TIMEOUT", 25*time.Second),
	}
	switch b.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		l.Fail("%sLOG_LEVEL: must be one of debug, info, warn, error", Prefix)
	}
	switch b.LogFormat {
	case "json", "text":
	default:
		l.Fail("%sLOG_FORMAT: must be json or text", Prefix)
	}
	return b
}
