// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/openbao/openbao/api/v2"
)

// Credential delivery (EP-SEC-03, ADR-0005). The control plane reads one
// version of an account secret with response wrapping: OpenBao keeps the
// secret in a single-use cubbyhole and returns only a wrapping token, so the
// control plane never holds the material. The gateway that opens the
// connection checks what the token wraps, then unwraps it once.

// MaxWrapTTL bounds the life of a wrapping token.
const MaxWrapTTL = 60 * time.Second

// WrappedSecret is a response-wrapped read of one version of a KV v2 secret.
// Its token is a credential: it is never logged (LogValue, String).
type WrappedSecret struct {
	Token   string    `json:"token"`   // single-use wrapping token
	Path    string    `json:"path"`    // secret path inside the KV v2 mount
	Version int       `json:"version"` // version that was read
	Expires time.Time `json:"expires"` // the token is useless after this
}

// String hides the token.
func (w WrappedSecret) String() string {
	return fmt.Sprintf("wrapped %s@%d until %s", w.Path, w.Version, w.Expires.UTC().Format(time.RFC3339))
}

// GoString hides the token from %#v.
func (w WrappedSecret) GoString() string { return w.String() }

// LogValue hides the token from slog.
func (w WrappedSecret) LogValue() slog.Value {
	return slog.GroupValue(slog.String("path", w.Path), slog.Int("version", w.Version), slog.Time("expires", w.Expires))
}

var (
	// ErrWrapInvalid is returned when the token does not exist, expired or
	// was already unwrapped. A second use is refused by OpenBao, whoever tries it.
	ErrWrapInvalid = errors.New("openbao: wrapped secret is invalid, expired or already used")
	// ErrWrapMismatch is returned when the token is valid but does not wrap
	// the expected secret version (or lives longer than MaxWrapTTL). It is not unwrapped.
	ErrWrapMismatch = errors.New("openbao: wrapped secret does not match the expected secret")
)

func (c *Client) kvDataPath(path string) string { return c.cfg.KVMount + "/data/" + path }

// WrapKV reads version of the KV v2 secret at path with response wrapping
// (ttl at most MaxWrapTTL). Only the wrapping token comes back.
func (c *Client) WrapKV(ctx context.Context, path string, version int, ttl time.Duration) (WrappedSecret, error) {
	if !validPath(path) || version < 1 || ttl < time.Second || ttl > MaxWrapTTL {
		return WrappedSecret{}, errors.New("openbao wrap: invalid path, version or TTL")
	}
	r := c.api.NewRequest(http.MethodGet, "/v1/"+c.kvDataPath(path))
	r.Params.Set("version", strconv.Itoa(version))
	r.WrapTTL = strconv.Itoa(int(ttl/time.Second)) + "s"
	resp, err := c.api.RawRequestWithContext(ctx, r)
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil {
		return WrappedSecret{}, fmt.Errorf("openbao wrap: %w", scrub(err))
	}
	s, err := api.ParseSecret(resp.Body)
	if err != nil {
		return WrappedSecret{}, errors.New("openbao wrap: unreadable response")
	}
	// Fail closed if the server ignored the wrapping request: the secret
	// itself would be in Data, and it is dropped here.
	if s == nil || s.WrapInfo == nil || s.WrapInfo.Token == "" || len(s.Data) != 0 {
		return WrappedSecret{}, errors.New("openbao wrap: response is not wrapped")
	}
	created := s.WrapInfo.CreationTime
	if created.IsZero() {
		created = time.Now()
	}
	return WrappedSecret{Token: s.WrapInfo.Token, Path: path, Version: version,
		Expires: created.Add(time.Duration(s.WrapInfo.TTL) * time.Second)}, nil
}

// UnwrapKV checks that w wraps a read of w.Path in the KV v2 mount, made
// with a TTL of at most MaxWrapTTL, then unwraps it and checks the version.
// It returns the string fields of the secret. The token is spent by the
// unwrap even when a later check fails.
func (c *Client) UnwrapKV(ctx context.Context, w WrappedSecret) (map[string]string, error) {
	if w.Token == "" || !validPath(w.Path) || w.Version < 1 {
		return nil, ErrWrapMismatch
	}
	l := c.api.Logical()
	info, err := l.WriteWithContext(ctx, "sys/wrapping/lookup", map[string]any{"token": w.Token})
	if err != nil {
		return nil, wrapError("lookup", err)
	}
	if info == nil {
		return nil, ErrWrapInvalid
	}
	path, _ := info.Data["creation_path"].(string)
	ttl, ok := number(info.Data["creation_ttl"])
	if path != c.kvDataPath(w.Path) || !ok || ttl < 1 || time.Duration(ttl)*time.Second > MaxWrapTTL {
		return nil, ErrWrapMismatch
	}
	s, err := l.WriteWithContext(ctx, "sys/wrapping/unwrap", map[string]any{"token": w.Token})
	if err != nil {
		return nil, wrapError("unwrap", err)
	}
	if s == nil {
		return nil, ErrWrapInvalid
	}
	meta, _ := s.Data["metadata"].(map[string]any)
	if v, ok := number(meta["version"]); !ok || v != int64(w.Version) {
		return nil, ErrWrapMismatch
	}
	data, _ := s.Data["data"].(map[string]any)
	if len(data) == 0 {
		return nil, errors.New("openbao unwrap: the secret version holds no data")
	}
	out := make(map[string]string, len(data))
	for k, v := range data {
		str, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("openbao unwrap: field %q is not a string", k)
		}
		out[k] = str
	}
	return out, nil
}

// wrapError maps the refusal of an unknown or used token to ErrWrapInvalid;
// other errors keep only their status (scrub).
func wrapError(op string, err error) error {
	var re *api.ResponseError
	if errors.As(err, &re) && re.StatusCode == http.StatusBadRequest {
		return ErrWrapInvalid
	}
	return fmt.Errorf("openbao %s: %w", op, scrub(err))
}

func number(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case float64:
		return int64(n), n == float64(int64(n))
	case int:
		return int64(n), true
	case int64:
		return n, true
	}
	return 0, false
}
