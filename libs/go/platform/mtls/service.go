// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mtls

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/telemetry"
)

// Setup loads the internal TLS material of a service (nil when not
// configured) and registers an "internal-tls" readiness check that fails
// once the certificate has expired (rotation stopped working).
func Setup(a *app.App) (*Source, error) {
	cfg := Load(a.Config)
	if cfg == nil || a.Config.Err() != nil {
		return nil, nil
	}
	src, err := NewSource(cfg)
	if err != nil {
		return nil, err
	}
	a.Health.Register("internal-tls", func(context.Context) error {
		if time.Now().After(src.NotAfter()) {
			return errors.New("certificate expired")
		}
		return nil
	})
	a.Logger.Info("internal mTLS enabled", "identity", src.Self(), "not_after", src.NotAfter().UTC().Format(time.RFC3339))
	return src, nil
}

// WhoAmIPath is the internal endpoint that returns the caller's verified
// identity; gateways use it to prove the mTLS path to the control plane.
const WhoAmIPath = "/internal/v1/whoami"

// WhoAmIHandler answers with the verified peer SPIFFE ID.
func WhoAmIHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"peer": PeerID(r.TLS)})
}

// ServeInternal runs an mTLS HTTP server on addr for the lifetime of the
// service, accepting only peers whose identity is in allowed. The listener
// is opened immediately so that configuration errors stop the start.
func ServeInternal(a *app.App, src *Source, addr string, h http.Handler, allowed ...string) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return fmt.Errorf("internal listener %s: %w", addr, err)
	}
	// Peers are authenticated components: their trace context is trusted.
	if a.Metrics != nil {
		h = a.Metrics.Instrument(h)
	}
	srv := &http.Server{
		Handler:           telemetry.TraceServer(h, "internal", false),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// Handshake failures (unknown peers) are expected noise at debug level.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	tlsLn := newTLSListener(ln, src, allowed)
	a.Logger.Info("internal mTLS listener", "addr", ln.Addr().String(), "allowed", strings.Join(allowed, ","))
	a.Go(func(ctx context.Context) {
		go func() {
			<-ctx.Done()
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.Base.ShutdownTimeout)
			defer cancel()
			_ = srv.Shutdown(sctx)
		}()
		if err := srv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.Logger.Error("internal listener stopped", "error", err.Error())
		}
	})
	return nil
}

// PeerHTTPClient returns an HTTP/1.1 client that authenticates with src and
// only talks to a server whose identity is kind or one of its instances.
// It has no timeout: its requests are long-lived WebSockets, bounded by
// their contexts.
func PeerHTTPClient(src *Source, kind string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     src.PeerClientConfig(kind),
		MaxIdleConns:        10,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &http.Client{Transport: telemetry.TraceTransport(tr),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// HTTPClient returns a client that authenticates with src and only talks to
// a server whose identity is server.
func HTTPClient(src *Source, server string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     src.ClientConfig(server),
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        10,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &http.Client{Transport: telemetry.TraceTransport(tr), Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
