// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package health

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
)

// TCPCheck verifies that a TCP connection to addr can be opened. It proves
// network reachability only, not that the remote service is healthy; use a
// protocol-level check when one is available.
func TCPCheck(addr string) CheckFunc {
	return func(ctx context.Context) error {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("tcp dial: %w", err)
		}
		return conn.Close()
	}
}

// HTTPStatusCheck performs a GET on url and succeeds when the response code
// is one of okStatus. The response body is ignored.
func HTTPStatusCheck(client *http.Client, url string, okStatus ...int) CheckFunc {
	if client == nil {
		client = http.DefaultClient
	}
	if len(okStatus) == 0 {
		okStatus = []int{http.StatusOK}
	}
	return func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("http get: %w", err)
		}
		_ = resp.Body.Close()
		if !slices.Contains(okStatus, resp.StatusCode) {
			return fmt.Errorf("unexpected status %d", resp.StatusCode)
		}
		return nil
	}
}

// OpenBaoHealthCheck checks an OpenBao node through the unauthenticated
// /v1/sys/health endpoint. With standbyok=true OpenBao answers 200 for an
// initialized, unsealed active or standby node, and 501/503 when it is not
// initialized or sealed. No token is used or needed.
func OpenBaoHealthCheck(client *http.Client, baseURL string) CheckFunc {
	return HTTPStatusCheck(client, baseURL+"/v1/sys/health?standbyok=true", http.StatusOK)
}
