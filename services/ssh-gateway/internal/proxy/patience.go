// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"errors"
	"net/http"
	"time"
)

// reportPatience is how long the end of a connection and the report of a
// recording are retried while the control plane cannot record them
// (ADR-0039): as long as an open session survives the control plane's
// loss by default. A gateway that stops meanwhile loses them; the control
// plane then ends the connection as gateway_lost.
const reportPatience = 15 * time.Minute

// transient reports whether err may pass: the control plane could not be
// reached, or failed (5xx). An answer that refuses the request is final.
func transient(err error) bool {
	var e *APIError
	if errors.As(err, &e) {
		return e.Status >= http.StatusInternalServerError
	}
	return err != nil
}

// patiently calls try until it succeeds, fails for good (!transient), or
// patience has passed. It waits first between attempts, twice as long each
// time, at most 30 s; failed is told of each attempt that will be retried.
// It returns the last error.
func patiently(patience, first time.Duration, try func() error, failed func(attempt int, err error)) error {
	deadline := time.Now().Add(patience)
	delay := first
	for attempt := 1; ; attempt++ {
		err := try()
		if err == nil || !transient(err) || !time.Now().Add(delay).Before(deadline) {
			return err
		}
		if failed != nil {
			failed(attempt, err)
		}
		time.Sleep(delay)
		delay = min(2*delay, 30*time.Second)
	}
}
