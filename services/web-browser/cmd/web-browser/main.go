// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Command web-browser runs the isolated browsers of web sessions
// (ADR-0125).
package main

import (
	"os"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/services/web-browser/internal/service"
)

func main() {
	os.Exit(app.Main(service.Name, service.Setup))
}
