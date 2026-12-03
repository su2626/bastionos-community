// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Command ssh-gateway runs the BastionOS ssh-gateway service.
package main

import (
	"os"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/service"
)

func main() {
	os.Exit(app.Main(service.Name, service.Setup, openbao.Command(service.Name)))
}
