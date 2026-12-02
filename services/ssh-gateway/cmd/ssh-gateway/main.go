// SPDX-License-Identifier: BUSL-1.1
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
