// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Command controlplane runs the BastionOS controlplane service.
package main

import (
	"os"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/service"
)

func main() {
	os.Exit(app.Main(service.Name, service.Setup, service.MigrateCommand, service.AdminCommand, openbao.Command(service.Name), service.LicenseCommand, service.AuditCommand, service.RecordingsCommand, service.BackupTargetCommand, service.TimeSyncCommand))
}
