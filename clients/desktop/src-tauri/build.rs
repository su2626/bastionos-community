// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

fn main() {
    // The application's own commands are allowed only where a capability
    // grants them: the settings window, never the console's pages.
    tauri_build::try_build(
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(&[
            "get_settings",
            "save_settings",
            "pick_program",
            "check_bastion",
            "open_bastion",
        ])),
    )
    .expect("tauri build");
}
