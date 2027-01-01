// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/** Opens the list of keyboard shortcuts, from any menu. */
export function askShortcuts() {
  window.dispatchEvent(new Event('bastionos:shortcuts'));
}
