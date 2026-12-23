// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/** The version the demo shows: the Helm chart's, given by scripts/build-demo.sh. */
export const DEMO_VERSION = (import.meta.env.VITE_DEMO_VERSION as string | undefined) ?? 'dev';
