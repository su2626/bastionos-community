// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { ReactNode } from 'react';
import { kindOf, type Kind } from '../lib/access';

/*
 * One glyph per kind of asset, drawn for BastionOS (no vendor logo): a
 * monoline shape on a 24 grid, in the kind's colour (app.css, --ai-*),
 * mixed with the theme's text colour so that it reads on every theme.
 */
const GLYPHS: Record<Kind, ReactNode> = {
  // A penguin, seen from the front.
  linux: (
    <>
      <path d="M12 3.2c-2.3 0-3.6 1.9-3.6 4.3 0 1.3.2 2.2-.7 3.5C6.4 12.6 5 14.6 5 16.9 5 18.7 6.2 20 8 20h8c1.8 0 3-1.3 3-3.1 0-2.3-1.4-4.3-2.7-5.9-.9-1.3-.7-2.2-.7-3.5 0-2.4-1.3-4.3-3.6-4.3Z" />
      <path d="M9.6 13.2c0-1.4 1-2.4 2.4-2.4s2.4 1 2.4 2.4V17c0 1-.8 1.7-2.4 1.7S9.6 18 9.6 17Z" />
      <path d="M10.9 7.4v.1M13.1 7.4v.1" strokeWidth="2" />
      <path d="m11 9 1 .8 1-.8" />
    </>
  ),
  // Four panes.
  windows: (
    <>
      <path d="M4 5.5 11 4.6v6.9H4ZM13 4.3 20 3.4v8.1h-7ZM4 13.5h7v6.9l-7-.9ZM13 13.5h7v7.1l-7-.9Z" />
    </>
  ),
  // A prompt.
  unix: (
    <>
      <rect x="3.5" y="4.5" width="17" height="15" />
      <path d="m7 10 3 2.5L7 15M12 15.5h5" />
    </>
  ),
  // The command key.
  macos: (
    <path d="M9 9V6.8A2.3 2.3 0 1 0 6.8 9H9Zm0 0h6m-6 0v6m6-6V6.8A2.3 2.3 0 1 1 17.2 9H15Zm0 0v6m0 0h2.2a2.3 2.3 0 1 1-2.2 2.2V15Zm0 0H9m0 0v2.2A2.3 2.3 0 1 1 6.8 15H9Z" />
  ),
  // A switch: a box with its ports, and the links leaving it.
  network: (
    <>
      <rect x="3" y="10" width="18" height="7" />
      <path d="M6.5 13.5h1M10 13.5h1M13.5 13.5h1M17 13.5h.5M8 10V6.5h8V10M12 6.5V3.5" />
    </>
  ),
  // An elephant's head, its trunk down.
  postgresql: (
    <>
      <path d="M7.5 4h6.5a5.5 5.5 0 0 1 5.5 5.5V12a4 4 0 0 1-4 4H15v3.3a1.7 1.7 0 0 1-3.4 0V16H9.5A5.5 5.5 0 0 1 4 10.5V7.5A3.5 3.5 0 0 1 7.5 4Z" />
      <path d="M8 7.5c-1.4.4-2 1.6-1.6 3 .3 1 1.2 1.6 2.4 1.6" />
      <path d="M15.2 8.4v.1" strokeWidth="2" />
    </>
  ),
  // A dolphin over a wave.
  mysql: (
    <>
      <path d="M3.5 15.5c2.6-.3 4.6-2.2 6-4.6 1.5-2.6 3.6-4.5 6.5-4.4 2.3.1 3.9 1.4 4.5 3.1-1.7-.7-3 .2-3.2 1.6-.3 2-1.2 3.7-3 4.6l1.4 2.7-3.6-1.9c-2.8.6-5.6.3-8.6-1.1Z" />
      <path d="M3 20c2-1 4-1 6 0s4 1 6 0 4-1 6 0" />
    </>
  ),
  // A seal's head over a wave.
  mariadb: (
    <>
      <path d="M5 16c.5-4.5 3.4-8.4 7.6-9.6 2.4-.7 4.6-.2 5.9 1.3l1.8-.4-.8 1.6c.6 1.6.1 3.6-1.4 4.9-1.6 1.4-3.9 1.7-5.8 1.1C10.5 16.3 8 17 5 16Z" />
      <path d="M16.4 9.6v.1" strokeWidth="2" />
      <path d="M3 20c2-1 4-1 6 0s4 1 6 0 4-1 6 0" />
    </>
  ),
  // Columns of a table seen from the side: a column store.
  clickhouse: (
    <>
      <path d="M5 19V5M9.5 19V5M14 19V5" />
      <path d="M18.5 19v-6" />
      <path d="M3 19h18" />
    </>
  ),
  // Stacked disks with a wave across.
  sqlserver: (
    <>
      <ellipse cx="12" cy="5.5" rx="7" ry="2.5" />
      <path d="M5 5.5v13c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5v-13" />
      <path d="M5 12c2.3 1.8 4.7-1.6 7 0s4.7 1.8 7 0" />
    </>
  ),
  // A ring.
  oracle: <rect x="2.8" y="7" width="18.4" height="10" rx="5" />,
  // A leaf and its rib.
  mongodb: (
    <>
      <path d="M12 2.8c3 3.6 5 7 5 10.6 0 3.3-2.1 5.6-5 7.2-2.9-1.6-5-3.9-5-7.2 0-3.6 2-7 5-10.6Z" />
      <path d="M12 6.5v15" />
    </>
  ),
  // Stacked layers.
  redis: (
    <>
      <path d="m12 4 8 3.5-8 3.5-8-3.5Z" />
      <path d="m4 11.5 8 3.5 8-3.5M4 15.5 12 19l8-3.5" />
    </>
  ),
  // A helm: seven spokes in a wheel.
  kubernetes: (
    <>
      <path d="m12 2.8 7.2 3.5 1.8 7.8-5 6.3H8l-5-6.3 1.8-7.8Z" />
      <circle cx="12" cy="12" r="2.4" />
      <path d="M12 6v3.6M17.2 9.6l-3 1.6M16.2 16l-2.4-2.2M7.8 16l2.4-2.2M6.8 9.6l3 1.6" />
    </>
  ),
  // A server in a rack.
  host: (
    <>
      <rect x="4" y="4" width="16" height="7" />
      <rect x="4" y="13" width="16" height="7" />
      <path d="M7.5 7.5h1M7.5 16.5h1" />
    </>
  ),
};

/** The icon of an asset's kind, with its name for screen readers when `label` is given. */
export function AssetIcon({ platform, label, size = 20 }: { platform: string; label?: string; size?: number }) {
  const kind = kindOf(platform);
  return (
    <span className={`ai ai-${kind}`} {...(label ? { role: 'img', 'aria-label': label, title: label } : { 'aria-hidden': true })}>
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
        {GLYPHS[kind]}
      </svg>
    </span>
  );
}
