// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useId, useState } from 'react';
import { useDateFormat } from '../lib/i18n';
import { useSession } from '../lib/session';

/**
 * The session watermark (ADR-0071): the viewer's name, the target and the
 * time, tiled diagonally over a terminal, a file browser, a desktop, a live
 * view or a replay, when the organization asks for it. It deters photos and
 * screenshots of a screen; it is drawn by the console, so it is a deterrent,
 * not a control. Drawn as inline SVG: the console's Content-Security-Policy
 * allows no injected styles or data: images.
 */
// Tile metrics for the 13px monospace font of .watermark (a character is
// at most 0.6em wide).
const CHAR_WIDTH = 8;
const LINE_HEIGHT = 18;
const PAD = 24;
const GAP = 40;
const MAX_CHARS = 48;

function clip(s: string): string {
  return s.length > MAX_CHARS ? `${s.slice(0, MAX_CHARS - 1)}…` : s;
}

export function Watermark({ org, detail }: { org?: string; detail?: string }) {
  const { session, orgs, org: current } = useSession();
  const o = org ? orgs.find((x) => x.id === org) : current;
  return <WatermarkTiles on={o?.session_watermark ?? true} viewer={session.user.username} detail={detail} />;
}

/**
 * The watermark's tiles for a viewer named viewer, without a console
 * session: a guest's page (ADR-0123) draws it with the guest's name.
 */
export function WatermarkTiles({ on, viewer, detail }: { on: boolean; viewer: string; detail?: string | undefined }) {
  const fmt = useDateFormat();
  const id = useId();
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    if (!on) return;
    const timer = window.setInterval(() => { setNow(new Date()); }, 60_000);
    return () => { window.clearInterval(timer); };
  }, [on]);
  if (!on) return null;
  // One identifier per line, each cut to MAX_CHARS, and a tile wide enough
  // for the longest: a pattern clips what overflows its tile.
  const lines = [viewer, detail, fmt.dateTime(now.toISOString())]
    .filter((x): x is string => !!x)
    .map(clip);
  const width = Math.max(...lines.map((l) => l.length)) * CHAR_WIDTH + 2 * PAD;
  const height = lines.length * LINE_HEIGHT + 2 * GAP;
  const pattern = `wm${id.replace(/[^a-zA-Z0-9]/g, '')}`;
  return (
    <svg className="watermark" aria-hidden="true" data-testid="watermark" focusable="false">
      <defs>
        <pattern id={pattern} width={width} height={height} patternUnits="userSpaceOnUse" patternTransform="rotate(-24)">
          <text x={PAD} y={GAP} fill="currentColor">
            {lines.map((l) => (
              <tspan key={l} x={PAD} dy={LINE_HEIGHT}>{l}</tspan>
            ))}
          </text>
        </pattern>
      </defs>
      <rect width="100%" height="100%" fill={`url(#${pattern})`} />
    </svg>
  );
}
