// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useRef, type PointerEvent } from 'react';
import { useT } from '../lib/i18n';
import { EQUAL, share } from '../lib/split';

/**
 * The line between two panes. Drag it to share the space differently,
 * double click it to share it equally again; with the keys, the arrows
 * move it and Home brings it back to the middle.
 */
export function Divider({
  axis,
  value,
  main,
  label,
  onMove,
}: {
  axis: 'col' | 'row';
  value: number;
  main: { current: HTMLElement | null };
  /** What it separates, when it is not two panes of the terminal space. */
  label?: string;
  /** keep: the move is over, remember it. */
  onMove: (f: number, keep: boolean) => void;
}) {
  const t = useT();
  const drag = useRef(false);
  const at = (e: PointerEvent) => {
    const r = main.current?.getBoundingClientRect();
    if (!r?.width || !r.height) return value;
    return share(axis === 'col' ? (e.clientX - r.left) / r.width : (e.clientY - r.top) / r.height);
  };
  const pct = Math.round(value * 100);
  // The drag follows the pointer outside the divider. Not every
  // environment has pointer capture (jsdom): the drag still works over it.
  const capture = (e: PointerEvent<HTMLDivElement>, on: boolean) => {
    const el: Partial<Pick<HTMLElement, 'setPointerCapture' | 'releasePointerCapture'>> = e.currentTarget;
    if (on) el.setPointerCapture?.(e.pointerId);
    else el.releasePointerCapture?.(e.pointerId);
  };
  return (
    <div
      role="separator"
      aria-orientation={axis === 'col' ? 'vertical' : 'horizontal'}
      aria-label={label ?? t(axis === 'col' ? 'trm.dividerCol' : 'trm.dividerRow')}
      aria-valuemin={15}
      aria-valuemax={85}
      aria-valuenow={pct}
      title={t('trm.dividerHint')}
      tabIndex={0}
      className={`ws-divider ${axis}`}
      style={axis === 'col' ? { left: `${String(value * 100)}%` } : { top: `${String(value * 100)}%` }}
      onPointerDown={(e) => {
        if (e.button !== 0) return;
        e.preventDefault();
        drag.current = true;
        capture(e, true);
      }}
      onPointerMove={(e) => {
        if (drag.current) onMove(at(e), false);
      }}
      onPointerUp={(e) => {
        if (!drag.current) return;
        drag.current = false;
        capture(e, false);
        onMove(at(e), true);
      }}
      onPointerCancel={() => {
        drag.current = false;
        onMove(value, true);
      }}
      onDoubleClick={() => { onMove(EQUAL[axis], true); }}
      onKeyDown={(e) => {
        const back = axis === 'col' ? 'ArrowLeft' : 'ArrowUp';
        const forth = axis === 'col' ? 'ArrowRight' : 'ArrowDown';
        if (e.ctrlKey || e.altKey || e.metaKey) return;
        if (e.key === back || e.key === forth) onMove(share(value + (e.key === back ? -0.05 : 0.05)), true);
        else if (e.key === 'Home') onMove(EQUAL[axis], true);
        else return;
        e.preventDefault();
        e.stopPropagation();
      }}
    />
  );
}
