// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef, useState, type ReactNode } from 'react';

/**
 * A panel under its button: closes on Escape, on a click elsewhere, and
 * when what it holds asks for it.
 */
export function Pop({ button, label, className, children }: { button: (p: { open: boolean; toggle: () => void }) => ReactNode; label: string; className?: string; children: (close: () => void) => ReactNode }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', away);
    return () => {
      document.removeEventListener('mousedown', away);
    };
  }, [open]);
  return (
    <div
      className="popw"
      ref={ref}
      onKeyDown={(e) => {
        if (e.key !== 'Escape' || !open) return;
        e.stopPropagation();
        setOpen(false);
        ref.current?.querySelector('button')?.focus();
      }}
    >
      {button({
        open,
        toggle: () => {
          setOpen(!open);
        },
      })}
      {open && (
        <div className={`pop${className ? ` ${className}` : ''}`} role="group" aria-label={label}>
          {children(() => {
            setOpen(false);
          })}
        </div>
      )}
    </div>
  );
}
