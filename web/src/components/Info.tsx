// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems
import { useId, useState } from 'react';
import { useT } from '../lib/i18n';

/** A small « i » that shows a line of help when clicked, instead of text on the page. */
export function Info({ text }: { text: string }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <span className="info">
      <button
        type="button"
        className="info-btn"
        aria-label={t('info.more')}
        aria-expanded={open}
        aria-controls={id}
        onClick={() => { setOpen(!open); }}
        onKeyDown={(e) => { if (e.key === 'Escape') setOpen(false); }}
        onBlur={() => { setOpen(false); }}
      >
        i
      </button>
      {open && (
        <span id={id} role="note" className="info-pop">
          {text}
        </span>
      )}
    </span>
  );
}
