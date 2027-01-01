// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useState } from 'react';
import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useIsAdmin } from '../lib/session';
import { IconBtn } from './Icon';

const GLOBAL: [string, Key][] = [
  ['ctrl k', 'pal.title'],
  ['g h', 'cls.home'],
  ['g t', 'cls.terminal'],
  ['g p', 'cls.settings'],
  ['g m', 'nav.fold'],
];
const ADMIN: [string, Key][] = [
  ['g 1…3', 'nav.keySpaces'],
  ['g d', 'cls.dash'],
  ['g a', 'cls.assets'],
  ['g r', 'cls.rules'],
  ['g s', 'cls.sessions'],
];
const LISTS: [string, Key][] = [
  ['/', 'keys.filter'],
  ['j k', 'keys.move'],
  ['↵', 'keys.open'],
];

/** The keyboard shortcuts, in a window of their own; the terminal's when it is open. */
export function Shortcuts({ terminal }: { terminal: boolean }) {
  const t = useT();
  const admin = useIsAdmin();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const show = () => {
      setOpen(true);
    };
    window.addEventListener('bastionos:shortcuts', show);
    return () => {
      window.removeEventListener('bastionos:shortcuts', show);
    };
  }, []);
  if (!open) return null;
  const close = () => {
    setOpen(false);
  };
  const rows = terminal ? [] : [...GLOBAL, ...(admin ? ADMIN : []), ...LISTS];
  return (
    <div
      className="overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) close();
      }}
      onKeyDown={(e) => {
        if (e.key === 'Escape') close();
      }}
    >
      <div className="dialog" role="dialog" aria-modal="true" aria-label={t('nav.shortcuts')}>
        <div className="dialog-head">
          <b>{t('nav.shortcuts')}</b>
          <IconBtn id="x" label={t('common.close')} className="end" autoFocus onClick={close} />
        </div>
        {terminal ? (
          <>
            <p>{t('trm.hint')}</p>
            <p>{t('trm.splitHint')}</p>
            <p>{t('term.note')}</p>
          </>
        ) : (
          <dl className="shortcuts">
            {rows.map(([k, label]) => (
              <div key={k}>
                <dt>
                  <kbd>{k}</kbd>
                </dt>
                <dd>{t(label)}</dd>
              </div>
            ))}
          </dl>
        )}
      </div>
    </div>
  );
}
