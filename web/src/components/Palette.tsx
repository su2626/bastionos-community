// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router';
import { useT } from '../lib/i18n';
import { pagesOf, SETTINGS, useNav } from '../lib/nav';
import { useSession } from '../lib/session';
import { defaultAccount, useMyTargets } from '../lib/targets';
import { parseTarget } from '../lib/terminal';
import { Icon } from './Icon';
import type { IconId } from './icons';

interface Entry {
  key: string;
  /** What Enter does, in a word: open a page, connect to a target. */
  kind: 'page' | 'connect';
  icon: IconId;
  label: string;
  hint: string;
  to: string;
  newTab?: boolean;
}

const MAX_TARGETS = 8;

/** Lower case without accents, so that "regles" finds "règles". */
function fold(s: string): string {
  return s.normalize('NFD').replace(/\p{Diacritic}/gu, '').toLowerCase();
}

/**
 * The command palette: Ctrl+K (or ⌘K) from anywhere, a field included.
 * Type a few letters to open a page of any space, or the name or address
 * of an asset to connect to it with its first account; account@asset
 * connects with that account. The targets are read when the palette opens.
 */
export function Palette() {
  const t = useT();
  const navigate = useNavigate();
  const { org } = useSession();
  const { spaces } = useNav();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const [at, setAt] = useState(0);
  const listId = useId();
  const keyed = useRef(false);
  const input = useRef<HTMLInputElement>(null);
  const back = useRef<HTMLElement | null>(null);
  const targets = useMyTargets(open ? (org?.id ?? '') : '');

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // In a terminal Ctrl+K belongs to the remote shell (readline cuts the
      // end of the line): the palette leaves it there, whole.
      if (e.target instanceof Element && e.target.closest('.webterm, .live-control')) return;
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setOpen((was) => {
          if (!was) back.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
          return !was;
        });
        setQ('');
        setAt(0);
      }
    };
    const onAsk = () => {
      back.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      setQ('');
      setAt(0);
      setOpen(true);
    };
    window.addEventListener('keydown', onKey);
    window.addEventListener('bastionos:palette', onAsk);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('bastionos:palette', onAsk);
    };
  }, []);

  const pages = useMemo<Entry[]>(() => {
    const out: Entry[] = [];
    for (const s of spaces)
      for (const sec of s.sections)
        for (const i of sec.items.flatMap(pagesOf))
          out.push({ key: `p${i.to}`, kind: 'page', icon: i.icon, label: t(i.title), hint: t(s.title), to: i.to, ...(i.newTab ? { newTab: true } : {}) });
    out.push({ key: `p${SETTINGS.to}`, kind: 'page', icon: SETTINGS.icon, label: t(SETTINGS.title), hint: '', to: SETTINGS.to });
    return out;
  }, [spaces, t]);

  const entries = useMemo<Entry[]>(() => {
    const needle = fold(q.trim());
    const out: Entry[] = [];
    const typed = q.includes('@') ? parseTarget(q.trim()) : null;
    if (typed) {
      const target = `${typed.account}@${typed.asset}`;
      out.push({ key: `t${target}`, kind: 'connect', icon: 'term', label: target, hint: t('pal.typed'), to: `/connect/${encodeURIComponent(target)}` });
    }
    out.push(...pages.filter((p) => !needle || fold(p.label).includes(needle) || fold(p.hint).includes(needle)));
    if (needle && !typed) {
      let n = 0;
      for (const a of targets.data?.assets ?? []) {
        if (n >= MAX_TARGETS) break;
        if (!fold(a.name).includes(needle) && !a.address.includes(needle)) continue;
        const account = defaultAccount(a, 'ssh');
        if (!account) continue;
        const target = `${account.username}@${a.name}`;
        out.push({ key: `a${a.id}`, kind: 'connect', icon: 'term', label: target, hint: a.address, to: `/connect/${encodeURIComponent(target)}` });
        n++;
      }
    }
    return out;
  }, [q, pages, targets.data, t]);

  useEffect(() => {
    // Moved with the arrows: keep the chosen option in sight, since the focus stays in the field.
    if (!keyed.current) return;
    keyed.current = false;
    const el = document.getElementById(`${listId}-${String(at)}`);
    if (el && 'scrollIntoView' in el) el.scrollIntoView({ block: 'nearest' });
  }, [at, listId]);

  if (!open) return null;
  const close = () => {
    setOpen(false);
    back.current?.focus();
  };
  const run = (e: Entry | undefined) => {
    if (!e) return;
    setOpen(false);
    if (e.newTab) window.open(e.to, '_blank', 'noopener');
    else void navigate(e.to);
  };
  const cur = Math.min(at, Math.max(0, entries.length - 1));
  return (
    <div
      className="overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) close();
      }}
    >
      <div className="dialog pal" role="dialog" aria-modal="true" aria-label={t('pal.title')}>
        <label className="pal-in">
          <Icon id="inspect" />
          <input
            ref={input}
            autoFocus
            value={q}
            role="combobox"
            aria-expanded="true"
            aria-controls={listId}
            aria-activedescendant={entries[cur] ? `${listId}-${String(cur)}` : undefined}
            aria-label={t('pal.title')}
            placeholder={t('pal.placeholder')}
            autoCapitalize="off"
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => {
              setQ(e.target.value);
              setAt(0);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                e.preventDefault();
                close();
              } else if (e.key === 'ArrowDown') {
                e.preventDefault();
                keyed.current = true;
                setAt(entries.length ? (cur + 1) % entries.length : 0);
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                keyed.current = true;
                setAt(entries.length ? (cur - 1 + entries.length) % entries.length : 0);
              } else if (e.key === 'Enter') {
                e.preventDefault();
                run(entries[cur]);
              }
            }}
          />
          <kbd>esc</kbd>
        </label>
        <ul className="pal-list" id={listId} role="listbox" aria-label={t('pal.results')}>
          {entries.map((e, i) => (
            <li
              key={e.key}
              id={`${listId}-${String(i)}`}
              role="option"
              aria-selected={i === cur}
              className={i === cur ? 'on' : undefined}
              onMouseMove={() => {
                setAt(i);
              }}
              onMouseDown={(ev) => {
                ev.preventDefault();
                run(e);
              }}
            >
              <Icon id={e.icon} />
              <span className="pal-l">{e.label}</span>
              <span className="pal-h">{e.hint}</span>
              <span className="pal-k">{t(e.kind === 'connect' ? 'pal.connect' : 'pal.open')}</span>
            </li>
          ))}
          {entries.length === 0 && <li className="f">{targets.isFetching ? t('common.loading') : t('pal.none')}</li>}
        </ul>
        <p className="pal-foot f">{t('pal.help')}</p>
      </div>
    </div>
  );
}

/** The button of the top bar that opens the palette; shows its key. */
export function PaletteButton() {
  const t = useT();
  return (
    <button
      type="button"
      className="tq"
      title={t('pal.title')}
      aria-label={t('pal.title')}
      onClick={() => {
        window.dispatchEvent(new Event('bastionos:palette'));
      }}
    >
      <Icon id="inspect" size={15} />
      <kbd>ctrl k</kbd>
    </button>
  );
}
