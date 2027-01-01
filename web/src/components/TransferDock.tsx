// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, useSyncExternalStore } from 'react';
import { type T, useDateFormat, useT } from '../lib/i18n';
import { duration, FILE_ERRORS, type Transfer, type TransferQueue } from '../lib/transferQueue';
import { StopDialog } from './FileDialogs';
import { Icon, IconBtn } from './Icon';

function stateOf(t: T, fmt: ReturnType<typeof useDateFormat>, x: Transfer): string {
  if (x.state === 'waiting') return t('files.waiting');
  if (x.state === 'done') return `${t('files.done')} · ${fmt.size(x.done)}`;
  if (x.state === 'error') return x.error ? t(FILE_ERRORS[x.error]) : t('files.partial', { n: x.failed.length });
  return x.total > 0 ? `${String(Math.floor((x.done / x.total) * 100))} % · ${fmt.size(x.done)} / ${fmt.size(x.total)}` : '…';
}

/** The transfers under the two sides of the file browser: the latest first, folded at will. */
export function TransferDock({ queue }: { queue: TransferQueue }) {
  const t = useT();
  const fmt = useDateFormat();
  const items = useSyncExternalStore(queue.subscribe, queue.snapshot);
  const [open, setOpen] = useState(true);
  const [stopping, setStopping] = useState(0);
  if (items.length === 0) return null;
  const left = items.filter((x) => x.state === 'waiting' || x.state === 'running');
  const running = items.find((x) => x.state === 'running');
  // The question goes away with the transfer it is about.
  const asked = running?.key === stopping && running.inPlace ? running : undefined;
  return (
    <section className="fd" aria-label={t('files.transfers')}>
      <div className="fd-head">
        <button type="button" className="fd-fold" aria-expanded={open} onClick={() => { setOpen(!open); }}>
          <Icon id={open ? 'down' : 'right'} size={12} />
          <span className="cap">{t('files.transfers')}</span>
          {left.length > 0 && <span className="hi b">{left.length}</span>}
        </button>
        {running && running.rate > 0 && (
          <span className="d">
            {t('files.rate', { rate: fmt.size(running.rate), left: duration(left.reduce((n, x) => n + Math.max(0, x.total - x.done), 0) / running.rate) })}
          </span>
        )}
        <IconBtn id="trash" size={14} className="end" label={t('files.clearDone')} disabled={left.length === items.length} onClick={() => { queue.clear(); }} />
      </div>
      {open && (
        <ul className="fd-list" aria-label={t('files.transfers')}>
          {items.map((x) => {
            const tone = x.state === 'done' ? ' go' : x.state === 'error' && x.error !== 'canceled' ? ' bad' : '';
            const share = x.state === 'done' ? 1 : x.total > 0 ? Math.min(1, x.done / x.total) : 0;
            const text = stateOf(t, fmt, x);
            return (
              <li key={x.key} className={tone.trim() || undefined}>
                <span className="d"><Icon id={x.way === 'up' ? 'toRight' : 'toLeft'} size={14} /></span>
                <span className="fd-name" title={x.name}>
                  {x.name}
                  {x.dir && x.files > 1 && <span className="f"> {t('files.nFiles', { n: x.files })}</span>}
                </span>
                <span className="fd-to f" title={x.to}>{x.to}</span>
                <span className="fd-bar" aria-hidden="true"><i style={{ width: `${String(share * 100)}%` }} /></span>
                <span className={`fd-state${tone || ' d'}`} title={x.failed.length > 0 ? x.failed.slice(0, 20).join('\n') : text}>{text}</span>
                {x.state === 'waiting' || x.state === 'running' ? (
                  <IconBtn id="x" size={13} className="kill" label={t('files.stop', { name: x.name })} onClick={() => { if (x.state === 'running' && x.inPlace) setStopping(x.key); else queue.stop(x.key); }} />
                ) : x.state === 'error' && x.error !== 'closed' ? (
                  <IconBtn id="reload" size={13} label={t('files.again', { name: x.name })} onClick={() => { queue.again(x.key); }} />
                ) : (
                  <span />
                )}
              </li>
            );
          })}
        </ul>
      )}
      {asked && <StopDialog name={asked.name} onStop={() => { queue.stop(asked.key); setStopping(0); }} onClose={() => { setStopping(0); }} />}
    </section>
  );
}
