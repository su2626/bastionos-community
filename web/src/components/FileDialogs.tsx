// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useId, useState, type ReactNode } from 'react';
import { type FileEntry } from '../lib/files';
import { useDateFormat, useT } from '../lib/i18n';

function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const t = useT();
  const id = useId();
  return (
    <div className="overlay" onClick={onClose}>
      <div
        className="dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby={id}
        onClick={(e) => { e.stopPropagation(); }}
        onKeyDown={(e) => {
          e.stopPropagation();
          if (e.key === 'Escape') onClose();
        }}
      >
        <div className="dialog-head">
          <b id={id} className="wr">{title}</b>
          <button type="button" className="x r" aria-label={t('common.close')} onClick={onClose}>
            ×
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

/** What to do with a name that is already there. */
export type Choice = 'replace' | 'both' | 'skip';

export interface Conflict {
  incoming: FileEntry;
  existing: FileEntry;
  /** Whether others follow, which may take the same answer. */
  more: boolean;
}

export function ConflictDialog({ incoming, existing, more, onChoice }: Conflict & { onChoice: (choice: Choice, all: boolean) => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const [all, setAll] = useState(false);
  const folders = incoming.dir && existing.dir;
  const line = (e: FileEntry) => [e.dir ? '' : fmt.size(e.size), e.mtime === '' ? '' : fmt.stamp(e.mtime)].filter(Boolean).join(' · ') || '—';
  return (
    <Dialog title={t('files.exists', { name: incoming.name })} onClose={() => { onChoice('skip', all); }}>
      {folders ? (
        <p className="d">{t('files.mergeNote')}</p>
      ) : (
        <div className="kv">
          <span className="d">{t('files.incoming')}</span>
          <span>{line(incoming)}</span>
          <span className="d">{t('files.inPlace')}</span>
          <span>{line(existing)}</span>
        </div>
      )}
      {more && (
        <label className="check">
          <input type="checkbox" checked={all} onChange={(e) => { setAll(e.target.checked); }} /> {t('files.forAll')}
        </label>
      )}
      <div className="actions">
        {incoming.dir === existing.dir && (
          <button type="button" autoFocus className="btn pri" onClick={() => { onChoice('replace', all); }}>
            {t(folders ? 'files.merge' : 'files.replace')}
          </button>
        )}
        <button type="button" className="btn" onClick={() => { onChoice('both', all); }}>
          {t('files.keepBoth')}
        </button>
        <button type="button" className="btn" onClick={() => { onChoice('skip', all); }}>
          {t('files.skip')}
        </button>
      </div>
    </Dialog>
  );
}

export function DeleteDialog({ names, asset, onDelete, onClose }: { names: readonly string[]; asset: string; onDelete: () => void; onClose: () => void }) {
  const t = useT();
  return (
    <Dialog title={names.length === 1 ? t('files.deleteOne', { name: names[0] ?? '' }) : t('files.deleteMany', { n: names.length })} onClose={onClose}>
      <p className="d">{t('files.deleteFinal', { asset })}</p>
      <div className="actions">
        <button type="button" className="btn kill" onClick={onDelete}>
          {t('files.delete')}
        </button>
        <button type="button" autoFocus className="btn" onClick={onClose}>
          {t('common.cancel')}
        </button>
      </div>
    </Dialog>
  );
}

/** Before an upload that overwrites a file in place is stopped. */
export function StopDialog({ name, onStop, onClose }: { name: string; onStop: () => void; onClose: () => void }) {
  const t = useT();
  return (
    <Dialog title={t('files.stopAsk', { name })} onClose={onClose}>
      <p className="d">{t('files.stopInPlace')}</p>
      <div className="actions">
        <button type="button" className="btn kill" onClick={onStop}>
          {t('files.stopNow')}
        </button>
        <button type="button" autoFocus className="btn" onClick={onClose}>
          {t('files.carryOn')}
        </button>
      </div>
    </Dialog>
  );
}
