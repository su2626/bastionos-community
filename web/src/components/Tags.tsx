// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useId, useState } from 'react';
import { useT } from '../lib/i18n';
import { normalizeTag } from '../lib/inventory';

/** Tags as chips; with onPick each one is a button (to filter by it). */
export function TagChips({
  tags,
  onPick,
  onRemove,
  disabled,
}: {
  tags: string[];
  onPick?: (t: string) => void;
  onRemove?: (t: string) => void;
  disabled?: boolean;
}) {
  const t = useT();
  if (tags.length === 0) return null;
  return (
    <span className="chips">
      {tags.map((tag) =>
        onRemove ? (
          <button key={tag} type="button" className="chip" disabled={disabled} title={t('tags.remove', { tag })} aria-label={t('tags.remove', { tag })} onClick={(e) => { e.stopPropagation(); onRemove(tag); }}>
            #{tag} ×
          </button>
        ) : onPick ? (
          <button key={tag} type="button" className="chip" title={t('tags.filterBy', { tag })} onClick={(e) => { e.stopPropagation(); onPick(tag); }}>
            #{tag}
          </button>
        ) : (
          <span key={tag} className="chip">
            #{tag}
          </span>
        ),
      )}
    </span>
  );
}

/**
 * A field that adds one tag on Enter, suggesting the organization's tags.
 * Refuses (and says so) what the server would refuse.
 */
export function TagInput({ label, suggestions, onAdd, disabled }: { label: string; suggestions: string[]; onAdd: (tag: string) => void; disabled?: boolean }) {
  const t = useT();
  const id = useId();
  const [v, setV] = useState('');
  const [bad, setBad] = useState(false);
  const add = () => {
    if (!v.trim()) return;
    const n = normalizeTag(v);
    if (!n) {
      setBad(true);
      return;
    }
    onAdd(n);
    setV('');
    setBad(false);
  };
  return (
    <span className="tag-input">
      <input
        className="box"
        list={`${id}-tags`}
        value={v}
        disabled={disabled}
        aria-label={label}
        aria-invalid={bad}
        placeholder={label}
        maxLength={64}
        onChange={(e) => { setV(e.target.value); setBad(false); }}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            add();
          }
        }}
      />
      <datalist id={`${id}-tags`}>
        {suggestions.map((s) => (
          <option key={s} value={s} />
        ))}
      </datalist>
      {bad && (
        <span className="bad" role="alert">
          {t('tags.invalid')}
        </span>
      )}
    </span>
  );
}
