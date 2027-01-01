// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { useT } from '../lib/i18n';
import { matchOptions, type ComboOption } from '../lib/combo';

/**
 * A search field that suggests what matches among hundreds of options
 * (users, groups, folders, assets): typing narrows the list, arrows move,
 * Enter or a click picks. With `value`, it holds one choice and shows its
 * label; without, each pick is handed over and the field empties, to add
 * the next one. With `onSearch`, the options come from the server: it hears
 * the text typed ('' when the field closes), and `truncated` says that more
 * match than shown.
 */
export function Combo({
  id,
  label,
  options,
  onPick,
  value,
  placeholder,
  disabled,
  onSearch,
  truncated,
}: {
  id: string;
  label: string;
  options: readonly ComboOption[];
  onPick: (id: string) => void;
  value?: string;
  placeholder?: string;
  disabled?: boolean;
  onSearch?: (text: string) => void;
  truncated?: boolean;
}) {
  const t = useT();
  const list = useId();
  const chosen = value ? options.find((o) => o.id === value) : undefined;
  const [text, setText] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const shown = text ?? chosen?.label ?? '';
  // The input keeps the focus, so the list does not follow the highlighted
  // option by itself: arrows bring it into view.
  const keyed = useRef(false);
  useEffect(() => {
    if (!keyed.current) return;
    keyed.current = false;
    const el = document.getElementById(`${list}-${String(active)}`);
    if (el && 'scrollIntoView' in el) el.scrollIntoView({ block: 'nearest' });
  }, [active, list]);
  const { items, more } = matchOptions(options, text ?? '');
  const search = (s: string | null) => {
    setText(s);
    onSearch?.(s ?? '');
  };
  const pick = (o: ComboOption) => {
    onPick(o.id);
    search(null);
    setOpen(false);
    setActive(0);
  };
  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      keyed.current = true;
      setOpen(true);
      setActive((a) => Math.min(a + 1, items.length - 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      keyed.current = true;
      setActive((a) => Math.max(a - 1, 0));
    } else if (e.key === 'Enter') {
      // While a search is under way, Enter belongs to it: with no match, it
      // must not fall through and submit the surrounding form.
      if (!open && text === null) return;
      e.preventDefault();
      const o = items[active];
      if (open && o) pick(o);
    } else if (e.key === 'Escape' && open) {
      e.stopPropagation();
      setOpen(false);
      search(null);
    }
  };
  return (
    <span className="combo">
      <input
        id={id}
        className="box"
        role="combobox"
        aria-label={label}
        aria-expanded={open}
        aria-controls={list}
        aria-autocomplete="list"
        aria-activedescendant={open && items[active] ? `${list}-${String(active)}` : undefined}
        autoComplete="off"
        spellCheck={false}
        maxLength={200}
        disabled={disabled}
        placeholder={placeholder ?? t('combo.search')}
        value={shown}
        onChange={(e) => {
          search(e.target.value);
          setOpen(true);
          setActive(0);
        }}
        onFocus={() => { setOpen(true); }}
        // Still focused after a choice.
        onClick={() => { setOpen(true); }}
        onBlur={() => {
          setOpen(false);
          search(null);
        }}
        onKeyDown={onKeyDown}
      />
      {open && !disabled && (
        <ul id={list} role="listbox" aria-label={label} className="combo-list">
          {items.map((o, i) => (
            <li
              key={o.id}
              id={`${list}-${String(i)}`}
              role="option"
              aria-selected={i === active}
              className={i === active ? 'on' : undefined}
              // mousedown, before the field's blur closes the list.
              onMouseDown={(e) => {
                e.preventDefault();
                pick(o);
              }}
              onMouseEnter={() => { setActive(i); }}
            >
              {o.label}
            </li>
          ))}
          {items.length === 0 && <li className="f">{t('combo.none')}</li>}
          {more > 0 && <li className="f">{t('combo.more', { n: more })}</li>}
          {more === 0 && truncated && <li className="f">{t('combo.refine')}</li>}
        </ul>
      )}
    </span>
  );
}
