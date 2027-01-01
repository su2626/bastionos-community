// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { InputHTMLAttributes, ReactNode } from 'react';
import { useT } from '../lib/i18n';
import { IconBtn } from './Icon';
import { Info } from './Info';

/**
 * The detail of a picked row, beside its list: a frame with the name and
 * its symbols on top, then parts separated by a rule, and the actions that
 * change or remove it at the foot.
 */
export function Panel({
  label,
  title,
  sub,
  phrase,
  state,
  acts,
  onClose,
  children,
}: {
  label: string;
  title: string;
  sub?: string | undefined;
  /** The title is a phrase of the interface, not the name of a thing: it takes a capital. */
  phrase?: boolean;
  state?: ReactNode;
  /** Symbols (IconBtn) shown before the closing cross. */
  acts?: ReactNode;
  onClose: () => void;
  children: ReactNode;
}) {
  const t = useT();
  return (
    <section className="pn sheet panel" aria-label={label}>
      <div className="sheet-head">
        <b title={title} className={phrase ? 'phrase' : undefined}>{title}</b>
        {sub && <span className="d sub" title={sub}>{sub}</span>}
        {state}
        <span className="end acts">
          {acts}
          <IconBtn id="x" label={t('common.close')} onClick={onClose} />
        </span>
      </div>
      {children}
    </section>
  );
}

/** One part of a panel: its title, a count, at most one small « i », and what acts on it at the right. */
export function Part({ title, count, info, acts, children }: { title?: string; count?: number | undefined; info?: string | undefined; acts?: ReactNode; children: ReactNode }) {
  return (
    <div className="part">
      {title && (
        <div className="part-head">
          <b>{title}</b>
          {count !== undefined && <span className="d">{count}</span>}
          {info && <Info text={info} />}
          {acts && <span className="end">{acts}</span>}
        </div>
      )}
      {children}
    </div>
  );
}

/** The foot of a panel: what switches it off or removes it. */
export function PanelFoot({ children }: { children: ReactNode }) {
  return <div className="part panel-foot actions">{children}</div>;
}

/**
 * A box to tick and its name on one line. The explanation stays behind a
 * small « i », outside the label, so the box is named by its name alone.
 */
export function Choice({
  name,
  note,
  info,
  tip,
  ...input
}: { name: string; note?: string | undefined; info?: string | undefined; tip?: string | undefined } & Omit<InputHTMLAttributes<HTMLInputElement>, 'name'> & { group?: string }) {
  const { group, ...rest } = input;
  return (
    <div className="choice">
      <label title={tip}>
        <input {...rest} {...(group ? { name: group } : {})} />
        <span>{name}</span>
      </label>
      {note && <span className="d note">{note}</span>}
      {info && <Info text={info} />}
    </div>
  );
}
