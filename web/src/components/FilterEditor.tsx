// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { ASSET_ATTRS, MAX_CONDITIONS, OPS, USER_ATTRS, splitValues, type Attr, type AttributeCondition, type AttributeFilter, type Op } from '../lib/attrFilter';

/*
 * The editor of an attribute filter (ADR-0160): a row per condition.
 */

interface Props {
  id: string;
  kind: 'user' | 'asset';
  value: AttributeFilter;
  onChange: (f: AttributeFilter) => void;
}

export function FilterEditor({ id, kind, value, onChange }: Props) {
  const t = useT();
  const attrs = kind === 'user' ? USER_ATTRS : ASSET_ATTRS;
  const set = (i: number, c: Partial<AttributeCondition>) => {
    onChange(value.map((x, j) => (j === i ? { ...x, ...c } : x)));
  };
  return (
    <div className="afilter" id={id}>
      {value.map((c, i) => {
        const ops = OPS.filter((o) => o !== 'in_network' || c.attr === 'address');
        return (
          <div key={`${String(i)}-${String(value.length)}`} className="afilter-row" role="group" aria-label={t('filter.condition', { n: i + 1 })}>
            <select
              className="box"
              aria-label={t('filter.attr')}
              value={c.attr}
              onChange={(e) => {
                const attr = e.target.value as Attr;
                set(i, { attr, op: c.op === 'in_network' && attr !== 'address' ? 'equals' : c.op });
              }}
            >
              {attrs.map((a) => (
                <option key={a} value={a}>{t(`filter.attr.${a}` as Key)}</option>
              ))}
            </select>
            <select className="box" aria-label={t('filter.op')} value={c.op} onChange={(e) => { set(i, { op: e.target.value as Op }); }}>
              {ops.map((o) => (
                <option key={o} value={o}>{t(`filter.op.${o}` as Key)}</option>
              ))}
            </select>
            <input
              className="box"
              aria-label={t('filter.values')}
              spellCheck={false}
              maxLength={2000}
              placeholder={c.op === 'in_network' ? '10.0.0.0/8, 10.1.0.1-10.1.0.50' : t('filter.valuesHint')}
              defaultValue={c.values.join(', ')}
              onChange={(e) => { set(i, { values: splitValues(e.target.value) }); }}
            />
            <button type="button" className="btn" aria-label={t('filter.remove', { n: i + 1 })} onClick={() => { onChange(value.filter((_, j) => j !== i)); }}>
              ×
            </button>
          </div>
        );
      })}
      {value.length < MAX_CONDITIONS && (
        <button
          type="button"
          className="btn"
          onClick={() => { onChange([...value, { attr: attrs[0] as Attr, op: 'equals', values: [] }]); }}
        >
          + {t('filter.add')}
        </button>
      )}
    </div>
  );
}

