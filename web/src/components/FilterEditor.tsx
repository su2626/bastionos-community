// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Fragment } from 'react';
import { Combo } from './Combo';
import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { ASSET_ATTRS, MAX_CONDITIONS, OPS, USER_ATTRS, splitValues, type Attr, type OrgCondition, type Op } from '../lib/attrFilter';

/*
 * The editor of an attribute filter (ADR-0160): a row per condition.
 */

interface Props {
  id: string;
  kind: 'user' | 'asset';
  value: OrgCondition[];
  onChange: (f: OrgCondition[]) => void;
  /** For a rule over the whole installation: where a group may be, and the organization proposed first. */
  orgs?: { options: { id: string; label: string }[]; first?: string };
}

export function FilterEditor({ id, kind, value, onChange, orgs }: Props) {
  const t = useT();
  const attrs = kind === 'user' ? USER_ATTRS : ASSET_ATTRS;
  const set = (i: number, c: Partial<OrgCondition>) => {
    onChange(value.map((x, j) => (j === i ? { ...x, ...c } : x)));
  };
  const first = (attr: Attr) => (orgs ? { organizations: attr === 'group' && orgs.first ? [orgs.first] : [] } : {});
  return (
    <div className="afilter" id={id}>
      {value.map((c, i) => {
        const ops = OPS.filter((o) => o !== 'in_network' || c.attr === 'address');
        return (
          <Fragment key={`${String(i)}-${String(value.length)}`}>
          <div className="afilter-row" role="group" aria-label={t('filter.condition', { n: i + 1 })}>
            <select
              className="box"
              aria-label={t('filter.attr')}
              value={c.attr}
              onChange={(e) => {
                const attr = e.target.value as Attr;
                set(i, { attr, op: c.op === 'in_network' && attr !== 'address' ? 'equals' : c.op, ...first(attr) });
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
          {orgs && c.attr === 'group' && (
            <span className="chips">
              {(c.organizations ?? []).map((o) => {
                const label = orgs.options.find((x) => x.id === o)?.label ?? o.slice(0, 8);
                return (
                  <span key={o} className="tag">
                    {label}{' '}
                    <button type="button" className="b" aria-label={t('sir.remove', { name: label })} onClick={() => { set(i, { organizations: (c.organizations ?? []).filter((x) => x !== o) }); }}>
                      ×
                    </button>
                  </span>
                );
              })}
              <Combo
                id={`${id}-org-${String(i)}`}
                label={t('filter.org')}
                placeholder={t('filter.org')}
                options={orgs.options.filter((o) => !(c.organizations ?? []).includes(o.id))}
                onPick={(o) => { set(i, { organizations: [...(c.organizations ?? []), o] }); }}
              />
            </span>
          )}
          </Fragment>
        );
      })}
      {value.length < MAX_CONDITIONS && (
        <button
          type="button"
          className="btn"
          onClick={() => { onChange([...value, { attr: attrs[0] as Attr, op: 'equals', values: [], ...first(attrs[0] as Attr) }]); }}
        >
          + {t('filter.add')}
        </button>
      )}
    </div>
  );
}

