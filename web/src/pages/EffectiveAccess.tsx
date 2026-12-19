// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { Link } from 'react-router';
import { Info } from '../components/Info';
import { ErrorLine, Loading } from '../components/ui';
import type { MyAccess } from '../lib/access';
import { api } from '../lib/http';
import { useT } from '../lib/i18n';
import { usePolicies } from '../lib/policies';

/*
 * What a member may open now, and by which rules (GET members/{id}/access):
 * the answer to « who can reach what » without simulating account by
 * account. One line per asset, protocol and account, with the rules behind
 * it; the member's address is not known, so rules limited to some
 * addresses do not count.
 */

const PAGE = 50;

function useMemberAccess(org: string, user: string, q: string, limit: number) {
  return useQuery({
    queryKey: ['member-access', org, user, q, limit],
    queryFn: ({ signal }) => {
      const p = new URLSearchParams({ limit: String(limit) });
      if (q) p.set('q', q);
      return api<MyAccess>('GET', `/orgs/${org}/members/${user}/access?${p.toString()}`, undefined, signal);
    },
    placeholderData: keepPreviousData,
  });
}

export function EffectiveAccess({ org, user }: { org: string; user: string }) {
  const t = useT();
  const [q, setQ] = useState('');
  const [limit, setLimit] = useState(PAGE);
  const access = useMemberAccess(org, user, q.trim(), limit);
  const names = new Map((usePolicies(org).data?.items ?? []).map((p) => [p.id, p] as const));
  if (access.isPending) return <Loading />;
  if (access.isError) return <ErrorLine error={access.error} />;
  const page = access.data;
  return (
    <div className="eff-access">
      <div className="eff-head">
        <input
          className="box"
          type="search"
          maxLength={200}
          value={q}
          placeholder={t('eff.filter')}
          aria-label={t('eff.filter')}
          onChange={(e) => { setQ(e.target.value); setLimit(PAGE); }}
        />
        <span className="f">{t('eff.count', { n: page.total })}</span>
        <Info text={t('eff.info')} />
      </div>
      {page.items.length === 0 ? (
        <p className="f">{t(q ? 'eff.noMatch' : 'eff.none')}</p>
      ) : (
        <ul className="eff-list" aria-label={t('eff.title')}>
          {page.items.map((a) => (
            <li key={a.id}>
              <div className="eff-asset">
                <Link className="b link" to={`/admin/assets/${a.id}`}>{a.name}</Link>
                <span className="f">{a.address}</span>
              </div>
              {a.access.flatMap((pr) =>
                pr.accounts.map((c) => (
                  <div key={`${pr.protocol}/${c.id}`} className="eff-line">
                    <span className="eff-proto">{pr.protocol}</span>
                    <span className="eff-acct">
                      {c.username}
                      {c.privileged ? <span className="tag">{t('eff.privileged')}</span> : null}
                    </span>
                    <span className="eff-rules">
                      {(c.policy_ids ?? []).map((id) => {
                        const p = names.get(id);
                        const deny = p?.effect === 'deny';
                        return (
                          <Link key={id} className={`link${deny ? ' bad' : ''}`} to={`/admin/policies/${id}`} title={deny ? t('eff.deny') : t('eff.rules')}>
                            {p?.name ?? id.slice(0, 8)}
                          </Link>
                        );
                      })}
                    </span>
                    <span className="f eff-acts" title={c.actions.map((x) => t(`action.${x}`)).join(', ')}>{c.actions.map((x) => t(`eff.act.${x}`)).join(' · ')}</span>
                  </div>
                )),
              )}
            </li>
          ))}
        </ul>
      )}
      {(page.items.length < page.total || page.truncated) && (
        <div className="actions pad-top">
          {page.items.length < page.total && limit < 500 && (
            <button type="button" className="btn" onClick={() => { setLimit(Math.min(500, limit + PAGE * 2)); }}>
              {t('eff.more', { n: page.total - page.items.length })}
            </button>
          )}
          {(page.truncated || (limit >= 500 && page.items.length < page.total)) && <span className="f">{t('eff.cut')}</span>}
        </div>
      )}
    </div>
  );
}
