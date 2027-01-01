// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { Link } from 'react-router';
import { useT } from '../lib/i18n';
import { useAllAssets } from '../lib/policies';
import { useAccessibleIds } from '../lib/access';
import { useReadsInventory, useSession } from '../lib/session';
import { Icon } from './Icon';

/**
 * Assets an administrator may manage but not open: an administrator gets no
 * session without an access policy (ADR-0024), like everybody else. This
 * list only says why, and links to the fix; it grants nothing.
 */
function useNoAccess(org: string) {
  const admin = useReadsInventory();
  const assets = useAllAssets(org, admin && org !== '');
  // What the user may open by any protocol: a desktop reached by RDP only
  // is not "without a policy".
  const ids = useAccessibleIds(org, admin);
  const mine = ids.data;
  if (!admin || !mine) return [];
  return (assets.data?.items ?? [])
    .filter((a) => a.status === 'active' && !mine.has(a.id))
    .map((a) => ({ asset: a, reason: (a.active_accounts ?? 1) === 0 ? ('account' as const) : ('policy' as const) }))
    .sort((a, b) => a.asset.name.localeCompare(b.asset.name));
}

/** Where to repair it: an account to add on the asset, or a policy to create, filled in for the caller. */
function noAccessFix(asset: { id: string }, reason: 'account' | 'policy', user: string, name: string): string {
  return reason === 'account' ? `/admin/assets/${asset.id}` : `/admin/policies/new?${new URLSearchParams({ user, asset: asset.id, name }).toString()}`;
}

export function NoAccessList({ org }: { org: string }) {
  const t = useT();
  const { session } = useSession();
  const [open, setOpen] = useState(false);
  const rows = useNoAccess(org);
  if (rows.length === 0) return null;
  return (
    <section aria-label={t('noacc.title')}>
      <button type="button" className="cat" aria-expanded={open} title={t('noacc.hint')} onClick={() => { setOpen(!open); }}>
        <Icon id={open ? 'down' : 'right'} size={12} />
        {t('noacc.title')}
        <span className="n">{rows.length}</span>
      </button>
      {open && (
        <ul className="work-list">
          {rows.map(({ asset, reason }) => {
            const fix = t(reason === 'account' ? 'noacc.addAccount' : 'noacc.addPolicy');
            return (
              <li key={asset.id} className="work-row off">
                <Icon id="lock" />
                <span className="work-name">{asset.name}</span>
                <span className="work-addr">{asset.address}</span>
                <span className="work-acct">{reason === 'account' ? t('noacc.noAccount') : t('noacc.noPolicy')}</span>
                <span className="work-open">
                  <Link className="ib" to={noAccessFix(asset, reason, session.user.id, t('noacc.policyName', { asset: asset.name }))} title={fix} aria-label={`${fix} · ${asset.name}`}>
                    <Icon id="plus" />
                  </Link>
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
