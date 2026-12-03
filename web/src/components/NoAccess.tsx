// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Link } from 'react-router';
import { useT } from '../lib/i18n';
import { useAllAssets } from '../lib/policies';
import { useAccessibleIds } from '../lib/access';
import { useReadsInventory, useSession } from '../lib/session';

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

export function NoAccessList({ org, className }: { org: string; className?: string }) {
  const t = useT();
  const { session } = useSession();
  const rows = useNoAccess(org);
  if (rows.length === 0) return null;
  return (
    <section className={`noacc${className ? ` ${className}` : ''}`} aria-label={t('noacc.title')}>
      <div className="noacc-head">
        <b>{t('noacc.title')}</b> <span className="f">{rows.length}</span>
        <p className="f">{t('noacc.hint')}</p>
      </div>
      <ul>
        {rows.map(({ asset, reason }) => {
          const policy = new URLSearchParams({ user: session.user.id, asset: asset.id, name: t('noacc.policyName', { asset: asset.name }) });
          return (
            <li key={asset.id}>
              <span className="noacc-name">{asset.name}</span> <span className="f">{asset.address}</span>
              <span className="noacc-why">{reason === 'account' ? t('noacc.noAccount') : t('noacc.noPolicy')}</span>
              {reason === 'account' ? (
                <Link to={`/admin/assets/${asset.id}`}>{t('noacc.addAccount')} →</Link>
              ) : (
                <Link to={`/admin/policies/new?${policy.toString()}`}>{t('noacc.addPolicy')} →</Link>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
