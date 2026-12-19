// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Link } from 'react-router';
import { useAccessRequests, useAccessWorkflow } from '../lib/accessRequests';
import { useConnectionActivity } from '../lib/connections';
import { useT } from '../lib/i18n';
import { useSummary } from '../lib/inventory';
import type { Key } from '../lib/messages';
import { useSecurity, useSecuritySummary } from '../lib/security';
import { useSession } from '../lib/session';

/*
 * What needs someone, on the dashboards: sessions running now, requests
 * waiting for an approval, assets nobody can open, accounts without a
 * secret, open security alerts. Only what is there and what the caller may
 * read; each line leads to the page where it is handled.
 */

interface Line {
  n: number;
  more?: boolean;
  label: Key;
  to: string;
  tone?: 'hi' | 'bad';
}

export function ToDo({ className }: { className?: string }) {
  const t = useT();
  const { org, permissions } = useSession();
  const id = org?.id ?? '';
  const has = (p: string) => permissions.has(p);
  const summary = useSummary(id).data;
  const activity = useConnectionActivity(id, 7, has('sessions:read')).data;
  const workflow = useAccessWorkflow();
  const waiting = useAccessRequests(id, 'to_approve', '', workflow !== undefined).data;
  const security = useSecurity();
  const alerts = useSecuritySummary(id, security !== undefined).data;

  const lines: Line[] = [];
  if (activity && activity.open > 0) lines.push({ n: activity.open, label: 'todo.live', to: '/admin/sessions' });
  if (waiting) {
    const n = waiting.pages.flatMap((p) => p.items).length;
    if (n > 0) lines.push({ n, more: waiting.pages.at(-1)?.next_cursor !== undefined, label: 'todo.requests', to: '/requests', tone: 'hi' });
  }
  if (alerts) {
    const n = Object.values(alerts.open).reduce((a, b) => a + b, 0);
    if (n > 0) lines.push({ n, label: 'todo.alerts', to: '/admin/security', tone: (alerts.open.high ?? 0) > 0 ? 'bad' : 'hi' });
  }
  if (summary && summary.assets_without_account > 0) lines.push({ n: summary.assets_without_account, label: 'todo.noAccount', to: '/admin/assets', tone: 'hi' });
  if (summary && summary.accounts_without_secret > 0) lines.push({ n: summary.accounts_without_secret, label: 'todo.noSecret', to: '/admin/accounts' });

  return (
    <section className={`pn todo${className ? ` ${className}` : ''}`} aria-label={t('todo.title')}>
      <div className="sec">
        <b>{t('todo.title')}</b>
      </div>
      {lines.length === 0 ? (
        <p className="d">{summary ? t('todo.none') : '·'}</p>
      ) : (
        <ul>
          {lines.map((l) => (
            <li key={l.label}>
              <Link to={l.to}>
                <span className={`num ${l.tone ?? ''}`}>{l.n}{l.more ? '+' : ''}</span> {t(l.label)}
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
