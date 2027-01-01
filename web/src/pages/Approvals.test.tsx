// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const now = Date.now();
const iso = (ms: number) => new Date(now + ms).toISOString();

const command = {
  id: 'rv-1', connection_id: 'c-1', channel: 1, source: 'terminal', command: 'systemctl restart nginx', redacted: false,
  user_id: 'u-bob', username: 'bob', asset_name: 'web-01', account_username: 'root',
  policy: { id: 'p-1', name: 'Restarts', version: 1, action: 'review' }, review_users: ['u-carol'], review_groups: [],
  status: 'pending', created_at: iso(-30_000), expires_at: iso(270_000), comment: '', may_decide: true,
};
const access = {
  id: 'cr-1', user_id: 'u-dan', username: 'dan', display_name: 'Dan', account_id: 'a-1', account_username: 'postgres', asset_name: 'pg-01',
  protocol: 'postgresql', client_address: '10.0.0.7', policy_ids: ['p-2'], review_users: [], review_groups: [],
  status: 'pending', created_at: iso(-10_000), expires_at: iso(110_000), comment: '', may_decide: true,
};
const live = {
  id: 'c-9', org_id: ORG.id, user_id: 'u-eve', username: 'eve', asset_id: 's-1', asset_name: 'api-01', account_id: 'a-2', account_username: 'deploy',
  protocol: 'ssh', gateway: 'gw', client_address: '10.0.0.8', status: 'active', actions: ['connect'], reason: '',
  authorized_at: iso(-600_000), expires_at: iso(600_000), started_at: iso(-590_000),
};

function server(perms: string[], commands: unknown[] = [command]) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [] } })),
    on('GET', new RegExp(`^${base}/command-reviews\\?view=to_review`), () => ({ status: 200, body: { items: commands } })),
    on('GET', new RegExp(`^${base}/connection-reviews\\?view=to_review`), () => ({ status: 200, body: { items: [access] } })),
    on('GET', /^\/sign-in-reviews\?view=to_review/, () => ({ status: 200, body: { items: [] } })),
    on('GET', new RegExp(`^${base}/connections\\?open=true`), () => ({ status: 200, body: { items: [live] } })),
    on('POST', /\/(approve|deny)$/, () => ({ status: 200, body: command })),
  ]);
}

const posted = (calls: Call[], path: string) => calls.filter((c) => c.method === 'POST' && c.path === path);

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('approvals', () => {
  it('gathers what waits on the caller, counted in the menu, each decided in place', async () => {
    const calls = server(['sessions:read', 'sessions:monitor']);
    const user = userEvent.setup();
    renderApp('/approvals');
    const held = await screen.findByRole('region', { name: 'Commandes retenues' });
    expect(within(held).getByText('systemctl restart nginx')).toBeInTheDocument();
    expect(within(held).getByText('root@web-01 · Restarts')).toBeInTheDocument();
    await waitFor(() => {
      expect(within(screen.getByRole('navigation', { name: 'navigation de la console' })).getByLabelText('2 en attente')).toHaveTextContent('2');
    });

    await user.click(within(held).getByRole('button', { name: 'approuver' }));
    await waitFor(() => {
      expect(posted(calls, `${base}/command-reviews/rv-1/approve`)).toHaveLength(1);
    });

    // A refusal says why: the button waits for a word.
    const toConfirm = screen.getByRole('region', { name: 'Accès à confirmer' });
    expect(within(toConfirm).getByText('postgres@pg-01')).toBeInTheDocument();
    await user.click(within(toConfirm).getByRole('button', { name: 'refuser' }));
    const send = within(toConfirm).getByRole('button', { name: 'refuser' });
    expect(send).toBeDisabled();
    await user.type(within(toConfirm).getByRole('textbox', { name: 'pourquoi ?' }), 'pas en production');
    await user.click(send);
    await waitFor(() => {
      expect(posted(calls, `${base}/connection-reviews/cr-1/deny`)[0]?.body).toEqual({ comment: 'pas en production' });
    });

    const running = screen.getByRole('region', { name: 'Sessions en cours' });
    expect(within(running).getByRole('link', { name: 'regarder' })).toHaveAttribute('href', '/admin/sessions/c-9/live');
  });

  it('says when nothing waits, without the sessions to who may not read them', async () => {
    server([], []);
    renderApp('/approvals');
    await waitFor(() => {
      expect(screen.getByRole('region', { name: 'Accès à confirmer' })).toBeInTheDocument();
    });
    expect(screen.queryByRole('region', { name: 'Commandes retenues' })).not.toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Sessions en cours' })).not.toBeInTheDocument();
  });

  it('shows a held command whole, and the sessions without a watch link to who may not monitor', async () => {
    const long = `rsync -a /srv/data/ backup:/srv/data/ && ${'x'.repeat(200)} && rm -rf /srv/data`;
    server(['sessions:read'], [{ ...command, command: long }]);
    renderApp('/approvals');
    const held = await screen.findByRole('region', { name: 'Commandes retenues' });
    expect(within(held).getByText(long)).toBeInTheDocument();
    const running = await screen.findByRole('region', { name: 'Sessions en cours' });
    expect(await within(running).findByText('eve')).toBeInTheDocument();
    expect(within(running).queryByRole('link', { name: 'regarder' })).not.toBeInTheDocument();
  });

  it('approves an access request with the duration shown, the one an approver set', async () => {
    const waiting = {
      id: 'r-1', org_id: ORG.id, status: 'pending', requester: { id: 'u-bob', name: 'bob' },
      account: { id: 'acc-1', username: 'postgres', asset_id: 'a-1', asset_name: 'pg-01', protocols: ['postgresql'] },
      actions: ['connect'], reason: 'incident 42', duration_minutes: 30, adjusted_duration_minutes: 480, workflow: { id: 'w-1', name: 'Production' },
      stages: [], created_at: iso(-60_000), expires_at: iso(3600_000), can_approve: true, can_cancel: false, can_revoke: false,
    };
    const calls = fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
      on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
      on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'access-workflow', entitled: true, configured: true }] } })),
      on('GET', new RegExp(`^${base}/access-requests\\?`), () => ({ status: 200, body: { items: [waiting] } })),
      on('GET', /reviews\?view=to_review/, () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/access-requests/r-1/approve`, () => ({ status: 200, body: waiting })),
    ]);
    renderApp('/approvals');
    const group = await screen.findByRole('region', { name: 'Demandes d’accès' });
    expect(within(group).getByText(/· 8 h/)).toBeInTheDocument();
    await userEvent.setup().click(within(group).getByRole('button', { name: /approuver/i }));
    await waitFor(() => { expect(posted(calls, `${base}/access-requests/r-1/approve`)[0]?.body).toEqual({ seen_duration_minutes: 480 }); });
  });
});
