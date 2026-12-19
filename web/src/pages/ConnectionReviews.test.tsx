// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { CONFIRMATION_EVENT } from '../lib/http';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const now = Date.now();
const iso = (ms: number) => new Date(now + ms).toISOString();

function review(over: Record<string, unknown> = {}) {
  return {
    id: 'cr-1',
    user_id: 'u-bob',
    username: 'bob',
    account_id: 'a-1',
    account_username: 'root',
    asset_name: 'prd-web-01',
    protocol: 'ssh',
    client_address: '203.0.113.7',
    policy_ids: ['p-1'],
    review_users: [],
    review_groups: [],
    status: 'pending',
    created_at: iso(-30_000),
    expires_at: iso(270_000),
    comment: '',
    may_decide: true,
    ...over,
  };
}

function server(extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [] } })),
    ...extra,
  ]);
}

const posted = (calls: Call[], path: string) => calls.filter((c) => c.method === 'POST' && c.path === path);

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('connections to assets to confirm', () => {
  it('lists the access waiting on the reviewer and approves it', async () => {
    let items = [review()];
    const calls = server([
      on('GET', new RegExp(`^${base}/connection-reviews\\?view=to_review`), () => ({ status: 200, body: { items } })),
      on('POST', `${base}/connection-reviews/cr-1/approve`, () => {
        items = [];
        return { status: 200, body: review({ status: 'approved', may_decide: false }) };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/sign-in-reviews');
    await user.click(await screen.findByRole('button', { name: 'bob' }));
    const detail = screen.getByRole('region', { name: 'Accès de bob' });
    expect(within(detail).getByText('root@prd-web-01', { exact: false })).toBeInTheDocument();
    expect(within(detail).getByRole('button', { name: 'Refuser' })).toBeDisabled();
    await user.click(within(detail).getByRole('button', { name: 'Valider' }));
    await waitFor(() => {
      expect(posted(calls, `${base}/connection-reviews/cr-1/approve`)).toHaveLength(1);
    });
    expect(await screen.findByText('Aucun accès n’attend votre confirmation.')).toBeInTheDocument();
  });

  it('follows the confirmation a connection waits for', async () => {
    server([
      on('GET', `${base}/connection-reviews/cr-1`, () => ({ status: 200, body: review({ status: 'denied', decided_by_username: 'carol', comment: 'pas ce soir', may_decide: false }) })),
      on('GET', new RegExp(`^${base}/connection-reviews\\?`), () => ({ status: 200, body: { items: [] } })),
    ]);
    renderApp('/sign-in-reviews');
    await screen.findByText('Aucun accès n’attend votre confirmation.');
    act(() => {
      window.dispatchEvent(new CustomEvent(CONFIRMATION_EVENT, { detail: { org: ORG.id, review: 'cr-1' } }));
    });
    const panel = await screen.findByRole('status', { name: 'Confirmation de l’accès' });
    expect(await within(panel).findByText(/Accès refusé par carol/)).toBeInTheDocument();
    expect(within(panel).getByText(/pas ce soir/)).toBeInTheDocument();
  });
});
