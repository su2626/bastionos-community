// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { choose } from '../test/combo';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const now = Date.now();
const iso = (ms: number) => new Date(now + ms).toISOString();
const ts = '2026-11-18T10:00:00Z';

function review(over: Record<string, unknown> = {}) {
  return {
    id: 'rv-1',
    connection_id: 'c-1',
    channel: 1,
    source: 'terminal',
    command: 'systemctl restart nginx',
    redacted: false,
    user_id: 'u-bob',
    username: 'bob',
    asset_name: 'web-01',
    account_username: 'root',
    policy: { id: 'p-1', name: 'Restarts', version: 1, action: 'review' },
    review_users: ['u-carol'],
    review_groups: [],
    status: 'pending',
    created_at: iso(-30_000),
    expires_at: iso(270_000),
    comment: '',
    may_decide: true,
    ...over,
  };
}

function server(perms: string[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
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

describe('command reviews', () => {
  it('lists the commands waiting on the reviewer and approves one', async () => {
    let items = [review()];
    const calls = server([], [
      on('GET', new RegExp(`^${base}/command-reviews\\?view=to_review`), () => ({ status: 200, body: { items } })),
      on('POST', `${base}/command-reviews/rv-1/approve`, () => {
        items = [];
        return { status: 200, body: review({ status: 'approved', may_decide: false, decided_at: iso(0), decided_by_username: 'carol' }) };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/command-reviews');
    // Every member may be a reviewer: the workspace lists the page.
    expect((await screen.findAllByRole('link', { name: /validations|Commandes à valider/i })).length).toBeGreaterThan(0);
    await user.click(await screen.findByRole('button', { name: 'systemctl restart nginx' }));
    const detail = screen.getByRole('region', { name: 'bob sur root@web-01' });
    expect(within(detail).getByText('Restarts')).toBeInTheDocument();
    // A denial needs a comment; an approval does not.
    expect(within(detail).getByRole('button', { name: 'Refuser' })).toBeDisabled();
    await user.click(within(detail).getByRole('button', { name: 'Valider' }));
    await waitFor(() => {
      expect(posted(calls, `${base}/command-reviews/rv-1/approve`)).toHaveLength(1);
    });
    expect(posted(calls, `${base}/command-reviews/rv-1/approve`)[0]?.body).toEqual({});
    expect(await screen.findByText('Aucune commande n’attend votre validation.')).toBeInTheDocument();
  });

  it('denies with the comment the user will read', async () => {
    const calls = server([], [
      on('GET', new RegExp(`^${base}/command-reviews\\?view=to_review`), () => ({ status: 200, body: { items: [review()] } })),
      on('POST', `${base}/command-reviews/rv-1/deny`, () => ({ status: 200, body: review({ status: 'denied', may_decide: false }) })),
    ]);
    const user = userEvent.setup();
    renderApp('/command-reviews');
    await user.click(await screen.findByRole('button', { name: 'systemctl restart nginx' }));
    const detail = screen.getByRole('region', { name: 'bob sur root@web-01' });
    await user.type(within(detail).getByLabelText('commentaire'), 'not during the freeze');
    await user.click(within(detail).getByRole('button', { name: 'Refuser' }));
    await waitFor(() => {
      expect(posted(calls, `${base}/command-reviews/rv-1/deny`)[0]?.body).toEqual({ comment: 'not during the freeze' });
    });
  });

  it('shows every review to who reads sessions, and only theirs to others', async () => {
    const calls = server(['sessions:read'], [
      on('GET', new RegExp(`^${base}/command-reviews\\?view=to_review`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/command-reviews\\?view=all`), () => ({
        status: 200,
        body: { items: [review({ status: 'expired', may_decide: false }), review({ id: 'rv-2', status: 'denied', may_decide: false, comment: 'non', decided_by_username: 'dave', decided_at: ts })] },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/command-reviews');
    await screen.findByText('Aucune commande n’attend votre validation.');
    await user.click(screen.getByRole('button', { name: 'toutes' }));
    await waitFor(() => {
      expect(screen.getAllByRole('row')).toHaveLength(3);
    });
    expect(within(screen.getAllByRole('row')[1] as HTMLElement).getByText('expirée')).toBeInTheDocument();
    expect(within(screen.getAllByRole('row')[2] as HTMLElement).getByText('refusée')).toBeInTheDocument();
    expect(calls.some((c) => c.path.startsWith(`${base}/command-reviews?view=all`))).toBe(true);
  });

  it('offers no "all" view without sessions:read', async () => {
    server([], [on('GET', new RegExp(`^${base}/command-reviews\\?view=to_review`), () => ({ status: 200, body: { items: [] } }))]);
    renderApp('/command-reviews');
    await screen.findByText('Aucune commande n’attend votre validation.');
    expect(screen.getByRole('button', { name: 'les miennes' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'toutes' })).not.toBeInTheDocument();
  });
});

describe('review command policies', () => {
  const ops = { id: '0193a9b0-0000-7000-8000-00000000e001', org_id: ORG.id, name: 'ops', description: '', status: 'active', created_at: ts, updated_at: ts };
  it('creates a review policy with its reviewers, for SSH only', async () => {
    const calls = server(['assets:read', 'policies:read', 'policies:write', 'members:read', 'groups:read'], [
      on('GET', `${base}/command-policies?limit=200`, () => ({ status: 200, body: { items: [] } })),
      on('GET', `${base}/members?limit=500`, () => ({ status: 200, body: { items: [] } })),
      on('GET', `${base}/groups?limit=500`, () => ({ status: 200, body: { items: [ops] } })),
      on('GET', `${base}/nodes?limit=500`, () => ({ status: 200, body: { items: [] } })),
      on('GET', `${base}/assets?limit=500`, () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/command-policies`, (c) => ({ status: 201, body: { id: 'p-1', ...(c.body as object) } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/command-policies');
    await user.click(await screen.findByRole('button', { name: '+ nouvelle politique de commandes' }));
    const form = screen.getByRole('form', { name: 'nouvelle politique de commandes' });
    await user.type(within(form).getByLabelText('nom'), 'Restarts');
    await user.click(within(form).getByRole('radio', { name: 'faire valider' }));
    await user.type(within(form).getByLabelText('motifs'), 'systemctl restart');
    // Without a reviewer it cannot be saved.
    expect(within(form).getByText('Nommez au moins un valideur.')).toBeInTheDocument();
    expect(within(form).getByRole('button', { name: 'créer ↵' })).toBeDisabled();
    await choose(user, within(form).getByRole('combobox', { name: 'groupes valideurs' }), 'ops');
    await user.clear(within(form).getByLabelText('attente maximale'));
    await user.type(within(form).getByLabelText('attente maximale'), '10');
    await user.click(within(form).getByRole('button', { name: 'créer ↵' }));
    await waitFor(() => {
      expect(posted(calls, `${base}/command-policies`)).toHaveLength(1);
    });
    expect(posted(calls, `${base}/command-policies`)[0]?.body).toMatchObject({
      action: 'review',
      protocols: ['ssh'],
      review: { users: [], groups: [ops.id], minutes: 10 },
    });
  });
});
