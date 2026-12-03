// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const now = Date.now();
const iso = (ms: number) => new Date(now + ms).toISOString();
const account = { id: 'acc-1', username: 'postgres', asset_id: 'a-1', asset_name: 'pg-01', protocols: ['postgresql'] };

function request(over: Record<string, unknown> = {}) {
  return {
    id: 'r-1',
    org_id: ORG.id,
    status: 'pending',
    requester: { id: 'u-bob', name: 'bob' },
    account,
    actions: ['connect'],
    reason: 'incident 42',
    duration_minutes: 240,
    workflow: { id: 'w-1', name: 'Production' },
    stages: [
      { name: 'Équipe', required: 1, status: 'pending', approvers: { users: [], groups: ['g-1'] }, decisions: [] },
      { name: 'Sécurité', required: 1, status: 'waiting', approvers: { users: ['u-sec'], groups: [] }, decisions: [] },
    ],
    current_stage: 0,
    created_at: iso(-60_000),
    expires_at: iso(72 * 3600_000),
    can_approve: false,
    can_cancel: true,
    can_revoke: false,
    ...over,
  };
}

function server(perms: string[], entitled: boolean, extra: Parameters<typeof fakeServer>[0] = [], configured = true) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'access-workflow', entitled, configured }] } })),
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

describe('access requests', () => {
  it('asks for access to an account found on the server, then withdraws the request', async () => {
    let items: ReturnType<typeof request>[] = [];
    const calls = server([], true, [
      on('GET', new RegExp(`^${base}/access-request-targets`), (c) => ({ status: 200, body: { items: c.path.includes('q=pg') || !c.path.includes('q=') ? [account] : [] } })),
      on('GET', new RegExp(`^${base}/access-requests\\?view=to_approve`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/access-requests\\?view=mine`), () => ({ status: 200, body: { items } })),
      on('POST', `${base}/access-requests`, () => {
        items = [request()];
        return { status: 201, body: items[0] };
      }),
      on('POST', `${base}/access-requests/r-1/cancel`, () => {
        items = [request({ status: 'cancelled', current_stage: undefined, can_cancel: false })];
        return { status: 200, body: items[0] };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/requests');
    expect(await screen.findByText('Aucune demande.')).toBeInTheDocument();
    // The workspace menu lists the page once the module is there.
    expect(screen.getAllByRole('link', { name: /demandes/i }).length).toBeGreaterThan(0);

    await user.click(screen.getByRole('button', { name: '+ demander un accès' }));
    const form = screen.getByRole('form', { name: 'demander un accès' });
    await user.type(within(form).getByRole('combobox', { name: 'compte' }), 'pg');
    await user.click(await screen.findByRole('option', { name: 'postgres@pg-01' }));
    const send = within(form).getByRole('button', { name: 'envoyer la demande ↵' });
    expect(send).toBeDisabled();
    await user.type(within(form).getByLabelText('motif'), 'incident 42');
    await user.click(send);

    await waitFor(() => { expect(posted(calls, `${base}/access-requests`)).toHaveLength(1); });
    expect(posted(calls, `${base}/access-requests`)[0]?.body).toEqual({ account_id: 'acc-1', actions: ['connect'], duration_minutes: 240, reason: 'incident 42' });

    const detail = await screen.findByRole('region', { name: 'Demande d’accès à postgres@pg-01' });
    expect(within(detail).getByText('Équipe')).toBeInTheDocument();
    expect(within(detail).getByText('Sécurité')).toBeInTheDocument();
    // Withdrawing asks for a confirmation first.
    await user.click(within(detail).getByRole('button', { name: 'retirer la demande' }));
    expect(posted(calls, `${base}/access-requests/r-1/cancel`)).toHaveLength(0);
    await user.click(within(detail).getByRole('button', { name: 'confirmer le retrait' }));
    await waitFor(() => { expect(posted(calls, `${base}/access-requests/r-1/cancel`)).toHaveLength(1); });
    expect(await within(detail).findByText('retirée')).toBeInTheDocument();
  });

  it('lets an approver approve, and denies only with a comment', async () => {
    const waiting = request({ id: 'r-2', can_approve: true, can_cancel: false });
    const calls = server([], true, [
      on('GET', new RegExp(`^${base}/access-requests\\?view=to_approve`), () => ({ status: 200, body: { items: [waiting] } })),
      on('GET', new RegExp(`^${base}/access-requests\\?view=mine`), () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/access-requests/r-2/deny`, () => ({ status: 200, body: { ...waiting, status: 'denied', can_approve: false } })),
      on('POST', `${base}/access-requests/r-2/approve`, () => ({ status: 200, body: waiting })),
    ]);
    const user = userEvent.setup();
    renderApp('/requests');
    await user.click(await screen.findByRole('button', { name: 'à approuver 1' }));
    await user.click(await screen.findByRole('button', { name: 'postgres@pg-01' }));
    const detail = await screen.findByRole('region', { name: 'Demande d’accès à postgres@pg-01' });
    expect(within(detail).getByRole('button', { name: 'refuser' })).toBeDisabled();
    await user.type(within(detail).getByLabelText('commentaire'), 'pas en production');
    await user.click(within(detail).getByRole('button', { name: 'refuser' }));
    await waitFor(() => { expect(posted(calls, `${base}/access-requests/r-2/deny`)[0]?.body).toEqual({ comment: 'pas en production' }); });
    await user.click(within(detail).getByRole('button', { name: 'approuver' }));
    await waitFor(() => { expect(posted(calls, `${base}/access-requests/r-2/approve`)).toHaveLength(1); });
  });

  it('stays readable when the license no longer entitles the module', async () => {
    const granted = request({ status: 'approved', current_stage: undefined, can_cancel: false, can_revoke: true, valid_from: iso(-60_000), valid_until: iso(3600_000) });
    const calls = server([], false, [
      on('GET', new RegExp(`^${base}/access-requests\\?view=to_approve`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/access-requests\\?view=mine`), () => ({ status: 200, body: { items: [granted] } })),
      on('POST', `${base}/access-requests/r-1/revoke`, () => ({ status: 200, body: { ...granted, status: 'revoked', can_revoke: false } })),
    ]);
    const user = userEvent.setup();
    renderApp('/requests');
    expect(await screen.findByText(/La licence n’inclut plus Access Workflow/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ demander un accès' })).toBeNull();
    await user.click(await screen.findByRole('button', { name: 'postgres@pg-01' }));
    const detail = await screen.findByRole('region', { name: 'Demande d’accès à postgres@pg-01' });
    await user.click(within(detail).getByRole('button', { name: 'mettre fin à l’accès' }));
    await user.click(within(detail).getByRole('button', { name: 'confirmer : l’accès cesse maintenant' }));
    await waitFor(() => { expect(posted(calls, `${base}/access-requests/r-1/revoke`)).toHaveLength(1); });
  });

  it('is absent when the installation does not reach the module', async () => {
    server([], false, [], false);
    renderApp('/requests');
    expect(await screen.findByText(/module premium \(Access Workflow\) que cette installation n’a pas/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /^demandes/i })).toBeNull();
  });
});

describe('approval workflows', () => {
  it('creates a two-stage workflow', async () => {
    const calls = server(['access_requests:read', 'access_requests:configure', 'members:read', 'groups:read', 'assets:read'], true, [
      on('GET', new RegExp(`^${base}/approval-workflows`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/members`), () => ({ status: 200, body: { items: [{ id: 'u-sec', username: 'secu', display_name: 'secu' }] } })),
      on('GET', new RegExp(`^${base}/groups`), () => ({ status: 200, body: { items: [{ id: 'g-1', name: 'dba' }] } })),
      on('GET', new RegExp(`^${base}/(nodes|assets)`), () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/approval-workflows`, (c) => ({ status: 201, body: { ...(c.body as object), id: 'w-1' } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/approval-workflows');
    expect(await screen.findByText('Aucun circuit : aucun compte ne peut être demandé.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: '+ nouveau circuit' }));
    const form = screen.getByRole('form', { name: 'nouveau circuit' });
    await user.type(within(form).getByLabelText('nom'), 'Production');
    await user.click(within(form).getByLabelText('tous les comptes de l’organisation'));
    const create = within(form).getByRole('button', { name: 'créer ↵' });
    // A stage without an approver is refused before sending.
    expect(create).toBeDisabled();
    const first = within(form).getByRole('group', { name: 'Étape 1' });
    await user.type(within(first).getByRole('combobox', { name: 'groupes approbateurs' }), 'db');
    await user.click(await screen.findByRole('option', { name: 'dba' }));
    await user.click(within(form).getByRole('button', { name: '+ ajouter une étape' }));
    const second = within(form).getByRole('group', { name: 'Étape 2' });
    await user.type(within(second).getByRole('combobox', { name: 'approbateurs' }), 'se');
    await user.click(await screen.findByRole('option', { name: 'secu' }));
    await user.click(create);
    await waitFor(() => { expect(posted(calls, `${base}/approval-workflows`)).toHaveLength(1); });
    expect(posted(calls, `${base}/approval-workflows`)[0]?.body).toMatchObject({
      name: 'Production',
      status: 'active',
      priority: 100,
      actions: ['connect'],
      max_duration_minutes: 480,
      pending_hours: 72,
      targets: { all: true },
      requesters: { all: true },
      stages: [
        { name: 'Validation 1', required: 1, approvers: { users: [], groups: ['g-1'] } },
        { name: 'Validation 2', required: 1, approvers: { users: ['u-sec'], groups: [] } },
      ],
    });
  });

  it('shows a reader who approves, without an editor', async () => {
    const wf = {
      id: 'w-1', org_id: ORG.id, name: 'Production', description: '', status: 'active', priority: 100,
      targets: { all: true }, requesters: { all: true }, actions: ['connect'], max_duration_minutes: 480, pending_hours: 24,
      stages: [{ name: 'Équipe', required: 1, approvers: { users: [], groups: ['g-1'] } }],
      created_at: iso(0), updated_at: iso(0),
    };
    server(['access_requests:read', 'groups:read'], true, [
      on('GET', new RegExp(`^${base}/approval-workflows`), () => ({ status: 200, body: { items: [wf] } })),
      on('GET', new RegExp(`^${base}/groups`), () => ({ status: 200, body: { items: [{ id: 'g-1', name: 'dba' }] } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/approval-workflows');
    await user.click(await screen.findByRole('button', { name: 'Production' }));
    const detail = screen.getByRole('region', { name: 'Production' });
    expect(await within(detail).findByText('@dba')).toBeInTheDocument();
    expect(within(detail).getByText('24')).toBeInTheDocument();
    expect(screen.queryByRole('form')).not.toBeInTheDocument();
  });
});
