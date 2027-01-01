// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { fireEvent, screen, waitFor, within } from '@testing-library/react';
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

  it('lets an approver change the duration and the start, with a reason, within the workflow’s limit', async () => {
    const waiting = request({ id: 'r-3', can_approve: true, can_cancel: false, max_duration_minutes: 480 });
    const calls = server([], true, [
      on('GET', new RegExp(`^${base}/access-requests\\?view=to_approve`), () => ({ status: 200, body: { items: [waiting] } })),
      on('GET', new RegExp(`^${base}/access-requests\\?view=mine`), () => ({ status: 200, body: { items: [] } })),
      on('GET', `${base}/access-requests/r-3`, () => ({ status: 200, body: waiting })),
      on('POST', `${base}/access-requests/r-3/approve`, () => ({ status: 409, body: { type: 'x', title: 'x', status: 409, code: 'ADJUSTMENT_CHANGES_PATH' } })),
    ]);
    const user = userEvent.setup();
    renderApp(`/requests?request=r-3`);
    const detail = await screen.findByRole('region', { name: 'Demande d’accès à postgres@pg-01' });
    const duration = within(detail).getByLabelText('durée accordée');
    const approve = within(detail).getByRole('button', { name: 'approuver' });
    expect(duration).toHaveValue(4);
    expect(approve).toBeEnabled();
    await user.clear(duration);
    await user.type(duration, '9');
    expect(within(detail).getByRole('alert')).toHaveTextContent('De 15 minutes à 8 h.');
    expect(approve).toBeDisabled();
    await user.clear(duration);
    await user.type(duration, '2');
    expect(approve).toBeDisabled();
    fireEvent.change(within(detail).getByLabelText('à partir du'), { target: { value: '2030-01-02T08:30' } });
    await user.type(within(detail).getByLabelText('motif'), 'deux heures suffisent');
    await user.click(approve);
    await waitFor(() => {
      expect(posted(calls, `${base}/access-requests/r-3/approve`)[0]?.body).toEqual({
        comment: 'deux heures suffisent', seen_duration_minutes: 240, duration_minutes: 120, starts_at: new Date('2030-01-02T08:30').toISOString(),
      });
    });
    expect(await within(detail).findByText(/le circuit demande d’autres approbations/)).toBeInTheDocument();
  });

  it('approves what the page shows, and shows what another approver changed meanwhile', async () => {
    let waiting = request({ id: 'r-4', can_approve: true, can_cancel: false, max_duration_minutes: 480 });
    const calls = server([], true, [
      on('GET', new RegExp(`^${base}/access-requests\\?view=(to_approve|mine)`), () => ({ status: 200, body: { items: [] } })),
      on('GET', `${base}/access-requests/r-4`, () => ({ status: 200, body: waiting })),
      on('POST', `${base}/access-requests/r-4/approve`, () => {
        waiting = { ...waiting, adjusted_duration_minutes: 480 } as typeof waiting;
        return { status: 409, body: { type: 'x', title: 'x', status: 409, code: 'REQUEST_CHANGED' } };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/requests?request=r-4');
    const detail = await screen.findByRole('region', { name: 'Demande d’accès à postgres@pg-01' });
    await user.click(within(detail).getByRole('button', { name: 'approuver' }));
    expect(await within(detail).findByText(/Un autre approbateur vient de changer/)).toBeInTheDocument();
    await waitFor(() => { expect(within(detail).getByLabelText('durée accordée')).toHaveValue(8); });
    expect(posted(calls, `${base}/access-requests/r-4/approve`)[0]?.body).toEqual({ seen_duration_minutes: 240 });
    await user.click(within(detail).getByRole('button', { name: 'approuver' }));
    await waitFor(() => { expect(posted(calls, `${base}/access-requests/r-4/approve`)[1]?.body).toEqual({ seen_duration_minutes: 480 }); });
  });

  it('shows the requester what was asked, what was granted and why', async () => {
    const granted = request({
      status: 'approved', current_stage: undefined, can_cancel: false, max_duration_minutes: 480, adjusted_duration_minutes: 120,
      valid_from: iso(-60_000), valid_until: iso(7140_000),
      stages: [{ name: 'Équipe', required: 1, status: 'approved', approvers: { users: [], groups: [] },
        decisions: [{ user: { id: 'u-c', name: 'carol' }, decision: 'approve', at: iso(-60_000), comment: 'deux heures suffisent', duration_minutes: 120 }] }],
    });
    server([], true, [
      on('GET', new RegExp(`^${base}/access-requests\\?view=to_approve`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/access-requests\\?view=mine`), () => ({ status: 200, body: { items: [granted] } })),
    ]);
    renderApp('/requests?request=r-1');
    const detail = await screen.findByRole('region', { name: 'Demande d’accès à postgres@pg-01' });
    expect(within(detail).getByText(/· 4 h$/)).toBeInTheDocument();
    expect(within(detail).getByText('fixé par l’approbateur').nextElementSibling).toHaveTextContent('2 h');
    expect(within(detail).getByText(/deux heures suffisent/)).toBeInTheDocument();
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
  it('adds one account of an asset, found as user@asset', async () => {
    const root = { id: 'acc-1', org_id: ORG.id, asset_id: 'as-1', asset_name: 'web-01', username: 'root', status: 'active' };
    const deploy = { ...root, id: 'acc-2', username: 'deploy' };
    const calls = server(['access_requests:read', 'access_requests:configure', 'assets:read', 'accounts:read'], true, [
      on('GET', new RegExp(`^${base}/approval-workflows`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/access-notification-channels`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/nodes`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/assets\\?`), () => ({ status: 200, body: { items: [{ id: 'as-1', name: 'web-01', protocols: [] }] } })),
      on('GET', new RegExp(`^${base}/accounts\\?`), () => ({ status: 200, body: { items: [root, deploy] } })),
      on('GET', `${base}/accounts/acc-1`, () => ({ status: 200, body: root })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/approval-workflows');
    await user.click(await screen.findByRole('button', { name: /nouveau/ }));
    const designer = screen.getByRole('region', { name: 'Concepteur de circuit' });
    expect(within(designer).getByRole('combobox', { name: 'assets (tous leurs comptes)' })).toBeInTheDocument();
    const field = within(designer).getByRole('combobox', { name: 'comptes précis' });
    await user.type(field, 'root@web');
    // The server gets the asset's part: it does not search both joined.
    await waitFor(() => { expect(calls.some((c) => c.path.startsWith(`${base}/accounts?`) && c.path.includes('q=web'))).toBe(true); });
    await user.click(await within(designer).findByRole('option', { name: 'root@web-01' }));
    expect(await within(designer).findByRole('button', { name: /root@web-01/ })).toBeInTheDocument();
    // Chosen once, no longer offered.
    await user.click(field);
    expect(await within(designer).findByRole('option', { name: 'deploy@web-01' })).toBeInTheDocument();
    expect(within(designer).queryByRole('option', { name: 'root@web-01' })).toBeNull();
  });

  it('designs a workflow with a condition, then creates it', async () => {
    const calls = server(['access_requests:read', 'access_requests:configure', 'members:read', 'groups:read', 'assets:read'], true, [
      on('GET', new RegExp(`^${base}/approval-workflows`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/access-notification-channels`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/members`), () => ({ status: 200, body: { items: [{ id: 'u-sec', username: 'secu', display_name: 'secu' }] } })),
      on('GET', new RegExp(`^${base}/groups`), () => ({ status: 200, body: { items: [{ id: 'g-1', name: 'dba' }] } })),
      on('GET', new RegExp(`^${base}/(nodes|assets)`), () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/approval-workflows`, (c) => ({ status: 201, body: { ...(c.body as object), id: 'w-1', version: 1, published_at: iso(0) } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/approval-workflows');
    expect(await screen.findByText('Aucun circuit : aucun compte ne peut être demandé.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: '+ nouveau circuit' }));
    const designer = screen.getByRole('region', { name: 'Concepteur de circuit' });
    await user.type(within(designer).getByLabelText('nom'), 'Production');
    await user.click(within(designer).getByLabelText('tous les comptes de l’organisation'));
    const create = within(designer).getByRole('button', { name: 'créer et publier' });
    // An approval without an approver is refused before sending.
    expect(create).toBeDisabled();
    await user.click(within(designer).getByRole('button', { name: 'Approbation Validation 1 (incomplet)' }));
    await user.type(within(designer).getByRole('combobox', { name: 'groupes approbateurs' }), 'db');
    await user.click(await screen.findByRole('option', { name: 'dba' }));
    expect(create).toBeEnabled();
    // A condition before the approval: long requests go through it, the
    // others are granted at once.
    await user.click(within(designer).getByRole('button', { name: 'ajouter un nœud avant Validation 1, après Demande' }));
    await user.click(within(designer).getByRole('menuitem', { name: /Condition/ }));
    expect(create).toBeDisabled();
    await user.click(within(designer).getByRole('button', { name: '+ ajouter une règle' }));
    await user.selectOptions(within(designer).getByLabelText('sinon'), 'Accordé');
    expect(create).toBeEnabled();
    await user.click(create);
    await waitFor(() => { expect(posted(calls, `${base}/approval-workflows`)).toHaveLength(1); });
    expect(posted(calls, `${base}/approval-workflows`)[0]?.body).toMatchObject({
      name: 'Production',
      status: 'active',
      max_duration_minutes: 480,
      targets: { all: true },
      requesters: { all: true },
      flow: {
        start: 'condition-1',
        nodes: [
          { id: 'approval-1', kind: 'approval', name: 'Validation 1', next: 'grant', approvers: { users: [], groups: ['g-1'] }, required: 1 },
          { id: 'grant', kind: 'grant', name: 'Accordé' },
          {
            id: 'condition-1',
            kind: 'condition',
            otherwise: 'grant',
            branches: [{ name: 'Branche 1', match: 'all', rules: [{ field: 'duration', op: 'gt', minutes: 240 }], next: 'approval-1' }],
          },
        ],
      },
    });
  });

  it('shows a reader the flow, without changing it', async () => {
    const wf = {
      id: 'w-1', org_id: ORG.id, name: 'Production', description: '', status: 'active', priority: 100,
      targets: { all: true }, requesters: { all: true }, actions: ['connect'], max_duration_minutes: 480, pending_hours: 24,
      flow: { start: 'a', nodes: [{ id: 'a', kind: 'approval', name: 'Équipe', required: 1, approvers: { users: [], groups: ['g-1'] }, next: 'ok' }, { id: 'ok', kind: 'grant', name: 'Accordé' }] },
      version: 2, published_at: iso(0), created_at: iso(0), updated_at: iso(0),
    };
    server(['access_requests:read', 'groups:read'], true, [
      on('GET', new RegExp(`^${base}/approval-workflows$`), () => ({ status: 200, body: { items: [wf] } })),
      on('GET', new RegExp(`^${base}/approval-workflows\\?`), () => ({ status: 200, body: { items: [wf] } })),
      on('GET', new RegExp(`^${base}/access-notification-channels`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/groups`), () => ({ status: 200, body: { items: [{ id: 'g-1', name: 'dba' }] } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/approval-workflows');
    expect(await screen.findByText('Équipe (1)')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Production' }));
    const designer = screen.getByRole('region', { name: 'Concepteur de circuit' });
    expect(await within(designer).findByTitle('@dba · 1 requise(s)')).toBeInTheDocument();
    expect(within(designer).queryByRole('button', { name: 'publier' })).toBeNull();
    expect(within(designer).queryByRole('button', { name: /^ajouter un nœud/ })).toBeNull();
    await user.click(within(designer).getByRole('button', { name: 'Approbation Équipe' }));
    expect(within(designer).getByLabelText('nom')).toBeDisabled();
  });
});
