// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const now = Date.now();
const iso = (ms: number) => new Date(now + ms).toISOString();

function review(over: Record<string, unknown> = {}) {
  return {
    id: 'sr-1',
    user_id: 'u-bob',
    username: 'bob',
    rule_id: 'r-1',
    rule_name: 'Hors bureau',
    reviewers: [],
    client: 'console',
    client_address: '203.0.113.7',
    method: 'local',
    status: 'pending',
    created_at: iso(-30_000),
    expires_at: iso(270_000),
    may_decide: true,
    ...over,
  };
}

function rule(over: Record<string, unknown> = {}) {
  return {
    id: 'r-1',
    name: 'Hors bureau',
    status: 'active',
    priority: 100,
    action: 'deny',
    all_users: true,
    user_filter: [],
    source_ranges: [],
    users: [],
    groups: [],
    clients: [],
    source_cidrs: ['10.0.0.0/8'],
    time_zone: 'Europe/Zurich',
    schedule: [],
    reviewers: [],
    review_minutes: 5,
    version: 1,
    created_at: iso(-60_000),
    updated_at: iso(-60_000),
    ...over,
  };
}

function server(perms: string[], extra: Parameters<typeof fakeServer>[0] = [], session = sessionInfo(), orgs = [ORG]) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: session })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: orgs } })),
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

describe('sign-in held by a reviewer', () => {
  it('waits, then shows who refused and why', async () => {
    server([], [on('GET', '/auth/sign-in-review', () => ({ status: 200, body: review({ status: 'denied', decided_by_username: 'carol', comment: 'pas ce soir' }) }))], sessionInfo({ mfa_state: 'approval' }));
    renderApp('/');
    expect(await screen.findByText(/Connexion refusée par carol/)).toBeInTheDocument();
    expect(screen.getByText(/pas ce soir/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'annuler et se déconnecter' })).toBeInTheDocument();
  });

  it('shows the pending wait', async () => {
    server([], [on('GET', '/auth/sign-in-review', () => ({ status: 200, body: review() }))], sessionInfo({ mfa_state: 'approval' }));
    renderApp('/');
    expect(await screen.findByText('Un valideur doit confirmer cette connexion.', { exact: false })).toBeInTheDocument();
  });
});

describe('sign-ins to confirm', () => {
  it('lists the sign-ins waiting on the reviewer and approves one', async () => {
    let items = [review()];
    const calls = server([], [
      on('GET', /^\/sign-in-reviews\?view=to_review/, () => ({ status: 200, body: { items } })),
      on('GET', new RegExp(`^${base}/connection-reviews`), () => ({ status: 200, body: { items: [] } })),
      on('POST', '/sign-in-reviews/sr-1/approve', () => {
        items = [];
        return { status: 200, body: review({ status: 'approved', may_decide: false }) };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/sign-in-reviews');
    await user.click(await screen.findByRole('button', { name: 'à BastionOS' }));
    await user.click(await screen.findByRole('button', { name: 'bob' }));
    const detail = screen.getByRole('region', { name: 'Connexion de bob' });
    expect(within(detail).getByText('203.0.113.7')).toBeInTheDocument();
    expect(within(detail).getByRole('button', { name: 'Refuser' })).toBeDisabled();
    await user.click(within(detail).getByRole('button', { name: 'Valider' }));
    await waitFor(() => {
      expect(posted(calls, '/sign-in-reviews/sr-1/approve')).toHaveLength(1);
    });
    expect(await screen.findByText('Aucune connexion n’attend votre confirmation.')).toBeInTheDocument();
  });
});

describe('sign-in rules', () => {
  it('lists the rules and creates one', async () => {
    const calls = server(['installation:users:read', 'installation:users:write'], [
      on('GET', '/installation/sign-in-rules', () => ({ status: 200, body: { items: [rule()], ignored: false } })),
      on('POST', '/installation/sign-in-rules', () => ({ status: 201, body: rule({ id: 'r-2', name: 'Nuit' }) })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/sign-in-rules');
    expect(await screen.findByText('Hors bureau')).toBeInTheDocument();
    // The help stays folded behind the (i).
    expect(screen.queryByText(/première qui correspond décide/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'À quoi servent ces règles' }));
    expect(screen.getByText(/première qui correspond décide/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Nouvelle règle/ }));
    const form = screen.getByRole('form', { name: 'Nouvelle règle' });
    await user.type(within(form).getByLabelText('nom'), 'Nuit');
    await user.click(within(form).getByRole('button', { name: 'Refuser' }));
    await user.click(within(form).getByRole('button', { name: 'tous les utilisateurs' }));
    await user.type(within(form).getByLabelText('réseaux source'), '0.0.0.0/0');
    await user.click(within(form).getByRole('button', { name: /enregistrer/ }));
    await waitFor(() => {
      expect(posted(calls, '/installation/sign-in-rules')).toHaveLength(1);
    });
    expect(posted(calls, '/installation/sign-in-rules')[0]?.body).toMatchObject({ name: 'Nuit', action: 'deny', all_users: true, source_cidrs: ['0.0.0.0/0'] });
  });

  it('names the organizations of a group, and has an unsure one confirmed', async () => {
    const beta = { ...ORG, id: 'o-beta', name: 'beta', display_name: 'Beta' };
    const put: unknown[] = [];
    server(['installation:users:read', 'installation:users:write'], [
      on('GET', '/installation/sign-in-rules', () => ({ status: 200, body: { items: [rule({
        all_users: false,
        user_filter: [{ attr: 'group', op: 'equals', values: ['vpn'], organizations: [ORG.id, 'o-beta'] }],
        filter_organizations: [{ id: ORG.id, name: 'Main' }, { id: 'o-beta', name: 'Beta' }],
        to_confirm: true,
      })], ignored: false } })),
      on('PUT', '/installation/sign-in-rules/r-1', (c) => { put.push(c.body); return { status: 200, body: rule() }; }),
    ], sessionInfo(), [ORG, beta]);
    const user = userEvent.setup();
    renderApp('/admin/sign-in-rules');
    expect(await screen.findByText(/groupe .* vpn \(Main, Beta\)/)).toBeInTheDocument();
    expect(screen.getByText('organisation à confirmer')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Hors bureau' }));
    const form = screen.getByRole('form', { name: /Hors bureau/ });
    expect(within(form).getByText(/Vérifiez l’organisation/)).toBeInTheDocument();
    const save = within(form).getByRole('button', { name: /enregistrer/ });
    await user.click(within(form).getByRole('button', { name: `Retirer ${ORG.display_name}` }));
    await user.click(within(form).getByRole('button', { name: 'Retirer Beta' }));
    expect(save).toBeDisabled();
    await user.click(within(form).getByLabelText('organisation du groupe'));
    await user.click(within(await screen.findByRole('listbox')).getByRole('option', { name: 'Beta' }));
    await user.click(save);
    await waitFor(() => { expect(put).toHaveLength(1); });
    expect(put[0]).toMatchObject({ user_filter: [{ attr: 'group', op: 'equals', values: ['vpn'], organizations: ['o-beta'] }] });
  });

  it('says why a rule that would lock the author out is refused', async () => {
    server(['installation:users:read', 'installation:users:write'], [
      on('GET', '/installation/sign-in-rules', () => ({ status: 200, body: { items: [], ignored: false } })),
      on('POST', '/installation/sign-in-rules', () => ({ status: 409, body: { type: 'about:blank', title: 'lockout', status: 409, code: 'LOCKOUT' } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/sign-in-rules');
    expect(await screen.findByText('Aucune règle : toutes les connexions passent.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Nouvelle règle/ }));
    const form = screen.getByRole('form', { name: 'Nouvelle règle' });
    await user.type(within(form).getByLabelText('nom'), 'Tout fermer');
    await user.click(within(form).getByRole('button', { name: 'Refuser' }));
    await user.click(within(form).getByRole('button', { name: 'tous les utilisateurs' }));
    await user.click(within(form).getByRole('button', { name: /enregistrer/ }));
    expect(await screen.findByText('Refusé : cette règle vous empêcherait vous-même de vous connecter.')).toBeInTheDocument();
  });
});
