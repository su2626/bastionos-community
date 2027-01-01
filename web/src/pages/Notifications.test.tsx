// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const rule = (event: string, group: string, extra: object = {}) => ({
  event, group, subject_allowed: group === 'user', reviewers_allowed: group === 'approvals', enabled: true,
  to_subject: group === 'user', to_reviewers: group === 'approvals', to_admins: group === 'security',
  users: [], groups: [], addresses: [], custom: false, ...extra,
});

const rules = [
  rule('command_denied', 'security'),
  rule('command_review_pending', 'approvals'),
  rule('access_granted', 'user'),
  rule('access_expired', 'user', { custom: true, enabled: false, to_subject: false, updated_at: '2026-12-20T10:00:00Z' }),
];

function server(permissions: string[], smtp: boolean, refused = '') {
  const stored = rules.map((r) => ({ ...r }));
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `/orgs/${ORG.id}/notification-rules`, () => ({ status: 200, body: { smtp_enabled: smtp, items: stored } })),
    on('GET', `/orgs/${ORG.id}/mail-outbox`, () => ({
      status: 200,
      body: { items: [{ id: 'm1', event: 'command_denied', recipient: 'admin@corp.example', subject: '[BastionOS] Commande interdite bloquée', status: 'failed', attempts: 1, created_at: '2026-12-21T15:00:00Z', error: '550 no such user' }] },
    })),
    on('PUT', /^\/orgs\/[^/]+\/notification-rules\/[a-z_]+$/, (c: Call) => {
      const r = stored.find((x) => c.path.endsWith(`/${x.event}`));
      if (!r || r.event === refused) return { status: 409, body: { status: 409, code: 'CONFLICT', title: 'Refused' } };
      return { status: 200, body: Object.assign(r, c.body, { custom: true }) };
    }),
    on('DELETE', /^\/orgs\/[^/]+\/notification-rules\/[a-z_]+$/, () => ({ status: 200, body: rule('access_expired', 'user') })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('Notifications', () => {
  it('chooses who is told of each event, by group', async () => {
    const calls = server(['organization:read', 'organization:update'], true);
    const user = userEvent.setup();
    renderApp('/admin/notifications');
    const table = await screen.findByRole('table', { name: 'Notifications par e-mail' });
    const row = within(table).getByRole('row', { name: /Commande interdite bloquée/ });
    // Neither the person nor the reviewers for a security event.
    expect(within(row).queryByLabelText(/personne concernée/)).not.toBeInTheDocument();
    expect(within(row).getByLabelText('Commande interdite bloquée : administrateurs')).toBeChecked();
    expect(within(table).getByLabelText('Commande à approuver : approbateurs')).toBeChecked();

    // Nothing to save until something changes, and then a single button for all of it.
    expect(screen.queryByRole('button', { name: 'enregistrer' })).not.toBeInTheDocument();
    await user.click(within(table).getByLabelText('Accès accordé : administrateurs'));
    await user.click(within(row).getByRole('button', { name: 'Autres adresses pour « Commande interdite bloquée »' }));
    const box = within(row).getByRole('textbox', { name: 'Autres adresses pour « Commande interdite bloquée »' });
    await user.type(box, 'soc@corp, ');
    expect(within(row).getByText('Adresse invalide : soc@corp')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'enregistrer' })).toBeDisabled();
    await user.clear(box);
    await user.type(box, 'SOC@corp.example');
    await user.click(screen.getByRole('button', { name: 'enregistrer' }));
    await waitFor(() => { expect(screen.queryByRole('button', { name: 'enregistrer' })).not.toBeInTheDocument(); });
    const puts = calls.filter((c) => c.method === 'PUT');
    expect(puts).toHaveLength(2);
    expect(puts[0]).toMatchObject({
      path: `/orgs/${ORG.id}/notification-rules/command_denied`,
      body: { enabled: true, to_subject: false, to_reviewers: false, to_admins: true, users: [], groups: [], addresses: ['soc@corp.example'] },
    });
    expect(puts[1]).toMatchObject({ path: `/orgs/${ORG.id}/notification-rules/access_granted`, body: { to_subject: true, to_admins: true } });

    // A changed rule can go back to its default.
    await user.click(within(within(table).getByRole('row', { name: /Accès expiré/ })).getByRole('button', { name: 'revenir au réglage par défaut' }));
    expect(calls.find((c) => c.method === 'DELETE')?.path).toBe(`/orgs/${ORG.id}/notification-rules/access_expired`);

    expect(screen.getByText('550 no such user')).toBeInTheDocument();
    expect(screen.queryByText(/le serveur SMTP de l’installation est désactivé/)).not.toBeInTheDocument();
  });

  it('keeps what the server refused, and can drop it', async () => {
    const calls = server(['organization:read', 'organization:update'], true, 'access_granted');
    const user = userEvent.setup();
    renderApp('/admin/notifications');
    const refused = await screen.findByLabelText('Accès accordé : administrateurs');
    await user.click(refused);
    await user.click(screen.getByLabelText('Commande à approuver : administrateurs'));
    await user.click(screen.getByRole('button', { name: 'enregistrer' }));
    await waitFor(() => { expect(screen.getAllByText('Accès accordé')).toHaveLength(2); });
    expect(calls.filter((c) => c.method === 'PUT')).toHaveLength(2);
    expect(refused).toBeChecked();
    await user.click(screen.getByRole('button', { name: 'annuler' }));
    expect(refused).not.toBeChecked();
    expect(screen.getAllByText('Accès accordé')).toHaveLength(1);
  });

  it('says when the relay is off, and is read only without the right to change the organization', async () => {
    server(['organization:read', 'installation:organizations:read'], false);
    renderApp('/admin/notifications');
    expect(await screen.findByText(/le serveur SMTP de l’installation est désactivé/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'enregistrer' })).not.toBeInTheDocument();
    expect(screen.getByLabelText('Commande interdite bloquée')).toBeDisabled();
  });
});
