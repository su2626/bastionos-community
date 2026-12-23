// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, within } from '@testing-library/react';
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

function server(permissions: string[], smtp: boolean) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `/orgs/${ORG.id}/notification-rules`, () => ({ status: 200, body: { smtp_enabled: smtp, items: rules } })),
    on('GET', `/orgs/${ORG.id}/mail-outbox`, () => ({
      status: 200,
      body: { items: [{ id: 'm1', event: 'command_denied', recipient: 'admin@corp.example', subject: '[BastionOS] Commande interdite bloquée', status: 'failed', attempts: 1, created_at: '2026-12-21T15:00:00Z', error: '550 no such user' }] },
    })),
    on('PUT', /^\/orgs\/[^/]+\/notification-rules\/[a-z_]+$/, (c: Call) => ({ status: 200, body: { ...rule('command_denied', 'security'), ...(c.body as object), custom: true } })),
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
    const security = await screen.findByRole('table', { name: 'Sécurité' });
    const row = within(security).getByRole('row', { name: /Commande interdite bloquée/ });
    // Neither the person nor the reviewers for a security event.
    expect(within(row).queryByLabelText('la personne concernée')).not.toBeInTheDocument();
    expect(within(row).getByLabelText('les administrateurs')).toBeChecked();
    expect(within(screen.getByRole('table', { name: 'Demandes à approuver' })).getByLabelText('les approbateurs')).toBeChecked();

    const save = within(row).getByRole('button', { name: 'enregistrer' });
    expect(save).toBeDisabled();
    const box = within(row).getByLabelText('Autres adresses pour « Commande interdite bloquée »');
    await user.type(box, 'soc@corp, ');
    expect(within(row).getByText('Adresse invalide : soc@corp')).toBeInTheDocument();
    expect(save).toBeDisabled();
    await user.clear(box);
    await user.type(box, 'SOC@corp.example');
    await user.click(save);
    expect(calls.find((c) => c.method === 'PUT')).toMatchObject({
      path: `/orgs/${ORG.id}/notification-rules/command_denied`,
      body: { enabled: true, to_subject: false, to_reviewers: false, to_admins: true, users: [], groups: [], addresses: ['soc@corp.example'] },
    });

    // A changed rule can go back to its default.
    const users = screen.getByRole('table', { name: 'Accès des utilisateurs' });
    await user.click(within(within(users).getByRole('row', { name: /Accès expiré/ })).getByRole('button', { name: 'par défaut' }));
    expect(calls.find((c) => c.method === 'DELETE')?.path).toBe(`/orgs/${ORG.id}/notification-rules/access_expired`);

    expect(screen.getByText('550 no such user')).toBeInTheDocument();
    expect(screen.queryByText(/le serveur SMTP de l’installation est désactivé/)).not.toBeInTheDocument();
  });

  it('says when the relay is off, and is read only without the right to change the organization', async () => {
    server(['organization:read', 'installation:organizations:read'], false);
    renderApp('/admin/notifications');
    expect(await screen.findByText(/le serveur SMTP de l’installation est désactivé/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'enregistrer' })).not.toBeInTheDocument();
    expect(screen.getByLabelText('Commande interdite bloquée')).toBeDisabled();
  });
});
