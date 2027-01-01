// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const request = {
  id: 'dr-1', asset_id: 'as-1', asset_name: 'prd-web-01', asset_status: 'disabled', requested_by: 'u-bob', requested_by_username: 'bob', reason: 'remplacé',
  history: 'erase', status: 'pending', created_at: '2026-12-31T08:00:00Z', self_approved: false, may_decide: true, may_erase_history: true,
};

function server(permissions: string[]) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [] } })),
    on('GET', /\/(command|connection|sign-in)-reviews\?/, () => ({ status: 200, body: { items: [] } })),
    on('GET', `${base}/assets/as-1/deletion`, () => ({
      status: 200,
      body: { sessions: 0, open_sessions: 0, recordings: 0, recording_bytes: 0, commands: 0, file_transfers: 0, rules_changed: 0, rules_deleted: 0, jump_zones: [], may_erase_history: true },
    })),
    on('GET', /\/asset-deletion-requests\?view=mine/, () => ({
      status: 200,
      body: { items: [{ ...request, status: 'denied', may_decide: false, decided_by_username: 'carol', decided_at: '2026-12-31T09:00:00Z', comment: 'encore utilisé' }] },
    })),
    on('GET', /\/asset-deletion-requests\?view=to_review/, () => ({ status: 200, body: { items: permissions.includes('assets:delete') ? [request] : [] } })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('asset deletion requests', () => {
  it('shows who may not approve their own requests, with the answer', async () => {
    server([]);
    renderApp('/deletion-requests');
    const row = (await screen.findByText('prd-web-01')).closest('tr') as HTMLElement;
    expect(within(row).getByText('refusée')).toBeInTheDocument();
    expect(within(row).getByText(/encore utilisé/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'à valider' })).not.toBeInTheDocument();
  });

  it('waits on the approvals page, and is examined before it is approved', async () => {
    server(['assets:read', 'assets:delete']);
    const user = userEvent.setup();
    renderApp('/approvals');
    const group = await screen.findByRole('region', { name: 'Suppressions d’assets' });
    expect(within(group).getByText('« remplacé »')).toBeInTheDocument();
    await user.click(within(group).getByRole('button', { name: 'examiner' }));
    const dialog = screen.getByRole('dialog', { name: 'Supprimer prd-web-01' });
    expect(await within(dialog).findByRole('button', { name: 'approuver, supprimer et effacer' })).toBeEnabled();
  });
});
