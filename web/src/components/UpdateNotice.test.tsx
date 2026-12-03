// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor } from '@testing-library/react';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const none = {
  installation_id: '0193a9b0-0000-7000-8000-0000000f0001',
  status: 'none',
  edition: 'community',
  tier: 'community',
  features: [],
  registry_version: 0,
  modules: [],
  limited: 'no_license',
  seats: { entitled: 0, used: 1 },
  assets: { max: 0, used: 1 },
  clock_behind: false,
};
const available = { status: 'available', current: '1.1.0', latest: '1.2.0', checked_at: '2026-11-27T12:00:00Z' };

function server(permissions: string[], updates: unknown, theme = 'amber') {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: theme, terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } as never }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', '/system/license', () => ({ status: 200, body: none })),
    on('GET', '/system/updates', () => ({ status: 200, body: updates })),
  ]);
}

const admin = ['installation:organizations:read', 'installation:license:read'];

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});
afterEach(() => {
  localStorage.clear();
});

describe('a newer release (ADR-0107)', () => {
  it('is in the amber top bar and the License page gives the command', async () => {
    server(admin, available);
    renderApp('/admin/license');
    const chip = await screen.findByRole('link', { name: /1\.2\.0 disponible/ });
    expect(chip).toHaveAttribute('href', '/admin/license#version');
    expect(await screen.findByText('bastionos upgrade 1.2.0')).toBeInTheDocument();
    expect(screen.getByText('BastionOS 1.2.0 est disponible')).toBeInTheDocument();
  });

  it('is in the classic top bar too', async () => {
    server(admin, available, 'classic');
    renderApp('/admin/license');
    const chip = await screen.findByRole('link', { name: /1\.2\.0 disponible/ });
    expect(chip).toHaveClass('cupd');
  });

  it('says nothing in the top bar when up to date, and says the check is off', async () => {
    server(admin, { status: 'disabled', current: '1.1.0' });
    renderApp('/admin/license');
    expect(await screen.findByText('vérification désactivée')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /disponible/ })).not.toBeInTheDocument();
    expect(screen.getByText(/aucun appel sortant/)).toBeInTheDocument();
  });

  it('is never asked for by those who do not manage the installation', async () => {
    const calls = server(['organization:read', 'inventory:assets:read'], available);
    renderApp('/');
    await waitFor(() => {
      expect(calls.some((c) => c.path.startsWith('/orgs/'))).toBe(true);
    });
    await new Promise((r) => setTimeout(r, 50));
    expect(calls.some((c) => c.path === '/system/updates')).toBe(false);
    expect(screen.queryByText(/disponible/)).not.toBeInTheDocument();
  });
});
