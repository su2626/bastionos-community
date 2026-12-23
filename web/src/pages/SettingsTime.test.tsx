// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const POOLS = ['0.pool.ntp.org', '1.pool.ntp.org', '2.pool.ntp.org', '3.pool.ntp.org'];
const hostMode = { mode: 'host', sources: [], default_pools: POOLS, hosts: [] };

function server(permissions: string[], extra: Parameters<typeof fakeServer>[0]) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } })),
    ...extra,
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('Time settings', () => {
  it('sets internal NTP servers, refusing what is not an address or a name', async () => {
    const calls = server(['installation:organizations:read', 'installation:system:read', 'installation:system:write'], [
      on('GET', '/installation/time-sync', () => ({ status: 200, body: hostMode })),
      on('PUT', '/installation/time-sync', (c: Call) => ({
        status: 200,
        body: { ...hostMode, ...(c.body as object), updated_at: '2026-12-21T15:00:00Z', updated_by: 'alice' },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/settings?s=time');
    expect(await screen.findByText('Synchronisation de l’heure (NTP)')).toBeInTheDocument();
    expect(screen.getByText(/Aucune machine n’a encore répondu/)).toBeInTheDocument();
    const save = screen.getByRole('button', { name: 'enregistrer' });
    expect(save).toBeDisabled();

    // Pools offer the public ones.
    await user.click(screen.getByLabelText('pools NTP publics (Internet)'));
    expect(screen.getByLabelText('Pools')).toHaveValue(POOLS.join('\n'));

    await user.click(screen.getByLabelText('serveurs NTP internes'));
    const box = screen.getByLabelText('Serveurs (adresses IP ou noms)');
    expect(box).toHaveValue('');
    await user.type(box, '10.0.0.10{enter}10.0.0.11{enter}ntp_1.corp');
    expect(screen.getByText('Ni une adresse IP ni un nom : ntp_1.corp')).toBeInTheDocument();
    expect(save).toBeDisabled();
    await user.clear(box);
    await user.type(box, '10.0.0.10{enter}10.0.0.11{enter}ntp1.corp.example');
    await user.click(save);
    expect(await screen.findByText(/Modifié le .* par alice/)).toBeInTheDocument();
    const put = calls.find((c) => c.method === 'PUT');
    expect(put?.body).toEqual({ mode: 'servers', sources: ['10.0.0.10', '10.0.0.11', 'ntp1.corp.example'] });
  });

  it('shows each host, and is read only without the right to change it', async () => {
    server(['installation:organizations:read', 'installation:system:read'], [
      on('GET', '/installation/time-sync', () => ({
        status: 200,
        body: {
          ...hostMode,
          mode: 'servers',
          sources: ['10.0.0.10'],
          hosts: [
            { node: 'bastion-a', reported_at: '2026-12-21T15:00:00Z', current: true, daemon: 'chrony', managed: true, synchronized: true, source: '10.0.0.10', offset_ms: -0.41 },
            { node: 'bastion-b', reported_at: '2026-12-21T14:00:00Z', current: false, daemon: 'timesyncd', managed: true, synchronized: true },
            { node: 'witness', reported_at: '2026-12-21T15:00:00Z', current: true, daemon: 'none', managed: false, synchronized: false, error: 'no time daemon on this host: install chrony' },
          ],
        },
      })),
    ]);
    renderApp('/settings?s=time');
    expect(await screen.findByText('bastion-a')).toBeInTheDocument();
    expect(screen.getByText('synchronisée')).toBeInTheDocument();
    expect(screen.getByText('−0.41 ms')).toBeInTheDocument();
    expect(screen.getByText('plus de compte rendu')).toBeInTheDocument();
    expect(screen.getByText(/no time daemon on this host/)).toBeInTheDocument();
    expect(screen.getByText(/Lecture seule/)).toBeInTheDocument();
    expect(screen.getByLabelText('Serveurs (adresses IP ou noms)')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'oublier' })).not.toBeInTheDocument();
  });

  it('is not offered without the right to see it', async () => {
    server(['installation:organizations:read'], []);
    renderApp('/settings?s=time');
    expect(await screen.findByRole('heading', { name: 'Paramètres' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'heure (NTP)' })).not.toBeInTheDocument();
  });
});
