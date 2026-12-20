// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const at = '2026-12-18T09:00:00.000Z';
const later = '2026-12-18T09:15:00.000Z';
const joinId = '11111111-2222-4333-8444-555555555555';

function server(available = true, bundled = false) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: ['installation:ha:manage'] } })),
    on('GET', '/installation/ha', () => ({
      status: 200,
      body: available
        ? {
            available: true,
            bundled,
            mode: 'active-passive',
            nodes: [
              { name: 'a', role: 'full', state: 'active', version: '1.6.1', last_seen_at: at },
              { name: 'old', role: 'full', state: 'silent', version: '1.6.0', last_seen_at: at },
            ],
            joins: [{ id: joinId, node: 'b', role: 'full', status: 'requested', pairing_code: '015032', created_at: at, expires_at: later }],
          }
        : { available: false, mode: 'single', nodes: [], joins: [] },
    })),
    on('POST', `/installation/ha/joins/${joinId}/accept`, () => ({ status: 204 })),
    on('POST', '/installation/ha/join-tokens', () => ({
      status: 201,
      body: {
        join: { id: joinId, node: 'c', role: 'witness', status: 'token', created_at: at, expires_at: later },
        token: 'bosj_x',
        command: 'curl -fsSL https://example/install.sh | sudo bash -s -- join https://bastion.example',
      },
    })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

function serverWithVip(mode = 'active-passive') {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: ['installation:ha:manage'] } })),
    on('GET', '/installation/ha', () => ({
      status: 200,
      body: {
        available: true,
        mode,
        nodes: [
          { name: 'a', role: 'full', state: 'active', version: '1.6.1', last_seen_at: at },
          { name: 'b', role: 'full', state: 'standby', version: '1.6.1', last_seen_at: at },
        ],
        joins: [],
        ...(mode === 'single' ? { vip: { address: '192.0.2.10/24', router_id: 51, hosts: [] } } : {}),
        checks: [
          { name: 'hosts', ok: true },
          { name: 'vip', ok: false, detail: 'No virtual IP set.' },
        ],
      },
    })),
    on('PUT', '/installation/ha/vip', (req) => ({ status: 200, body: req.body })),
    on('POST', '/installation/ha/failover', () => ({ status: 202 })),
  ]);
}

describe('virtual IP and failover (ADR-0145)', () => {
  it('sets the virtual IP of the full hosts', async () => {
    const calls = serverWithVip();
    renderApp('/admin/high-availability');
    const form = (await screen.findByRole('heading', { name: 'IP virtuelle' })).closest('form') as HTMLElement;
    fireEvent.change(within(form).getByLabelText('Adresse et préfixe'), { target: { value: '192.0.2.10/24' } });
    const save = within(form).getByRole('button', { name: /Enregistrer/ });
    expect(save).toBeDisabled();
    const addr = within(form).getAllByLabelText('Adresse de la machine');
    fireEvent.change(addr[0] as HTMLElement, { target: { value: '192.0.2.11' } });
    fireEvent.change(addr[1] as HTMLElement, { target: { value: '192.0.2.12' } });
    // The address is announced on the network: a second factor confirms it.
    expect(save).toBeDisabled();
    fireEvent.change(within(form).getByLabelText('Code de votre application d’authentification'), { target: { value: '123456' } });
    fireEvent.click(save);
    await waitFor(() => { expect(calls.some((c) => c.method === 'PUT')).toBe(true); });
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({
      address: '192.0.2.10/24', router_id: 51,
      hosts: [{ node: 'a', interface: 'eth0', address: '192.0.2.11' }, { node: 'b', interface: 'eth0', address: '192.0.2.12' }],
      code: '123456',
    });
  });

  it('lets the virtual IP go after the license lapses', async () => {
    serverWithVip('single');
    renderApp('/admin/high-availability');
    const card = (await screen.findByRole('heading', { name: 'IP virtuelle' })).closest('div') as HTMLElement;
    expect(within(card).getByText('192.0.2.10/24')).toBeInTheDocument();
    expect(within(card).getByRole('button', { name: 'Ne plus gérer' })).toBeDisabled();
    fireEvent.change(within(card).getByLabelText('Code de votre application d’authentification'), { target: { value: '123456' } });
    expect(within(card).getByRole('button', { name: 'Ne plus gérer' })).toBeEnabled();
    expect(within(card).queryByRole('button', { name: /Enregistrer/ })).toBeNull();
  });

  it('shows the checks and tests the failover with a code', async () => {
    const calls = serverWithVip();
    renderApp('/admin/high-availability');
    const form = (await screen.findByRole('heading', { name: 'Contrôles' })).closest('form') as HTMLElement;
    expect(within(form).getByText('IP virtuelle sur toutes les machines').closest('li')).toHaveAttribute('title', 'No virtual IP set.');
    fireEvent.change(within(form).getByLabelText('Code de votre application d’authentification'), { target: { value: '123456' } });
    fireEvent.click(within(form).getByRole('button', { name: 'Tester la bascule' }));
    expect(await within(form).findByText(/Bascule lancée/)).toBeInTheDocument();
    expect(calls.find((c) => c.path === '/installation/ha/failover')?.body).toEqual({ code: '123456' });
  });
});

describe('high availability (ADR-0144)', () => {
  it('lists the hosts and accepts a join with its pairing code', async () => {
    const calls = server();
    renderApp('/admin/high-availability');
    const a = (await screen.findAllByText('a'))[0]?.closest('tr') as HTMLElement;
    expect(within(a).getByText('active')).toBeInTheDocument();
    expect(within(screen.getAllByText('old')[0]?.closest('tr') as HTMLElement).getByRole('button', { name: 'Oublier' })).toBeInTheDocument();
    expect(within(a).queryByRole('button', { name: 'Oublier' })).toBeNull();
    const b = screen.getByText('015032').closest('tr') as HTMLElement;
    fireEvent.change(within(b).getByLabelText('Code de votre application d’authentification'), { target: { value: '123456' } });
    fireEvent.click(within(b).getByRole('button', { name: 'Accepter' }));
    await waitFor(() => { expect(calls.some((c) => c.method === 'POST' && c.path.endsWith('/accept'))).toBe(true); });
    expect(calls.find((c) => c.path.endsWith('/accept'))?.body).toEqual({ code: '123456' });
  });

  it('makes the command for a new host, shown once', async () => {
    const calls = server();
    renderApp('/admin/high-availability');
    const form = (await screen.findByRole('heading', { name: 'Ajouter une machine' })).closest('form') as HTMLElement;
    fireEvent.change(within(form).getByLabelText('Machine'), { target: { value: 'c' } });
    expect(within(form).queryByLabelText('Rôle')).toBeNull();
    fireEvent.change(within(form).getAllByLabelText('Code de votre application d’authentification')[0] as HTMLElement, { target: { value: '654321' } });
    fireEvent.click(within(form).getByRole('button', { name: /Créer la commande/ }));
    expect(await screen.findByText(/sudo bash -s -- join https:\/\/bastion.example$/)).toBeInTheDocument();
    // The token is apart, pasted when the command asks: never in the command line.
    expect(screen.getByText('bosj_x')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Copier le jeton/ })).toBeInTheDocument();
    expect(calls.find((c) => c.path === '/installation/ha/join-tokens')?.body).toEqual({ node: 'c', role: 'full', code: '654321' });
  });

  it('makes the command for a witness when BastionOS replicates its services', async () => {
    const calls = server(true, true);
    renderApp('/admin/high-availability');
    const form = (await screen.findByRole('heading', { name: 'Ajouter une machine' })).closest('form') as HTMLElement;
    fireEvent.change(within(form).getByLabelText('Machine'), { target: { value: 'w' } });
    fireEvent.change(within(form).getByLabelText('Rôle'), { target: { value: 'witness' } });
    fireEvent.change(within(form).getAllByLabelText('Code de votre application d’authentification')[0] as HTMLElement, { target: { value: '654321' } });
    fireEvent.click(within(form).getByRole('button', { name: /Créer la commande/ }));
    expect(await screen.findByText(/bosj_x/)).toBeInTheDocument();
    expect(calls.find((c) => c.path === '/installation/ha/join-tokens')?.body).toEqual({ node: 'w', role: 'witness', code: '654321' });
  });

  it('says Community runs one host', async () => {
    server(false);
    renderApp('/admin/high-availability');
    expect(await screen.findByText('Édition Community : une seule machine.')).toBeInTheDocument();
    expect(screen.queryByText('Ajouter une machine')).toBeNull();
  });
});
