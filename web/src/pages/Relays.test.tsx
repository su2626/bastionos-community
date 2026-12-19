// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-19T08:00:00Z';
const KEY = 'SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8';
const relay = (over: Record<string, unknown> = {}) => ({
  id: 'r-paris',
  org_id: ORG.id,
  name: 'paris',
  description: '',
  status: 'active',
  address: 'relay.example.com:7443',
  host_key: KEY,
  connected: false,
  connections: 0,
  links: [],
  created_at: at,
  updated_at: at,
  ...over,
});

function server(permissions: string[], theme: 'amber' | 'classic' = 'amber', initial: ReturnType<typeof relay>[] = []) {
  let items = initial;
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: theme, terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', /\/relays(\?|$)/, () => ({ status: 200, body: { items } })),
    on('GET', `${base}/relays/r-paris`, () => ({ status: 200, body: items[0] ?? relay() })),
    on('POST', `${base}/relays`, () => {
      items = [relay()];
      return { status: 201, body: relay() };
    }),
    on('PATCH', `${base}/relays/r-paris`, (c) => {
      items = [relay({ ...items[0], ...(c.body as object), key_mismatch_at: undefined })];
      return { status: 200, body: items[0] };
    }),
    on('DELETE', `${base}/relays/r-paris`, () => {
      items = [];
      return { status: 204 };
    }),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('access relays', () => {
  it('declares a relay only with an address and a fingerprint, and disables it', async () => {
    const calls = server(['assets:read', 'organization:read', 'organization:update']);
    const u = userEvent.setup();
    renderApp('/admin/relays');
    expect(await screen.findByRole('heading', { name: 'Portails des externes' })).toBeInTheDocument();
    expect(screen.getByText(/personne ne peut se connecter par un portail des externes/)).toBeInTheDocument();
    expect(await screen.findByText(/Aucun portail des externes/)).toBeInTheDocument();

    await u.click(screen.getByRole('button', { name: '+ Nouveau portail des externes' }));
    const form = screen.getByRole('form', { name: 'Nouveau portail des externes' });
    const create = within(form).getByRole('button', { name: /créer/ });
    await u.type(within(form).getByLabelText('nom'), 'paris');
    await u.type(within(form).getByLabelText('adresse de liaison'), 'relay.example.com');
    await u.type(within(form).getByLabelText('empreinte de la clé du portail'), KEY);
    expect(create).toBeDisabled();
    await u.type(within(form).getByLabelText('adresse de liaison'), ':7443');
    expect(create).toBeEnabled();
    await u.click(create);
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/relays`)?.body).toEqual({
        name: 'paris', address: 'relay.example.com:7443', host_key: KEY,
      });
    });

    const panel = await screen.findByRole('region', { name: 'paris' });
    expect(within(panel).getByText(/non relié/)).toBeInTheDocument();
    expect(within(panel).getByText('Aucune liaison ouverte.')).toBeInTheDocument();
    await u.click(within(panel).getByRole('button', { name: 'désactiver' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ status: 'disabled' });
    });
    expect(await within(panel).findByRole('button', { name: 'réactiver' })).toBeInTheDocument();
  });

  it('shows the links and warns of another key', async () => {
    server(['assets:read'], 'amber', [
      relay({ connected: true, connections: 3, key_mismatch_at: at, links: [{ instance: 'entry-0', seen_at: at, connections: 3 }] }),
    ]);
    renderApp('/admin/relays?r=r-paris');
    const panel = await screen.findByRole('region', { name: 'paris' });
    expect(within(panel).getByRole('alert')).toHaveTextContent(/autre clé que celle déclarée/);
    const links = within(panel).getByRole('table', { name: 'liaisons' });
    expect(within(links).getByText('entry-0')).toBeInTheDocument();
    expect(within(panel).getByText(/● relié/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ Nouveau portail des externes' })).not.toBeInTheDocument();
    expect(within(panel).queryByRole('button', { name: 'désactiver' })).not.toBeInTheDocument();
    expect(within(panel).getByText(KEY)).toBeInTheDocument();
  });

  it('is under resources in the classic layout', async () => {
    server(['assets:read'], 'classic');
    renderApp('/admin/relays');
    await waitFor(() => {
      expect(screen.getByRole('navigation', { name: 'fil d’Ariane' })).toHaveTextContent('Console/Ressources/Portails des externes');
    });
  });
});
