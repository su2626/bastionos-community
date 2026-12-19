// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';
import { choose } from '../test/combo';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-19T08:00:00Z';
const connector = (over: Record<string, unknown> = {}) => ({
  id: 'k-lyon',
  org_id: ORG.id,
  name: 'site-lyon',
  description: '',
  status: 'active',
  connected: false,
  zones: 0,
  created_at: at,
  updated_at: at,
  ...over,
});

function server(theme: 'amber' | 'classic' = 'amber') {
  let items: ReturnType<typeof connector>[] = [];
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: theme, terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: ['assets:read', 'assets:write', 'accounts:read'] } })),
    on('GET', /\/connectors(\?|$)/, () => ({ status: 200, body: { items } })),
    on('GET', `${base}/connectors/k-lyon`, () => ({ status: 200, body: items[0] ?? connector() })),
    on('POST', `${base}/connectors`, () => {
      items = [connector()];
      return { status: 201, body: { connector: connector(), token: 'bcn_first-token' } };
    }),
    on('POST', `${base}/connectors/k-lyon/token`, () => ({ status: 200, body: { token: 'bcn_second-token' } })),
    on('PATCH', `${base}/connectors/k-lyon`, (c) => {
      const body = c.body as { status?: string; forget_host_key?: boolean };
      items = [connector({ ...items[0], ...(body.status ? { status: body.status } : {}), ...(body.forget_host_key ? { host_key_fingerprint: undefined } : {}) })];
      return { status: 200, body: items[0] };
    }),
    on('DELETE', `${base}/connectors/k-lyon`, () => ({ status: 409, body: { type: 'x', title: 'In use', status: 409, code: 'CONNECTOR_IN_USE' } })),
    on('GET', /\/zones(\?|$)/, () => ({ status: 200, body: { items: [] } })),
    on('POST', `${base}/zones`, (c) => ({
      status: 201,
      body: { id: 'z-lyon', org_id: ORG.id, name: 'lyon', description: '', connector_id: 'k-lyon', connector_name: 'site-lyon', assets: 0, created_at: at, updated_at: at, ...(c.body as object) },
    })),
    on('GET', `${base}/zones/z-lyon`, () => ({
      status: 200,
      body: { id: 'z-lyon', org_id: ORG.id, name: 'lyon', description: '', connector_id: 'k-lyon', connector_name: 'site-lyon', assets: 0, created_at: at, updated_at: at },
    })),
    on('GET', /\/accounts\?/, () => ({ status: 200, body: { items: [] } })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('site connectors', () => {
  it('creates a connector, shows its token once, replaces it and says why a used connector stays', async () => {
    const calls = server();
    const u = userEvent.setup();
    renderApp('/admin/connectors');
    expect(await screen.findByRole('heading', { name: 'Passerelles de site' })).toBeInTheDocument();
    expect(await screen.findByText(/Aucune passerelle de site/)).toBeInTheDocument();

    await u.click(screen.getByRole('button', { name: '+ Nouvelle passerelle de site' }));
    const form = screen.getByRole('form', { name: 'Nouvelle passerelle de site' });
    await u.type(within(form).getByLabelText('nom'), 'site-lyon');
    await u.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/connectors`)?.body).toEqual({ name: 'site-lyon' });
    });

    // The token is on the page until the administrator says it is copied.
    const token = await screen.findByRole('region', { name: 'jeton de la passerelle de site' });
    expect(within(token).getByTestId('connector-token')).toHaveTextContent('bcn_first-token');
    expect(within(token).getByText(/ne sera plus jamais affiché/)).toBeInTheDocument();
    await u.click(within(token).getByRole('button', { name: 'j’ai copié le jeton' }));
    expect(screen.queryByText('bcn_first-token')).not.toBeInTheDocument();

    const panel = await screen.findByRole('region', { name: 'site-lyon' });
    expect(within(panel).getByText(/non connecté/)).toBeInTheDocument();
    expect(within(panel).getByText(/aucune : la clé présentée/)).toBeInTheDocument();

    // A new token asks once more, then shows it once too.
    await u.click(within(panel).getByRole('button', { name: 'nouveau jeton' }));
    await u.click(within(panel).getByRole('button', { name: 'remplacer le jeton ?' }));
    const replaced = await screen.findByRole('region', { name: 'jeton de la passerelle de site' });
    expect(within(replaced).getByTestId('connector-token')).toHaveTextContent('bcn_second-token');
    expect(within(replaced).getByText(/ancien jeton ne fonctionne plus/)).toBeInTheDocument();

    await u.click(within(panel).getByRole('button', { name: 'désactiver' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ status: 'disabled' });
    });
    expect(await within(panel).findByRole('button', { name: 'réactiver' })).toBeInTheDocument();

    await u.click(within(panel).getByRole('button', { name: 'supprimer' }));
    await u.click(within(panel).getByRole('button', { name: 'supprimer la passerelle de site ?' }));
    expect(await within(panel).findByText(/ne peut être que désactivé/)).toBeInTheDocument();
  });

  it('puts a zone behind a connector', async () => {
    const calls = server();
    const u = userEvent.setup();
    renderApp('/admin/connectors');
    await u.click(await screen.findByRole('button', { name: '+ Nouvelle passerelle de site' }));
    const cform = screen.getByRole('form', { name: 'Nouvelle passerelle de site' });
    await u.type(within(cform).getByLabelText('nom'), 'site-lyon');
    await u.click(within(cform).getByRole('button', { name: /créer/ }));
    await screen.findByRole('region', { name: 'site-lyon' });

    await u.click(screen.getByRole('link', { name: /0 zone/ }));
    await u.click(await screen.findByRole('button', { name: '+ Nouvelle zone' }));
    const form = screen.getByRole('form', { name: 'Nouvelle zone' });
    await u.type(within(form).getByLabelText('nom'), 'lyon');
    expect(within(form).getByRole('button', { name: /créer/ })).toBeDisabled();
    await u.click(within(form).getByRole('radio', { name: 'une passerelle de site' }));
    expect(within(form).queryByRole('combobox', { name: 'compte de rebond' })).not.toBeInTheDocument();
    await choose(u, within(form).getByRole('combobox', { name: 'passerelle de site' }), 'lyon', 'site-lyon');
    await u.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/zones`)?.body).toEqual({ name: 'lyon', connector_id: 'k-lyon' });
    });
    const panel = await screen.findByRole('region', { name: 'lyon' });
    expect(within(panel).getByRole('link', { name: 'site-lyon' })).toHaveAttribute('href', '/admin/connectors?c=k-lyon');
  });

  it('is under resources in the classic layout', async () => {
    server('classic');
    renderApp('/admin/connectors');
    await waitFor(() => {
      expect(screen.getByRole('navigation', { name: 'fil d’Ariane' })).toHaveTextContent('Console/Ressources/Passerelles de site');
    });
  });
});
