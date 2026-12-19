// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-18T08:00:00Z';
const node = (id: string, name: string, parent?: string) => ({ id, org_id: ORG.id, name, ...(parent ? { parent_id: parent } : {}), created_at: at, updated_at: at });
const asset = (id: string, name: string, nodeId: string, tags: string[]) => ({
  id,
  org_id: ORG.id,
  name,
  address: `${name}.lan`,
  platform: 'linux',
  node_id: nodeId,
  description: '',
  status: 'active',
  protocols: [{ name: 'ssh', port: 22 }],
  tags,
  active_accounts: 1,
  created_at: at,
  updated_at: at,
});

function server(theme: 'amber' | 'classic' = 'amber') {
  let tags = ['prod'];
  let version = 0;
  // Each save is a new version of the asset, as on the server.
  const a1 = () => ({ ...asset('a-1', 'web-01', 'n-web', tags), updated_at: `2026-11-18T08:00:0${String(version)}Z` });
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: theme, terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: ['assets:read', 'assets:write', 'accounts:read'] } })),
    on('GET', '/platforms', () => ({ status: 200, body: { items: [{ id: 'linux', display_name: 'Linux', category: 'host', protocols: [{ name: 'ssh', port: 22 }], default_protocols: ['ssh'] }] } })),
    on('GET', `${base}/nodes?limit=500`, () => ({ status: 200, body: { items: [node('n-prod', 'prod'), node('n-web', 'web', 'n-prod'), node('n-lab', 'lab')] } })),
    on('GET', `${base}/inventory/summary`, () => ({
      status: 200,
      body: { assets_active: 2, assets_disabled: 0, assets_without_account: 0, accounts_active: 2, accounts_privileged: 0, nodes: 3 },
    })),
    on('GET', /\/asset-tags/, () => ({ status: 200, body: { items: [{ tag: 'prod', assets: 1 }, { tag: 'linux', assets: 2 }] } })),
    on('GET', /\/assets\?/, (c) => {
      const all = [a1(), asset('a-2', 'lab-01', 'n-lab', ['linux'])];
      const p = new URLSearchParams(c.path.split('?')[1]);
      const n = p.get('node_id');
      const want = p.getAll('tag');
      return {
        status: 200,
        body: { items: all.filter((x) => (!n || x.node_id === n || (n === 'n-prod' && x.node_id === 'n-web')) && want.every((w) => x.tags.includes(w))) },
      };
    }),
    on('GET', `${base}/assets/a-1`, () => ({ status: 200, body: a1() })),
    on('GET', `${base}/assets/a-1/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('GET', /\/my-targets/, () => ({ status: 200, body: { truncated: false, nodes: [], assets: [] } })),
    on('POST', `${base}/assets`, () => ({ status: 201, body: asset('a-9', 'serveur-test', 'n-lab', []) })),
    on('GET', `${base}/assets/a-9`, () => ({ status: 200, body: asset('a-9', 'serveur-test', 'n-lab', []) })),
    on('GET', `${base}/assets/a-9/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('PATCH', `${base}/assets/a-1`, (c) => {
      tags = (c.body as { tags: string[] }).tags;
      version += 1;
      return { status: 200, body: a1(), delay: 30 };
    }),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});
afterEach(() => {
  localStorage.clear();
});

describe('asset tree and tags', () => {
  it('narrows the asset list by folder (with sub-folders) and by tag', async () => {
    const calls = server();
    const u = userEvent.setup();
    renderApp('/admin/assets');
    const tree = await screen.findByRole('navigation', { name: 'dossiers' });
    await screen.findByText('lab-01');

    await u.click(within(tree).getByRole('button', { name: 'prod' }));
    await waitFor(() => {
      expect(screen.queryByText('lab-01')).not.toBeInTheDocument();
    });
    expect(screen.getByText('web-01')).toBeInTheDocument();
    expect(calls.some((c) => c.path.includes('node_id=n-prod'))).toBe(true);

    await u.click(within(tree).getByRole('button', { name: 'Tous les assets' }));
    await u.click(await screen.findByRole('button', { name: '#linux' }));
    await waitFor(() => {
      expect(screen.queryByText('web-01')).not.toBeInTheDocument();
    });
    expect(calls.some((c) => c.path.includes('tag=linux'))).toBe(true);
    // The active tag is a chip that removes the filter.
    await u.click(screen.getByRole('button', { name: 'retirer le tag linux' }));
    expect(await screen.findByText('web-01')).toBeInTheDocument();

    // « tag:… » in the search field is a tag filter, never a name search.
    await u.type(screen.getByPlaceholderText('nom, adresse ou tag:clé=valeur'), 'tag:Linux{Enter}');
    expect(await screen.findByRole('button', { name: 'retirer le tag linux' })).toBeInTheDocument();
    expect(calls.some((c) => c.path.includes('q=tag'))).toBe(false);
  });

  it('adds and removes the tags of an asset', async () => {
    const calls = server('classic');
    const u = userEvent.setup();
    renderApp('/admin/assets/a-1');
    expect(await screen.findByRole('button', { name: 'retirer le tag prod' })).toBeInTheDocument();
    await u.type(screen.getByRole('combobox', { name: 'ajouter un tag' }), 'Team=Pay{Enter}');
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PATCH').map((c) => c.body)).toEqual([{ tags: ['prod', 'team=pay'] }]);
    });
    await waitFor(() => {
      expect(screen.getByRole('combobox', { name: 'ajouter un tag' })).toBeEnabled();
    });
    await u.type(screen.getByRole('combobox', { name: 'ajouter un tag' }), 'pas bon{Enter}');
    expect(screen.getByRole('alert')).toHaveTextContent('tag invalide');
    // While a change is saved, the others wait for it.
    const chip = await screen.findByRole('button', { name: 'retirer le tag team=pay' });
    await waitFor(() => {
      expect(chip).toBeEnabled();
    });
    await u.click(chip);
    expect(screen.getByRole('button', { name: 'retirer le tag prod' })).toBeDisabled();
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PATCH').at(-1)?.body).toEqual({ tags: ['prod'] });
    });
  });

  it('opens the terminal space in a new tab', async () => {
    server('classic');
    renderApp('/admin/assets');
    const menu = await screen.findByRole('navigation', { name: 'navigation de la console' });
    const link = within(menu).getByRole('link', { name: /Terminal/ });
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener');
  });

  it('creates an asset with an SSH port of its own', async () => {
    const calls = server();
    const u = userEvent.setup();
    renderApp('/admin/assets');
    await u.click(await screen.findByRole('button', { name: '+ nouvel asset' }));
    const form = screen.getByRole('form', { name: 'nouvel asset' });
    await u.type(within(form).getByLabelText('nom'), 'serveur-test');
    await u.type(within(form).getByLabelText('adresse'), 'demo-ssh');
    const port = await within(form).findByLabelText('port ssh');
    expect(port).toHaveValue(22);
    await u.clear(port);
    await u.type(port, '2222');
    await u.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ name: 'serveur-test', address: 'demo-ssh', platform: 'linux', protocols: [{ name: 'ssh', port: 2222 }] });
    });
  });
});
