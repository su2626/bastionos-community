// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-18T08:00:00Z';
const tpl = (over: Record<string, unknown> = {}) => ({
  id: 't-nimda',
  org_id: ORG.id,
  name: 'nimda',
  username: 'nimda',
  credential_type: 'password',
  privileged: true,
  description: '',
  has_secret: false,
  status: 'active',
  accounts: 0,
  following: 0,
  secret_strategy: 'shared',
  password_rules: { length: 0, symbols: true, exclude: '' },
  push_via: '',
  created_at: at,
  updated_at: at,
  ...over,
});
const asset = (id: string, name: string) => ({
  id,
  org_id: ORG.id,
  name,
  address: `${name}.lan`,
  platform: 'linux',
  node_id: 'n-prod',
  description: '',
  status: 'active',
  protocols: [{ name: 'ssh', port: 22 }],
  tags: [],
  active_accounts: 1,
  created_at: at,
  updated_at: at,
});
const account = (id: string, assetId: string, assetName: string, over: Record<string, unknown> = {}) => ({
  id,
  org_id: ORG.id,
  asset_id: assetId,
  asset_name: assetName,
  username: 'nimda',
  credential_type: 'password',
  privileged: true,
  description: '',
  has_secret: true,
  secret_updated_at: at,
  template_id: 't-nimda',
  secret_from_template: true,
  status: 'active',
  created_at: at,
  updated_at: at,
  ...over,
});

function server(theme: 'amber' | 'classic' = 'amber', entitled = false) {
  let templates: ReturnType<typeof tpl>[] = [];
  return fakeServer([
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'secrets-autopilot', entitled, enabled: entitled }] } })),
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: theme, terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: ['assets:read', 'accounts:read', 'accounts:write', 'secrets:write'] } })),
    on('GET', `${base}/account-templates`, () => ({ status: 200, body: { items: templates } })),
    on('POST', `${base}/account-templates`, () => {
      templates = [tpl()];
      return { status: 201, body: tpl() };
    }),
    on('PUT', `${base}/account-templates/t-nimda/secret`, () => {
      templates = [tpl({ has_secret: true, secret_updated_at: at })];
      return { status: 204 };
    }),
    on('POST', `${base}/account-templates/t-nimda/apply`, () => {
      templates = [tpl({ has_secret: true, secret_updated_at: at, accounts: 2, following: 2 })];
      return {
        status: 200,
        body: { items: [{ asset_id: 'a-1', account_id: 'c-1', outcome: 'created' }, { asset_id: 'a-2', account_id: 'c-2', outcome: 'linked' }] },
      };
    }),
    on('GET', /\/nodes\?/, () => ({ status: 200, body: { items: [{ id: 'n-prod', org_id: ORG.id, name: 'prod', created_at: at, updated_at: at }] } })),
    on('GET', `${base}/asset-tags`, () => ({ status: 200, body: { items: [{ tag: 'linux', assets: 2 }] } })),
    on('GET', /\/assets\?/, (c) => {
      // web-02 sits in no folder, so picking prod does not take it.
      const all = [asset('a-1', 'web-01'), { ...asset('a-2', 'web-02'), node_id: undefined }];
      const q = new URL(c.path, 'http://x').searchParams.get('q');
      return { status: 200, body: { items: q ? all.filter((a) => a.name.includes(q)) : all } };
    }),
    on('GET', /\/accounts\?/, (c) => ({
      status: 200,
      body: {
        items: c.path.includes('template_id') && templates[0]?.accounts === 0 ? [] : [
          account('c-1', 'a-1', 'web-01'),
          account('c-2', 'a-2', 'web-02', { secret_from_template: false }),
          account('c-3', 'a-2', 'web-02', { username: 'root', template_id: undefined, secret_from_template: false, has_secret: false }),
        ],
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

describe('accounts', () => {
  it('creates a reusable account, sets its secret and gives it to a folder', async () => {
    const calls = server();
    const u = userEvent.setup();
    renderApp('/admin/accounts?tab=templates');
    expect(await screen.findByRole('heading', { name: 'Comptes' })).toBeInTheDocument();
    expect(await screen.findByText('Aucun compte réutilisable. Créez-en un, par exemple nimda.')).toBeInTheDocument();

    await u.click(screen.getByRole('button', { name: '+ Nouveau compte réutilisable' }));
    const form = screen.getByRole('form', { name: 'Nouveau compte réutilisable' });
    await u.type(within(form).getByLabelText('compte'), 'nimda');
    await u.click(within(form).getByRole('checkbox', { name: 'compte à privilèges' }));
    await u.click(within(form).getByRole('button', { name: /créer/ }));
    expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/account-templates`)?.body).toEqual({
      username: 'nimda',
      credential_type: 'password',
      privileged: true,
    });

    const panel = await screen.findByRole('region', { name: 'nimda' });
    await u.click(within(panel).getByRole('button', { name: 'Définir le secret' }));
    await u.type(within(panel).getByLabelText('mot de passe'), 'Une-Phrase-Longue');
    await u.click(within(panel).getByRole('button', { name: /envoyer au coffre/ }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PUT' && c.path === `${base}/account-templates/t-nimda/secret`)?.body).toEqual({ password: 'Une-Phrase-Longue' });
    });

    // Giving it happens in its own window: a folder taken whole, an asset found by name.
    await u.click(within(panel).getByRole('button', { name: 'Affecter…' }));
    const dialog = screen.getByRole('dialog', { name: 'Affecter nimda' });
    await u.click(within(dialog).getByRole('checkbox', { name: 'tout prod' }));
    // An asset of a picked folder shows as picked through it.
    expect(within(dialog).getByRole('checkbox', { name: 'choisir web-01' })).toBeChecked();
    expect(within(dialog).getByRole('checkbox', { name: 'choisir web-01' })).toBeDisabled();
    await u.type(within(dialog).getByRole('textbox', { name: 'nom ou adresse' }), 'web-02');
    await waitFor(() => {
      expect(within(dialog).queryByText('web-01')).not.toBeInTheDocument();
    });
    await u.click(within(dialog).getByRole('checkbox', { name: 'choisir web-02' }));
    expect(within(dialog).getByText('1 dossier(s), 1 asset(s) choisis')).toBeInTheDocument();
    await u.click(within(dialog).getByRole('button', { name: 'voir' }));
    expect(within(dialog).getByRole('button', { name: 'retirer web-02' })).toBeInTheDocument();
    await u.click(within(dialog).getByRole('button', { name: 'Affecter (2)' }));
    expect(await within(dialog).findByText('1 créé(s), 1 rattaché(s), 0 déjà en place.')).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST' && c.path.endsWith('/apply'))?.body).toEqual({ nodes: ['n-prod'], assets: ['a-2'] });
    expect(within(dialog).getByText('0 dossier(s), 0 asset(s) choisis')).toBeInTheDocument();
  });

  it('takes the password of a reusable account when it is created', async () => {
    const calls = server();
    const u = userEvent.setup();
    renderApp('/admin/accounts?tab=templates');
    await u.click(await screen.findByRole('button', { name: '+ Nouveau compte réutilisable' }));
    const form = screen.getByRole('form', { name: 'Nouveau compte réutilisable' });
    await u.type(within(form).getByLabelText('compte'), 'nimda');
    await u.type(within(form).getByLabelText('mot de passe'), 'Une-Phrase-Longue');
    await u.click(within(form).getByRole('button', { name: /créer/ }));
    const panel = await screen.findByRole('region', { name: 'nimda' });
    expect(await within(panel).findByText(/au coffre, depuis le/)).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'PUT' && c.path === `${base}/account-templates/t-nimda/secret`)?.body).toEqual({ password: 'Une-Phrase-Longue' });
  });

  it('makes a reusable account with a password per asset and says what was pushed', async () => {
    const calls = server('amber', true);
    const u = userEvent.setup();
    renderApp('/admin/accounts?tab=templates');
    await u.click(await screen.findByRole('button', { name: '+ Nouveau compte réutilisable' }));
    const form = screen.getByRole('form', { name: 'Nouveau compte réutilisable' });
    await u.type(within(form).getByLabelText('compte'), 'app');
    await u.selectOptions(within(form).getByLabelText('Secret'), 'per_asset');
    // No secret to type: each machine gets its own.
    expect(within(form).queryByLabelText('mot de passe')).not.toBeInTheDocument();
    await u.type(within(form).getByLabelText('Pousser par'), 'root');
    await u.type(within(form).getByRole('spinbutton', { name: 'Longueur' }), '20');
    await u.type(within(form).getByRole('textbox', { name: 'Symboles exclus' }), '!#!');
    await u.click(within(form).getByRole('button', { name: /créer/ }));
    expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/account-templates`)?.body).toEqual({
      username: 'app',
      credential_type: 'password',
      privileged: false,
      secret_strategy: 'per_asset',
      push_via: 'root',
      password_rules: { length: 20, symbols: true, exclude: '!#' },
    });
    expect(calls.some((c) => c.method === 'PUT' && c.path.endsWith('/secret'))).toBe(false);
  });

  it('lists every account with where its secret comes from, in the classic layout', async () => {
    server('classic');
    renderApp('/admin/accounts');
    const table = await screen.findByRole('table');
    await within(table).findByText('root');
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.map((r) => r.textContent)).toEqual([
      expect.stringContaining('partagé'),
      expect.stringContaining('propre'),
      expect.stringContaining('aucun'),
    ]);
    expect(screen.getByRole('navigation', { name: 'fil d’Ariane' })).toHaveTextContent('Comptes');
  });
});
