// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createBody, ssoError, startURL, updateBody, type Fields } from '../lib/sso';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-18T08:00:00Z';
const unauthorized = { status: 401, body: { type: 'about:blank', title: 'Not authenticated', status: 401, code: 'UNAUTHENTICATED' } };
const provider = (over: Record<string, unknown> = {}) => ({
  id: 'p-corp',
  org_id: ORG.id,
  name: 'Corp',
  protocol: 'oidc',
  issuer: 'https://idp.corp.example',
  client_id: 'bastion',
  has_client_secret: true,
  scopes: 'openid profile email offline_access',
  username_claim: 'preferred_username',
  display_name_claim: 'name',
  email_claim: 'email',
  groups_claim: 'groups',
  create_users: true,
  mfa: 'provider',
  show_on_login: true,
  through_relays: false,
  status: 'active',
  redirect_uri: 'https://bastion.example/api/v1/auth/sso/callback',
  created_at: at,
  updated_at: at,
  ...over,
});

const samlProvider = () =>
  provider({
    protocol: 'saml',
    issuer: 'https://adfs.corp.example/adfs/services/trust',
    client_id: 'https://bastion.example/api/v1/auth/sso/saml/p-corp/metadata',
    has_client_secret: false,
    username_claim: 'NameID',
    display_name_claim: 'displayName',
    groups_claim: '',
    redirect_uri: '',
    idp_metadata: METADATA,
    sp_metadata_url: 'https://bastion.example/api/v1/auth/sso/saml/p-corp/metadata',
    acs_url: 'https://bastion.example/api/v1/auth/sso/saml/acs',
  });
const METADATA = '<EntityDescriptor entityID="https://adfs.corp.example/adfs/services/trust"/>';

function server({ providers = [] as ReturnType<typeof provider>[], perms = ['assets:read', 'identity_providers:read', 'identity_providers:write', 'groups:read'], mappingsDown = false } = {}) {
  let list = providers;
  let mappings = [{ value: 'ops', group_id: 'g-ops', group_name: 'ops' }];
  let scim: Record<string, unknown> = { enabled: false, base_url: 'https://bastion.example/api/v1/scim/v2/p-corp' };
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/identity-providers`, () => ({ status: 200, body: { items: list } })),
    on('POST', `${base}/identity-providers`, (c) => {
      list = [(c.body as { protocol?: string }).protocol === 'saml' ? samlProvider() : provider({ has_client_secret: false })];
      return { status: 201, body: list[0] };
    }),
    on('PATCH', `${base}/identity-providers/p-corp`, (c) => {
      const body = c.body as { client_id: string };
      list = [provider({ ...body, has_client_secret: body.client_id === list[0]?.client_id })];
      return { status: 200, body: list[0] };
    }),
    on('PUT', `${base}/identity-providers/p-corp/client-secret`, () => {
      list = [provider()];
      return { status: 204 };
    }),
    on('POST', `${base}/identity-providers/p-corp/test`, () => ({ status: 200, body: { ok: true, authorization_endpoint: 'https://idp.corp.example/authorize' } })),
    on('DELETE', `${base}/identity-providers/p-corp`, () => ({
      status: 409,
      body: { type: 'about:blank', title: 'In use', status: 409, code: 'IDENTITY_PROVIDER_IN_USE' },
    })),
    on('GET', `${base}/identity-providers/p-corp/scim`, () => ({ status: 200, body: scim })),
    on('POST', `${base}/identity-providers/p-corp/scim`, () => {
      scim = { ...scim, enabled: true, created_at: at };
      return { status: 201, body: { token: 'bscim_secret-token', base_url: scim.base_url } };
    }),
    on('DELETE', `${base}/identity-providers/p-corp/scim`, () => {
      scim = { enabled: false, base_url: scim.base_url };
      return { status: 204 };
    }),
    on('GET', `${base}/identity-providers/p-corp/group-mappings`, () =>
      mappingsDown ? { status: 503, body: { type: 'about:blank', title: 'Unavailable', status: 503, code: 'UNAVAILABLE' } } : { status: 200, body: { items: mappings } },
    ),
    on('PUT', `${base}/identity-providers/p-corp/group-mappings`, (c) => {
      const items = (c.body as { items: { value: string; group_id: string }[] }).items;
      mappings = items.map((m) => ({ ...m, group_name: m.group_id === 'g-ops' ? 'ops' : 'dba-team' }));
      return { status: 200, body: { items: mappings } };
    }),
    // Searched on the server: the field never holds every group.
    on('GET', /\/groups\?/, (c) => {
      const q = new URL(c.path, 'http://x').searchParams.get('q') ?? '';
      const all = [{ id: 'g-ops', org_id: ORG.id, name: 'ops', description: '', status: 'active', created_at: at, updated_at: at }, { id: 'g-dba', org_id: ORG.id, name: 'dba-team', description: '', status: 'active', created_at: at, updated_at: at }];
      return { status: 200, body: { items: all.filter((g) => g.name.includes(q)) } };
    }),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('single sign-on helpers', () => {
  const fields: Fields = {
    protocol: 'oidc', idp_metadata: '',
    name: ' Corp ', issuer: ' https://idp.corp.example ', client_id: 'bastion', scopes: '', username_claim: ' upn ', display_name_claim: '',
    email_claim: '', groups_claim: '', create_users: false, mfa: 'local', show_on_login: true, through_relays: true,
  };
  it('leaves empty claims to the server at creation and restores their defaults on update', () => {
    expect(createBody(fields)).toEqual({
      name: 'Corp', issuer: 'https://idp.corp.example', client_id: 'bastion', username_claim: 'upn', groups_claim: '', create_users: false, mfa: 'local', show_on_login: true, through_relays: true,
    });
    expect(updateBody(fields)).toMatchObject({ through_relays: true, scopes: 'openid profile email offline_access', username_claim: 'upn', display_name_claim: 'name', email_claim: 'email' });
  });
  it('sends a SAML provider its metadata and claims, never an issuer, client ID or scopes', () => {
    const saml: Fields = { ...fields, protocol: 'saml', idp_metadata: ` ${METADATA} `, username_claim: '' };
    expect(createBody(saml)).toEqual({ protocol: 'saml', name: 'Corp', idp_metadata: METADATA, groups_claim: '', create_users: false, mfa: 'local', show_on_login: true });
    expect(updateBody(saml)).toEqual({
      name: 'Corp', idp_metadata: METADATA, username_claim: 'NameID', display_name_claim: 'displayName', email_claim: 'email', groups_claim: '', create_users: false, mfa: 'local', show_on_login: true,
    });
  });
  it('keeps the return path local and reads only known error codes', () => {
    expect(startURL('p 1', '/assets?x=1')).toBe('/api/v1/auth/sso/p%201/start?return_to=%2Fassets%3Fx%3D1');
    expect(startURL('p', '//evil.example')).toBe('/api/v1/auth/sso/p/start?return_to=%2F');
    expect(startURL('p', 'https://evil.example')).toBe('/api/v1/auth/sso/p/start?return_to=%2F');
    expect(ssoError('SSO_FAILED')).toBe('SSO_FAILED');
    expect(ssoError('<script>')).toBeUndefined();
  });
});

describe('identity providers', () => {
  it('creates a provider with its secret, shows the redirect URI and tests it', async () => {
    const calls = server();
    const u = userEvent.setup();
    renderApp('/admin/identity-providers');
    expect(await screen.findByRole('heading', { name: 'Fournisseurs d’identité' })).toBeInTheDocument();
    await u.click(await screen.findByRole('button', { name: '+ Nouveau fournisseur' }));
    const form = screen.getByRole('form', { name: 'créer' });
    await u.type(within(form).getByLabelText('Nom'), 'Corp');
    await u.type(within(form).getByLabelText('Émetteur (issuer)'), 'https://idp.corp.example');
    await u.type(within(form).getByLabelText('Identifiant client'), 'bastion');
    await u.type(within(form).getByLabelText('Secret client'), 'client secret');
    await u.type(within(form).getByLabelText('Revendication des groupes'), 'groups');
    await u.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PUT' && c.path.endsWith('/client-secret'))?.body).toEqual({ secret: 'client secret' });
    });
    expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/identity-providers`)?.body).toEqual({
      name: 'Corp', issuer: 'https://idp.corp.example', client_id: 'bastion', groups_claim: 'groups', create_users: true, mfa: 'provider', show_on_login: true, through_relays: false,
    });
    expect(await screen.findByText('https://bastion.example/api/v1/auth/sso/callback')).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Tester' }));
    expect(await screen.findByText('Découverte réussie : https://idp.corp.example/authorize')).toBeInTheDocument();
  });

  it('creates a SAML provider from its metadata and shows what to declare at the provider', async () => {
    const calls = server();
    const u = userEvent.setup();
    renderApp('/admin/identity-providers');
    await u.click(await screen.findByRole('button', { name: '+ Nouveau fournisseur' }));
    const form = screen.getByRole('form', { name: 'créer' });
    await u.click(within(form).getByRole('radio', { name: 'SAML 2.0' }));
    expect(within(form).queryByLabelText('Émetteur (issuer)')).not.toBeInTheDocument();
    expect(within(form).queryByLabelText('Secret client')).not.toBeInTheDocument();
    await u.type(within(form).getByLabelText('Nom'), 'ADFS');
    await u.click(within(form).getByLabelText('Métadonnées du fournisseur'));
    await u.paste(METADATA);
    await u.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/identity-providers`)?.body).toEqual({
        protocol: 'saml', name: 'ADFS', idp_metadata: METADATA, groups_claim: '', create_users: true, mfa: 'provider', show_on_login: true,
      });
    });
    expect(await screen.findByRole('link', { name: 'https://bastion.example/api/v1/auth/sso/saml/p-corp/metadata' })).toBeInTheDocument();
    expect(screen.getByText('https://bastion.example/api/v1/auth/sso/saml/acs')).toBeInTheDocument();
    expect(screen.getByText('https://adfs.corp.example/adfs/services/trust', { selector: '.kv span' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Définir le secret' })).not.toBeInTheDocument();
    expect(calls.some((c) => c.path.endsWith('/client-secret'))).toBe(false);
  });

  it('explains why a provider in use cannot be deleted', async () => {
    server({ providers: [provider()] });
    const u = userEvent.setup();
    renderApp('/admin/identity-providers');
    await u.click(await screen.findByRole('button', { name: 'supprimer' }));
    await u.click(screen.getByRole('button', { name: 'Supprimer ce fournisseur ? Confirmer' }));
    expect(await screen.findByText(/désactivez-le plutôt que de le supprimer/)).toBeInTheDocument();
  });

  it('makes a SCIM token, shows it once, and revokes it', async () => {
    const calls = server({ providers: [provider()] });
    const u = userEvent.setup();
    renderApp('/admin/identity-providers?p=p-corp&tab=scim');
    expect(await screen.findByText('https://bastion.example/api/v1/scim/v2/p-corp')).toBeInTheDocument();
    expect(screen.getByText('sans jeton')).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'créer un jeton' }));
    expect(await screen.findByLabelText('jeton SCIM')).toHaveTextContent('bscim_secret-token');
    expect(await screen.findByRole('button', { name: 'remplacer le jeton' })).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'révoquer' }));
    expect(await screen.findByText('sans jeton')).toBeInTheDocument();
    expect(screen.queryByText('bscim_secret-token')).toBeNull();
    expect(calls.filter((c) => c.path.endsWith('/scim')).map((c) => c.method)).toEqual(expect.arrayContaining(['POST', 'DELETE']));
  });

  it('maps a value of the groups claim to a group and removes one', async () => {
    const calls = server({ providers: [provider()] });
    const u = userEvent.setup();
    renderApp('/admin/identity-providers?p=p-corp&tab=groups');
    expect(await screen.findByText('1 correspondance(s)')).toBeInTheDocument();
    await u.type(screen.getByRole('textbox', { name: 'Valeur reçue' }), 'dba');
    await u.type(screen.getByRole('combobox', { name: 'groupe BastionOS' }), 'dba-t');
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'GET' && c.path.startsWith(`${base}/groups?`) && c.path.includes('q=dba-t'))).toBe(true);
    });
    await u.click(await screen.findByRole('option', { name: 'dba-team' }));
    // The pick keeps its name once the search is over.
    expect(screen.getByRole('combobox', { name: 'groupe BastionOS' })).toHaveValue('dba-team');
    await u.click(screen.getByRole('button', { name: '+ ajouter' }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PUT' && c.path.endsWith('/group-mappings')).at(-1)?.body).toEqual({
        items: [{ value: 'ops', group_id: 'g-ops' }, { value: 'dba', group_id: 'g-dba' }],
      });
    });
    await u.click(await screen.findByRole('button', { name: 'retirer ops' }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PUT' && c.path.endsWith('/group-mappings')).at(-1)?.body).toEqual({ items: [{ value: 'dba', group_id: 'g-dba' }] });
    });
  });

  it('offers no addition while the current mapping is unknown, which a save would replace', async () => {
    const calls = server({ providers: [provider()], mappingsDown: true });
    renderApp('/admin/identity-providers?p=p-corp&tab=groups');
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'GET' && c.path.endsWith('/group-mappings'))).toBe(true);
    });
    expect((await screen.findAllByText('Groupes')).length).toBeGreaterThan(0);
    expect(screen.queryByRole('form', { name: 'ajouter' })).not.toBeInTheDocument();
    expect(screen.queryByRole('textbox', { name: 'Valeur reçue' })).not.toBeInTheDocument();
    expect(calls.some((c) => c.method === 'PUT')).toBe(false);
  });

  it('asks for the client secret again when the client changes', async () => {
    server({ providers: [provider()] });
    const u = userEvent.setup();
    renderApp('/admin/identity-providers');
    await u.click(await screen.findByRole('button', { name: 'Modifier' }));
    await u.type(screen.getByLabelText('Identifiant client'), '-2');
    await u.click(screen.getByRole('button', { name: /enregistrer/ }));
    expect(await screen.findByText('La destination change : ressaisissez le secret.')).toBeInTheDocument();
    expect(screen.getByLabelText('Secret client')).toHaveValue('');
  });

  it('shows an auditor the provider without any action', async () => {
    server({ providers: [provider()], perms: ['assets:read', 'identity_providers:read'] });
    renderApp('/admin/identity-providers');
    expect(await screen.findByText('https://bastion.example/api/v1/auth/sso/callback')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Tester' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ Nouveau fournisseur' })).not.toBeInTheDocument();
  });
});

describe('login page', () => {
  it('offers the providers, keeps the return path and shows an error code in words', async () => {
    fakeServer([
      on('GET', '/auth/session', () => unauthorized),
      on('GET', '/auth/sso/providers', () => ({ status: 200, body: { items: [{ id: 'p-corp', name: 'Corp' }] } })),
    ]);
    renderApp('/login?sso_error=SSO_FAILED');
    const link = await screen.findByRole('link', { name: 'se connecter avec Corp →' });
    expect(link).toHaveAttribute('href', '/api/v1/auth/sso/p-corp/start?return_to=%2F');
    expect(screen.getByText(/La connexion par le fournisseur d’identité a échoué/)).toBeInTheDocument();
    expect(screen.getByLabelText('identifiant')).toBeInTheDocument();
  });

  it('says why BastionOS refuses someone the provider signed in', async () => {
    fakeServer([
      on('GET', '/auth/session', () => unauthorized),
      on('GET', '/auth/sso/providers', () => ({ status: 200, body: { items: [{ id: 'p-corp', name: 'Corp' }] } })),
    ]);
    renderApp('/login?sso_error=SSO_USERNAME_TAKEN');
    expect(await screen.findByText(/porte déjà cet identifiant/)).toBeInTheDocument();
  });

  it('shows nothing more while single sign-on is off', async () => {
    fakeServer([
      on('GET', '/auth/session', () => unauthorized),
      on('GET', '/auth/sso/providers', () => ({ status: 200, body: { items: [] } })),
    ]);
    renderApp('/login');
    expect(await screen.findByLabelText('identifiant')).toBeInTheDocument();
    expect(screen.queryByRole('group', { name: 'authentification unique' })).not.toBeInTheDocument();
  });
});
