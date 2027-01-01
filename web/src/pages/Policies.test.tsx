// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { dayRuns, splitList } from '../lib/policies';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { choose } from '../test/combo';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const ts = '2026-11-17T10:00:00Z';
const bob = { id: '0193a9b0-0000-7000-8000-000000000102', username: 'bob', display_name: 'Bob', status: 'active', created_at: ts, updated_at: ts };
const ops = { id: '0193a9b0-0000-7000-8000-00000000e001', org_id: ORG.id, name: 'ops', description: '', status: 'active', created_at: ts, updated_at: ts };
const prod = { id: '0193a9b0-0000-7000-8000-00000000c001', org_id: ORG.id, name: 'prod', created_at: ts, updated_at: ts };
const asset = {
  id: '0193a9b0-0000-7000-8000-00000000b001',
  org_id: ORG.id,
  name: 'prd-web-01',
  address: '10.0.0.11',
  platform: 'linux',
  description: '',
  status: 'active',
  node_id: prod.id,
  protocols: [{ name: 'ssh', port: 22 }],
  tags: [],
  created_at: ts,
  updated_at: ts,
};
const root = {
  id: '0193a9b0-0000-7000-8000-00000000d001',
  org_id: ORG.id,
  asset_id: asset.id,
  username: 'root',
  credential_type: 'password',
  privileged: true,
  description: '',
  has_secret: true,
  status: 'active',
  created_at: ts,
  updated_at: ts,
};
const denyNights = {
  id: '0193a9b0-0000-7000-8000-00000000f001',
  org_id: ORG.id,
  name: 'no root at night',
  description: 'production only',
  effect: 'deny',
  status: 'active',
  subjects: { users: [], groups: [ops.id] },
  targets: { nodes: [], assets: [], accounts: [root.id] },
  protocols: ['ssh'],
  source_cidrs: [],
  source_ranges: [],
  priority: 50,
  all_users: false,
  user_filter: [],
  all_assets: false,
  asset_filter: [],
  account_names: [],
  time_zone: 'Europe/Paris',
  schedule: [{ days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '00:00', end: '07:00' }],
  actions: ['connect', 'download', 'upload'],
  created_at: ts,
  updated_at: ts,
};

function server(permissions: string[], policies: unknown[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `${base}/access-policies?limit=500`, () => ({ status: 200, body: { items: policies } })),
    on('GET', `${base}/members?limit=500`, () => ({ status: 200, body: { items: [bob] } })),
    on('GET', `${base}/groups?limit=500`, () => ({ status: 200, body: { items: [ops] } })),
    on('GET', `${base}/nodes?limit=500`, () => ({ status: 200, body: { items: [prod] } })),
    on('GET', `${base}/assets?limit=500`, () => ({ status: 200, body: { items: [asset] } })),
    on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [root] } })),
    on('GET', `${base}/accounts/${root.id}`, () => ({ status: 200, body: root })),
    on('GET', /\/groups\?limit=30/, () => ({ status: 200, body: { items: [ops] } })),
    on('GET', /\/members\?limit=30/, () => ({ status: 200, body: { items: [bob] } })),
    on('GET', /\/assets\?.*limit=30/, () => ({ status: 200, body: { items: [asset] } })),
    on('GET', /\/accounts\?limit=50/, () => ({ status: 200, body: { items: [{ ...root, asset_name: asset.name }] } })),
    ...extra,
  ]);
}

const admin = ['assets:read', 'policies:read', 'policies:write', 'members:read', 'groups:read'];

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('access policies', () => {
  it('shows access granted by a request as read-only, and revokes it', async () => {
    const granted = {
      ...denyNights,
      id: '0193a9b0-0000-7000-8000-00000000f009',
      name: 'access-workflow req-1',
      effect: 'allow',
      actions: ['connect'],
      schedule: [],
      valid_until: '2026-11-21T12:00:00Z',
      managed_by: 'access-workflow',
      reference: 'req-1',
    };
    const calls = server(admin, [granted], [on('DELETE', `${base}/access-policies/${granted.id}`, () => ({ status: 204 }))]);
    const user = userEvent.setup();
    renderApp('/admin/policies');
    const name = await screen.findByRole('link', { name: 'access-workflow req-1' });
    expect(within(name.closest('tr') as HTMLElement).getByRole('img', { name: 'accordée par une demande d’accès' })).toBeInTheDocument();
    await user.click(name);
    const view = await screen.findByRole('region', { name: /access-workflow req-1/ });
    expect(within(view).queryByLabelText('nom')).not.toBeInTheDocument();
    expect(within(view).getByText(/ne se modifie pas/)).toBeInTheDocument();
    await user.click(within(view).getByRole('button', { name: 'révoquer' }));
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
    await user.click(within(view).getByRole('button', { name: 'confirmer la révocation' }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'DELETE')).toHaveLength(1);
    });
  });

  it('lists policies with their subjects, targets and conditions in words', async () => {
    server(admin, [denyNights]);
    renderApp('/admin/policies');
    const row = (await screen.findByRole('link', { name: 'no root at night' })).closest('tr') as HTMLElement;
    expect(within(row).getByText('refuser')).toBeInTheDocument();
    expect(await within(row).findByText('@ops')).toBeInTheDocument();
    expect(await within(row).findByText('root@prd-web-01')).toBeInTheDocument();
    expect(within(row).getByText('ssh · lun–ven 00:00–07:00 (Europe/Paris)')).toBeInTheDocument();
    expect(screen.getByText('0 autorisations · 1 refus actifs')).toBeInTheDocument();
  });

  it('creates a policy from the pickers and shows a taken name', async () => {
    let taken = true;
    const calls = server(admin, [], [
      on('POST', `${base}/access-policies`, (c) => {
        if (taken) {
          taken = false;
          return { status: 409, body: { type: 'about:blank', title: 'Name taken', status: 409, code: 'POLICY_NAME_TAKEN' } };
        }
        return { status: 201, body: { ...denyNights, ...(c.body as object), id: '0193a9b0-0000-7000-8000-00000000f002' } };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/policies');
    await user.click(await screen.findByRole('link', { name: /nouvelle règle/ }));
    const form = await screen.findByRole('form', { name: 'nouvelle règle' });
    const summary = within(form).getByRole('complementary', { name: 'En clair' });
    expect(summary).toHaveTextContent('personne pour l’instant');
    expect(within(summary).getByText('Choisissez au moins un utilisateur ou un groupe.')).toBeInTheDocument();
    await user.type(within(form).getByLabelText('nom'), 'ops on prod');
    await choose(user, within(form).getByRole('combobox', { name: 'groupes' }), 'ops');
    expect(within(form).getByRole('button', { name: 'retirer ops' })).toBeInTheDocument();
    // Folders: ticked in the tree.
    await user.click(within(form).getByRole('tab', { name: 'Dossiers' }));
    await user.click(await within(form).findByRole('checkbox', { name: 'tout prod' }));
    expect(within(form).getByRole('button', { name: 'retirer prod/' })).toBeInTheDocument();
    expect(summary).toHaveTextContent('@ops');
    expect(summary).toHaveTextContent('prod/');
    // A new allow grants shells and commands; a deny would take everything.
    const actions = within(form).getByRole('group', { name: 'autorise' });
    expect(within(actions).getByRole('checkbox', { name: /shell et commandes/ })).toBeChecked();
    expect(within(actions).getByRole('checkbox', { name: /envoi de fichiers/ })).not.toBeChecked();
    await user.click(within(form).getByRole('radio', { name: /refuser/ }));
    expect(within(within(form).getByRole('group', { name: 'retire' })).getByRole('checkbox', { name: /envoi de fichiers/ })).toBeChecked();
    await user.click(within(form).getByRole('radio', { name: /autoriser/ }));
    // Nothing checked: nothing to save.
    await user.click(within(form).getByRole('checkbox', { name: /shell et commandes/ }));
    expect(within(form).getByRole('alert')).toHaveTextContent('Cochez au moins une action');
    expect(within(form).getByRole('button', { name: /créer/ })).toBeDisabled();
    await user.click(within(form).getByRole('checkbox', { name: /shell et commandes/ }));
    await user.click(within(form).getByRole('checkbox', { name: /envoi de fichiers/ }));
    const protos = within(form).getByRole('group', { name: 'protocoles' });
    await user.click(within(protos).getByRole('button', { name: 'RDP' }));
    await user.click(within(protos).getByRole('button', { name: 'SSH / SFTP' }));
    await user.click(within(form).getByRole('button', { name: /restreindre par réseau/ }));
    await user.type(within(form).getByLabelText('réseaux source'), '10.0.0.0/8');
    await user.click(within(form).getByRole('button', { name: 'heures ouvrées' }));
    // Friday off, from the keyboard: down to Friday 08:00, then the whole morning and afternoon.
    const grid = within(form).getByRole('grid', { name: 'plages horaires' });
    grid.focus();
    await user.keyboard('{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}');
    for (let i = 0; i < 20; i++) await user.keyboard(i === 0 ? ' ' : '{ArrowRight} ');
    expect(within(form).getByText('lun–jeu 08:00–18:00')).toBeInTheDocument();
    expect(summary).toHaveTextContent('depuis 10.0.0.0/8');
    await user.click(within(form).getByRole('button', { name: /créer/ }));
    expect(await within(form).findByRole('alert')).toHaveTextContent('Une politique porte déjà ce nom');

    await user.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(screen.queryByRole('form', { name: 'nouvelle règle' })).not.toBeInTheDocument();
    });
    const posts = calls.filter((c) => c.method === 'POST' && c.path === `${base}/access-policies`);
    expect(posts).toHaveLength(2);
    expect(posts[1]?.body).toMatchObject({
      name: 'ops on prod',
      effect: 'allow',
      actions: ['connect', 'upload'],
      status: 'active',
      subjects: { users: [], groups: [ops.id] },
      targets: { nodes: [prod.id], assets: [], accounts: [] },
      protocols: ['ssh', 'rdp'],
      source_cidrs: ['10.0.0.0/8'],
      time_zone: 'UTC',
      schedule: [{ days: ['mon', 'tue', 'wed', 'thu'], start: '08:00', end: '18:00' }],
    });
    expect(posts[1]?.body).not.toHaveProperty('valid_from');
  });

  it('opens filled in from a link, and picks assets and accounts found on the server', async () => {
    const calls = server(admin, [], [
      on('POST', `${base}/access-policies`, (c) => ({ status: 201, body: { ...denyNights, ...(c.body as object), id: '0193a9b0-0000-7000-8000-00000000f003' } })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/policies/new?user=${bob.id}&asset=${asset.id}&name=Acc%C3%A8s`);
    const form = await screen.findByRole('form', { name: 'nouvelle règle' });
    expect(within(form).getByLabelText('nom')).toHaveValue('Accès');
    expect(await within(form).findByRole('button', { name: 'retirer prd-web-01' })).toBeInTheDocument();
    // The asset found by the search is the one already picked: unticking drops it.
    await user.type(within(form).getByRole('searchbox', { name: /chercher un asset/ }), 'prd');
    const hit = await within(form).findByRole('checkbox', { name: /prd-web-01/ });
    expect(hit).toBeChecked();
    await user.click(hit);
    expect(within(form).queryByRole('button', { name: 'retirer prd-web-01' })).not.toBeInTheDocument();
    await user.click(within(form).getByRole('tab', { name: 'Comptes précis' }));
    await user.click(await within(form).findByRole('checkbox', { name: /root/ }));
    expect(within(form).getByRole('button', { name: 'retirer root@prd-web-01' })).toBeInTheDocument();
    await user.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'POST')).toHaveLength(1);
    });
    expect(calls.find((c) => c.method === 'POST')?.body).toMatchObject({
      name: 'Accès',
      subjects: { users: [bob.id], groups: [] },
      targets: { nodes: [], assets: [], accounts: [root.id] },
      protocols: [],
    });
  });

  it('asks a reviewer to confirm each connection', async () => {
    const calls = server(admin, [], [
      on('POST', `${base}/access-policies`, (c) => ({ status: 201, body: { ...denyNights, ...(c.body as object), id: '0193a9b0-0000-7000-8000-00000000f004' } })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/policies/new?user=${bob.id}&asset=${asset.id}&name=Prod`);
    const form = await screen.findByRole('form', { name: 'nouvelle règle' });
    await within(form).findByRole('button', { name: 'retirer prd-web-01' });
    await user.click(within(form).getByRole('checkbox', { name: 'Faire confirmer chaque connexion par un valideur' }));
    expect(within(form).getByRole('button', { name: /créer/ })).toBeDisabled();
    await choose(user, within(form).getByRole('combobox', { name: 'Valideurs' }), 'bob', 'bob · Bob');
    await user.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'POST')).toHaveLength(1);
    });
    expect(calls.find((c) => c.method === 'POST')?.body).toMatchObject({ confirmation: { users: [bob.id], groups: [], minutes: 5 } });
  });

  it('sends old links to the new page', async () => {
    server(admin, []);
    renderApp(`/admin/policies?new=1&asset=${asset.id}&name=x`);
    const form = await screen.findByRole('form', { name: 'nouvelle règle' });
    expect(within(form).getByLabelText('nom')).toHaveValue('x');
  });

  it('deletes a policy only on the second click', async () => {
    const calls = server(admin, [denyNights], [on('DELETE', `${base}/access-policies/${denyNights.id}`, () => ({ status: 204 }))]);
    const user = userEvent.setup();
    renderApp('/admin/policies');
    await user.click(await screen.findByRole('link', { name: 'no root at night' }));
    const form = await screen.findByRole('form', { name: 'règle no root at night' });
    expect(within(form).getByLabelText('fuseau horaire')).toHaveValue('Europe/Paris');
    expect(within(form).getByRole('button', { name: 'retirer root@prd-web-01' })).toBeInTheDocument();
    await user.click(within(form).getByRole('button', { name: 'supprimer la règle' }));
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
    await user.click(within(form).getByRole('button', { name: 'confirmer la suppression' }));
    expect(calls.filter((c) => c.method === 'DELETE')).toHaveLength(1);
  });

  it('keeps untouched validity bounds to the second', async () => {
    const bounded = { ...denyNights, protocols: ['ssh', 'sftp'], valid_from: '2026-11-17T10:00:45Z', valid_until: '2026-11-17T10:00:50Z' };
    const calls = server(admin, [bounded], [
      on('PUT', `${base}/access-policies/${denyNights.id}`, (c) => ({ status: 200, body: { ...bounded, ...(c.body as object) } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/policies');
    await user.click(await screen.findByRole('link', { name: 'no root at night' }));
    const form = await screen.findByRole('form', { name: 'règle no root at night' });
    await user.type(within(form).getByLabelText('nom'), '!');
    await user.click(within(form).getByRole('button', { name: /enregistrer/ }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PUT')).toHaveLength(1);
    });
    // A protocol stored outside the chips is a chip of its own, and kept.
    expect(within(form).getByRole('button', { name: 'sftp' })).toHaveAttribute('aria-pressed', 'true');
    expect(calls.find((c) => c.method === 'PUT')?.body).toMatchObject({
      name: 'no root at night!',
      protocols: ['ssh', 'sftp'],
      valid_from: '2026-11-17T10:00:45Z',
      valid_until: '2026-11-17T10:00:50Z',
    });
  });

  it('clears a simulation result once the policies change', async () => {
    const policies = [denyNights];
    server(admin, policies, [
      on('POST', `${base}/access-simulation`, () => ({
        status: 200,
        body: { decision: 'deny', reason: 'denied_by_policy', actions: [], policy_ids: [denyNights.id] },
      })),
      on('DELETE', `${base}/access-policies/${denyNights.id}`, () => {
        policies.length = 0;
        return { status: 204 };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/policies');
    await user.click(await screen.findByRole('button', { name: 'simuler un accès' }));
    const sim = await screen.findByRole('form', { name: 'simuler un accès' });
    await choose(user, await within(sim).findByRole('combobox', { name: 'utilisateur' }), 'bob', 'bob (Bob)');
    await choose(user, await within(sim).findByRole('combobox', { name: 'asset' }), 'prd-web-01');
    await user.selectOptions(await within(sim).findByLabelText('compte'), 'root');
    await user.click(within(sim).getByRole('button', { name: /simuler/ }));
    expect(await within(sim).findByRole('status')).toHaveTextContent('REFUSÉ');

    await user.click(screen.getByRole('link', { name: 'no root at night' }));
    const form = await screen.findByRole('form', { name: 'règle no root at night' });
    await user.click(within(form).getByRole('button', { name: 'supprimer la règle' }));
    await user.click(within(form).getByRole('button', { name: 'confirmer la suppression' }));
    await waitFor(() => {
      expect(screen.queryByRole('form', { name: 'règle no root at night' })).not.toBeInTheDocument();
    });
    await user.click(await screen.findByRole('button', { name: 'simuler un accès' }));
    expect(within(screen.getByRole('form', { name: 'simuler un accès' })).queryByRole('status')).not.toBeInTheDocument();
  });

  it('simulates an access and names the policy that decided', async () => {
    const calls = server(['assets:read', 'policies:read', 'members:read'], [denyNights], [
      on('POST', `${base}/access-simulation`, () => ({
        status: 200,
        body: { decision: 'deny', reason: 'denied_by_policy', actions: [], policy_ids: [denyNights.id] },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/policies');
    await user.click(await screen.findByRole('button', { name: 'simuler un accès' }));
    const form = await screen.findByRole('form', { name: 'simuler un accès' });
    // Read-only callers get neither the create button nor the editor.
    expect(screen.queryByRole('link', { name: /nouvelle règle/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'no root at night' })).not.toBeInTheDocument();
    await choose(user, await within(form).findByRole('combobox', { name: 'utilisateur' }), 'bob', 'bob (Bob)');
    await choose(user, await within(form).findByRole('combobox', { name: 'asset' }), 'prd-web-01');
    await user.selectOptions(await within(form).findByLabelText('compte'), 'root');
    await user.type(within(form).getByLabelText('adresse source'), '192.0.2.10');
    await user.click(within(form).getByRole('button', { name: /simuler/ }));
    expect(await within(form).findByRole('status')).toHaveTextContent('REFUSÉ · un refus s’applique · no root at night');
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({
      user_id: bob.id,
      account_id: root.id,
      protocol: 'ssh',
      source_ip: '192.0.2.10',
    });
  });
});

describe('policy helpers', () => {
  it('writes days as runs', () => {
    const l = (d: string) => d;
    expect(dayRuns(['mon', 'tue', 'wed', 'thu', 'fri'], l)).toBe('mon–fri');
    expect(dayRuns(['mon', 'tue', 'sat', 'sun'], l)).toBe('mon,tue,sat,sun');
    expect(dayRuns(['mon', 'wed', 'thu', 'fri', 'sun'], l)).toBe('mon,wed–fri,sun');
  });

  it('splits lists on commas, spaces and lines', () => {
    expect(splitList(' ssh, rdp\nssh  vnc ')).toEqual(['ssh', 'rdp', 'vnc']);
    expect(splitList('')).toEqual([]);
  });
});
