// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { choose } from '../test/combo';
import { renderApp } from '../test/render';

const at = '2026-11-18T08:00:00Z';
const SYS = { ...ORG, id: 'o-sys', slug: 'system', display_name: 'Installation', is_system: true };
const PROX = { ...ORG, id: 'o-prox', slug: 'proxmox', display_name: 'Proxmox' };
const user = (id: string, username: string, display_name: string) => ({ id, username, display_name, status: 'active', created_at: at, updated_at: at });
const bob = { ...user('u-bob', 'bob', 'Bob Durand'), email: 'bob@corp.test' };
const eve = { ...user('u-eve', 'eve', 'Eve Martin'), email: 'e.martin@corp.example' };

const INSTALL = ['installation:organizations:read', 'installation:organizations:write', 'installation:users:read', 'installation:users:write'];

function server(permissions: string[]) {
  const orgs = [ORG, SYS, PROX];
  const members: Record<string, (typeof bob)[]> = { 'o-prox': [bob] };
  const bindings: { id: string; org_id: string; role: string; user_id?: string; group_id?: string }[] = [
    { id: 'b-bob', org_id: 'o-prox', role: 'org_auditor', user_id: 'u-bob' },
    { id: 'b-ops', org_id: 'o-prox', role: 'org_operator', group_id: 'g-ops' },
  ];
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: orgs } })),
    on('GET', /^\/orgs\/[^/]+\/permissions$/, () => ({ status: 200, body: { permissions } })),
    on('POST', '/orgs', (c) => {
      const o = { ...ORG, id: 'o-k8s', ...(c.body as object) };
      orgs.push(o);
      return { status: 201, body: o };
    }),
    on('PATCH', /^\/orgs\/o-[a-z0-9]+$/, (c) => {
      const o = orgs.find((x) => x.id === c.path.split('/')[2]);
      if (o) Object.assign(o, c.body, { updated_at: '2026-11-19T10:00:00Z' });
      return { status: 200, body: o };
    }),
    on('GET', /^\/orgs\/o-[a-z0-9]+\/members\?/, (c) => ({ status: 200, body: { items: members[c.path.split('/')[2] ?? ''] ?? [] } })),
    on('PUT', /^\/orgs\/o-[a-z0-9]+\/members\/u-[a-z]+$/, (c) => {
      const [, , org, , id] = c.path.split('/');
      const u = [bob, eve].find((x) => x.id === id);
      if (org && u) (members[org] ??= []).push(u);
      return { status: 204 };
    }),
    on('GET', /^\/orgs\/o-[a-z0-9]+\/role-bindings$/, (c) => ({ status: 200, body: { items: bindings.filter((b) => b.org_id === c.path.split('/')[2]) } })),
    on('POST', /^\/orgs\/o-[a-z0-9]+\/role-bindings$/, (c) => {
      const b = { id: `b-${String(bindings.length)}`, org_id: c.path.split('/')[2] ?? '', ...(c.body as { role: string; user_id: string }) };
      bindings.push(b);
      return { status: 201, body: b };
    }),
    on('DELETE', /\/role-bindings\/b-[a-z0-9]+$/, (c) => {
      const i = bindings.findIndex((b) => b.id === c.path.split('/').pop());
      if (i >= 0) bindings.splice(i, 1);
      return { status: 204 };
    }),
    on('GET', /^\/users\?/, (c) => {
      const q = new URLSearchParams(c.path.split('?')[1]).get('q')?.toLowerCase() ?? '';
      return { status: 200, body: { items: [bob, eve].filter((u) => [u.username, u.display_name, u.email].some((f) => f.toLowerCase().includes(q))) } };
    }),
    on('GET', `/orgs/${ORG.id}/members?limit=500`, () => ({ status: 200, body: { items: [bob, eve] } })),
    on('GET', `/orgs/${ORG.id}/groups?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('GET', '/orgs/o-prox/groups?limit=500', () => ({ status: 200, body: { items: [{ id: 'g-ops', org_id: 'o-prox', name: 'ops', description: '', status: 'active', created_at: at, updated_at: at }] } })),
    on('GET', '/orgs/o-prox/groups/g-ops/members', () => ({ status: 200, body: { items: [{ user_id: 'u-bob', source: 'manual', created_at: at }] } })),
    on('GET', '/users/u-eve/organizations', () => ({
      status: 200,
      body: {
        items: [
          { organization: ORG, roles: ['org_admin'], group_roles: [], custom_roles: [], group_custom_roles: [] },
          { organization: PROX, roles: [], group_roles: ['org_auditor'], custom_roles: ['Proxmox desk'], group_custom_roles: [] },
          { organization: SYS, roles: [], group_roles: [], custom_roles: [], group_custom_roles: [] },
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

describe('organizations', () => {
  it('shows beside a member’s role the ones that come through their groups', async () => {
    server(INSTALL);
    renderApp('/admin/organizations?o=o-prox');
    const panel = await screen.findByRole('region', { name: 'proxmox' });
    expect(await within(panel).findByText('opérateur (par groupe ops)')).toBeInTheDocument();
  });

  it('creates an organization, then adds an existing user to it with a role', async () => {
    const calls = server(INSTALL);
    const u = userEvent.setup();
    renderApp('/admin/organizations');
    expect(await screen.findByRole('heading', { name: 'Organisations' })).toBeInTheDocument();
    // The installation's organization comes first, marked as such.
    const rows = await screen.findAllByRole('row');
    expect(within(rows[1] as HTMLElement).getByText('installation')).toBeInTheDocument();

    await u.click(screen.getByRole('button', { name: '+ Nouvelle organisation' }));
    await u.type(screen.getByLabelText('Identifiant'), 'K8S');
    await u.type(screen.getByLabelText('Nom affiché'), 'Kubernetes');
    await u.click(screen.getByRole('button', { name: /créer/i }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'POST' && c.path === '/orgs' && JSON.stringify(c.body) === JSON.stringify({ slug: 'k8s', display_name: 'Kubernetes' }))).toBe(true);
    });
    const panel = await screen.findByRole('region', { name: 'k8s' });

    await u.click(within(panel).getByRole('radio', { name: 'administrateur' }));
    // Found by e-mail, which neither the username nor the name holds.
    await choose(u, within(panel).getByRole('combobox', { name: 'ajouter un utilisateur existant' }), 'corp.ex', /eve · Eve Martin/);
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'PUT' && c.path === '/orgs/o-k8s/members/u-eve')).toBe(true);
      expect(calls.some((c) => c.method === 'POST' && c.path === '/orgs/o-k8s/role-bindings' && JSON.stringify(c.body) === JSON.stringify({ role: 'org_admin', user_id: 'u-eve' }))).toBe(true);
    });
    expect(await within(panel).findByText('eve')).toBeInTheDocument();
  });

  it('changes a member’s role, renames and disables an organization', async () => {
    const calls = server(INSTALL);
    const u = userEvent.setup();
    renderApp('/admin/organizations?o=o-prox');
    const panel = await screen.findByRole('region', { name: 'proxmox' });
    const role = await within(panel).findByRole('combobox', { name: 'Rôle' });
    await waitFor(() => {
      expect(role).toHaveValue('org_auditor');
    });
    await u.selectOptions(role, 'org_admin');
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'DELETE' && c.path === '/orgs/o-prox/role-bindings/b-bob')).toBe(true);
    });
    // The new role is given before the old one is removed.
    const given = calls.findIndex((c) => c.method === 'POST' && c.path === '/orgs/o-prox/role-bindings');
    expect(given).toBeGreaterThanOrEqual(0);
    expect(given).toBeLessThan(calls.findIndex((c) => c.method === 'DELETE'));

    const name = within(panel).getByLabelText('Nom affiché');
    await u.clear(name);
    await u.type(name, 'Proxmox VE');
    await u.click(within(panel).getByRole('button', { name: 'enregistrer' }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'PATCH' && c.path === '/orgs/o-prox' && JSON.stringify(c.body) === JSON.stringify({ display_name: 'Proxmox VE' }))).toBe(true);
    });
    await u.click(await within(await screen.findByRole('region', { name: 'proxmox' })).findByRole('button', { name: /désactiver/i }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'PATCH' && c.path === '/orgs/o-prox' && JSON.stringify(c.body) === JSON.stringify({ status: 'disabled' }))).toBe(true);
    });
  });

  it('names the installation roles as such, and cannot disable the installation', async () => {
    server(INSTALL);
    renderApp('/admin/organizations?o=o-sys');
    const panel = await screen.findByRole('region', { name: 'system' });
    expect(within(panel).getByRole('radio', { name: 'administrateur de l’installation' })).toBeInTheDocument();
    expect(within(panel).queryByRole('button', { name: /désactiver/i })).not.toBeInTheDocument();
  });

  it('is read only without the write rights', async () => {
    server(['installation:organizations:read']);
    renderApp('/admin/organizations?o=o-prox');
    const panel = await screen.findByRole('region', { name: 'proxmox' });
    expect(await within(panel).findByText('bob')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ Nouvelle organisation' })).not.toBeInTheDocument();
    expect(within(panel).queryByRole('combobox')).not.toBeInTheDocument();
    expect(within(panel).getByText('auditeur')).toBeInTheDocument();
  });

  it('shows on a user’s panel every organization with the role held in each', async () => {
    server(['assets:read', 'members:read', ...INSTALL]);
    renderApp('/admin/users?u=u-eve');
    const list = await screen.findByRole('list', { name: /organisations/i });
    const item = (slug: string) => within(list).getByRole('link', { name: slug }).closest('li') as HTMLElement;
    await within(list).findByRole('link', { name: 'acme' });
    expect(within(item('acme')).getByText('administrateur')).toBeInTheDocument();
    expect(within(item('proxmox')).getByText('auditeur (par groupe), Proxmox desk')).toBeInTheDocument();
    expect(within(item('system')).getByText('aucun rôle')).toBeInTheDocument();
  });
});
