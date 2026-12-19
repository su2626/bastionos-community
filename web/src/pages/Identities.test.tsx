// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { choose } from '../test/combo';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-18T08:00:00Z';
const user = (id: string, username: string, display_name: string) => ({ id, username, display_name, status: 'active', created_at: at, updated_at: at });
const bob = user('u-bob', 'bob', 'Bob Durand');
const eve = user('u-eve', 'eve', 'Eve Martin');
const ops = { id: 'g-ops', org_id: ORG.id, name: 'Exploitation', description: 'équipe de nuit', status: 'active', created_at: at, updated_at: at };

function server(permissions: string[], theme: 'amber' | 'classic' = 'amber', refuseRoles = false) {
  const members: Record<string, { user_id: string; source: string; created_at: string }[]> = { 'g-ops': [{ user_id: 'u-bob', source: 'manual', created_at: at }] };
  const groups = [ops];
  const people: { id: string; external?: boolean }[] = [{ ...bob }, { ...eve }];
  const bindings: { id: string; org_id: string; role: string; user_id?: string; group_id?: string }[] = [
    { id: 'b-ops', org_id: ORG.id, role: 'org_auditor', group_id: 'g-ops' },
  ];
  return fakeServer([
    on('GET', `${base}/role-bindings`, () => ({ status: 200, body: { items: bindings } })),
    on('POST', `${base}/role-bindings`, (c) => {
      if (refuseRoles) return { status: 403, body: { type: 'about:blank', status: 403, code: 'FORBIDDEN', title: 'Forbidden' } };
      const b = { id: `b-${String(bindings.length)}`, org_id: ORG.id, ...(c.body as object) } as (typeof bindings)[number];
      bindings.push(b);
      return { status: 201, body: b };
    }),
    on('DELETE', /\/role-bindings\/b-[a-z0-9]+$/, (c) => {
      const id = c.path.split('/').pop();
      const i = bindings.findIndex((b) => b.id === id);
      if (i >= 0) bindings.splice(i, 1);
      return { status: 204 };
    }),
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: theme, terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `${base}/members?limit=500`, () => ({ status: 200, body: { items: people } })),
    on('PUT', /\/members\/u-[a-z]+\/external$/, (c) => {
      const id = c.path.split('/')[4];
      if (id === 'u-eve') return { status: 409, body: { type: 'about:blank', status: 409, code: 'MEMBER_HOLDS_ROLE', title: 'The member holds a role' } };
      const m = people.find((x) => x.id === id);
      if (m) m.external = (c.body as { external: boolean }).external;
      return { status: 200, body: m };
    }),
    on('GET', `${base}/groups?limit=500`, () => ({ status: 200, body: { items: groups } })),
    on('GET', /\/access-policies\?/, () => ({ status: 200, body: { items: [{ id: 'p-web', name: 'web-prod', effect: 'allow' }, { id: 'p-night', name: 'pas-la-nuit', effect: 'deny' }] } })),
    on('GET', /\/members\/u-bob\/access\?/, () => ({
      status: 200,
      body: {
        items: [{ id: 'a-web', name: 'web-01', address: '10.0.0.1', platform: 'linux', tags: [], access: [
          { protocol: 'ssh', port: 22, accounts: [{ id: 'c-root', username: 'root', credential_type: 'password', privileged: true, actions: ['connect', 'download'], policy_ids: ['p-night', 'p-web'] }] },
        ] }],
        total: 1, platforms: { linux: 1 }, nodes: [], truncated: false, ssh_gateway: { port: 22 },
      },
    })),
    on('GET', /\/groups\/g-[a-z]+\/members$/, (c) => ({ status: 200, body: { items: members[c.path.split('/')[4] ?? ''] ?? [] } })),
    on('PUT', /\/groups\/g-ops\/members\/u-[a-z]+$/, (c) => {
      members['g-ops']?.push({ user_id: c.path.split('/').pop() ?? '', source: 'manual', created_at: at });
      return { status: 204 };
    }),
    on('PATCH', '/me/preferences', (c) => ({ status: 200, body: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', ...(c.body as object) } })),
    on('POST', `${base}/members`, () => ({ status: 201, body: user('u-dan', 'dan', 'Dan') })),
    on('PUT', /\/members\/u-[a-z]+\/password$/, (c) =>
      (c.body as { password: string }).password.length < 12
        ? { status: 400, body: { type: 'about:blank', status: 400, code: 'PASSWORD_REJECTED', title: 'Password rejected', detail: 'The password must have at least 12 characters.' } }
        : { status: 204 },
    ),
    on('POST', `${base}/groups`, () => {
      const g = { ...ops, id: 'g-dba', name: 'DBA', description: '' };
      groups.push(g);
      return { status: 201, body: g };
    }),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('users and groups', () => {
  it('lists users with their groups, creates one with a password and sets another password', async () => {
    const calls = server(['assets:read', 'members:read', 'members:write', 'groups:read', 'groups:write']);
    const u = userEvent.setup();
    renderApp('/admin/users');
    expect(await screen.findByRole('heading', { name: 'Utilisateurs' })).toBeInTheDocument();
    const row = (await screen.findByRole('link', { name: 'bob' })).closest('tr') as HTMLElement;
    expect(await within(row).findByText('Exploitation')).toBeInTheDocument();

    await u.click(screen.getByRole('button', { name: '+ Nouvel utilisateur' }));
    await u.type(screen.getByLabelText('Identifiant'), 'dan');
    await u.type(screen.getByLabelText('Mot de passe'), 'a long enough secret');
    await u.click(screen.getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'PUT' && c.path === `${base}/members/u-dan/password`)).toBe(true);
    });
    expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/members`)?.body).toEqual({ username: 'dan', display_name: 'dan' });

    // Eve's panel: a short password is refused with the reason, then she joins a group.
    await u.click(screen.getByRole('link', { name: 'eve' }));
    const panel = await screen.findByRole('region', { name: 'eve' });
    await u.type(within(panel).getByLabelText('Nouveau mot de passe'), 'short');
    await u.click(within(panel).getByRole('button', { name: 'Définir le mot de passe' }));
    expect(await within(panel).findByText(/Mot de passe refusé : The password must have at least 12 characters/)).toBeInTheDocument();
    await choose(u, within(panel).getByRole('combobox', { name: 'ajouter à un groupe' }), 'Exploi', 'Exploitation');
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'PUT' && c.path === `${base}/groups/g-ops/members/u-eve`)).toBe(true);
    });

    // The layout switch of the status bar moves to the classic layout.
    await u.click(screen.getByRole('button', { name: 'habillage classique' }));
    expect(await screen.findByRole('button', { name: 'Habillage console' })).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'PATCH' && c.path === '/me/preferences')?.body).toEqual({ ui_theme: 'classic' });
  });

  it('creates a group and adds a member, in the classic layout', async () => {
    const calls = server(['assets:read', 'members:read', 'groups:read', 'groups:write'], 'classic');
    const u = userEvent.setup();
    renderApp('/admin/groups');
    expect(await screen.findByRole('heading', { name: 'Groupes' })).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'fil d’Ariane' })).toHaveTextContent('Identités');
    await u.click(screen.getByRole('button', { name: '+ Nouveau groupe' }));
    await u.type(screen.getByLabelText('Nom'), 'DBA');
    await u.click(screen.getByRole('button', { name: /créer/ }));
    const panel = await screen.findByRole('region', { name: 'DBA' });
    expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/groups`)?.body).toEqual({ name: 'DBA' });
    expect(within(panel).getByText('Aucun membre pour l’instant.')).toBeInTheDocument();

    await u.click(screen.getByRole('link', { name: 'Exploitation' }));
    const ops = await screen.findByRole('region', { name: 'Exploitation' });
    expect(within(ops).getByText('bob')).toBeInTheDocument();
    await choose(u, within(ops).getByRole('combobox', { name: 'Ajouter' }), 'eve', /^eve/);
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'PUT' && c.path === `${base}/groups/g-ops/members/u-eve`)).toBe(true);
    });
  });

  it('lets an installation administrator give a role, and keeps a refused role on screen', async () => {
    const calls = server(['assets:read', 'members:read', 'members:write', 'groups:read', 'installation:organizations:read', 'installation:organizations:write'], 'amber', true);
    const u = userEvent.setup();
    renderApp('/admin/users');
    await u.click(await screen.findByRole('button', { name: '+ Nouvel utilisateur' }));
    await u.type(screen.getByLabelText('Identifiant'), 'dan');
    await u.click(within(screen.getByRole('radiogroup', { name: 'Rôle' })).getByRole('radio', { name: /administrateur/ }));
    await u.click(screen.getByRole('button', { name: /créer/ }));
    expect(await screen.findByText(/le rôle a été refusé/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === 'POST' && c.path === `${base}/role-bindings`)).toBe(true);
    expect(screen.queryByRole('button', { name: /créer/ })).not.toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'ouvrir l’utilisateur' }));
    expect(screen.queryByText(/le rôle a été refusé/)).not.toBeInTheDocument();
  });

  it('gives a role when creating a user, shows roles from groups and changes them', async () => {
    const calls = server(['assets:read', 'members:read', 'members:write', 'groups:read', 'groups:write', 'roles:read', 'roles:write']);
    const u = userEvent.setup();
    renderApp('/admin/users');
    // Bob is an auditor through his group; Eve has no role.
    const bobRow = (await screen.findByRole('link', { name: 'bob' })).closest('tr') as HTMLElement;
    expect(await within(bobRow).findByText('auditeur')).toBeInTheDocument();
    expect(within(screen.getByRole('link', { name: 'eve' }).closest('tr') as HTMLElement).getByText('—')).toBeInTheDocument();

    await u.click(screen.getByRole('button', { name: '+ Nouvel utilisateur' }));
    const roles = screen.getByRole('radiogroup', { name: 'Rôle' });
    expect(within(roles).getByRole('radio', { name: /aucun rôle/ })).toBeChecked();
    await u.type(screen.getByLabelText('Identifiant'), 'dan');
    await u.click(within(roles).getByRole('radio', { name: /administrateur/ }));
    await u.click(screen.getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/role-bindings`)?.body).toEqual({ role: 'org_admin', user_id: 'u-dan' });
    });

    await u.click(screen.getByRole('link', { name: 'bob' }));
    const panel = await screen.findByRole('region', { name: 'bob' });
    const held = within(panel).getByRole('group', { name: 'Rôles d’administration' });
    expect(within(held).getByText('par le groupe Exploitation')).toBeInTheDocument();
    const auditor = within(held).getByRole('checkbox', { name: /auditeur/ });
    expect(auditor).not.toBeChecked();
    await u.click(auditor);
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'POST' && c.path === `${base}/role-bindings`).map((c) => c.body)).toContainEqual({ role: 'org_auditor', user_id: 'u-bob' });
    });
    await waitFor(() => {
      expect(within(held).getByRole('checkbox', { name: /auditeur/ })).toBeChecked();
    });
    await u.click(within(held).getByRole('checkbox', { name: /auditeur/ }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'DELETE' && c.path.startsWith(`${base}/role-bindings/`))).toBe(true);
    });
  });

  it('shows the roles of a group, and none of the role controls without roles:read', async () => {
    server(['assets:read', 'members:read', 'members:write', 'groups:read', 'roles:read'], 'classic');
    renderApp('/admin/groups?g=g-ops');
    const panel = await screen.findByRole('region', { name: 'Exploitation' });
    const held = await within(panel).findByRole('group', { name: 'Rôles d’administration' });
    // Read only: the role held shows, disabled; the others are not offered.
    expect(within(held).getByRole('checkbox', { name: /auditeur/ })).toBeDisabled();
    expect(within(held).queryByRole('checkbox', { name: /administrateur/ })).not.toBeInTheDocument();
  });

  it('marks a member external: no role offered, and says why a marking is refused', async () => {
    const calls = server(['assets:read', 'members:read', 'members:write', 'groups:read', 'roles:read', 'roles:write']);
    const u = userEvent.setup();
    renderApp('/admin/users?u=u-bob');
    const panel = await screen.findByRole('region', { name: 'bob' });
    expect(within(panel).getByText('interne')).toBeInTheDocument();
    await u.click(within(panel).getByRole('checkbox', { name: /Membre externe/ }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PUT' && c.path === `${base}/members/u-bob/external`)?.body).toEqual({ external: true });
    });
    const held = await within(panel).findByRole('group', { name: 'Rôles d’administration' });
    expect(await within(held).findByText(/Membre externe : aucun rôle/)).toBeInTheDocument();
    expect(within(held).queryByRole('checkbox')).not.toBeInTheDocument();
    const bobRow = screen.getByRole('link', { name: 'bob' }).closest('tr') as HTMLElement;
    expect(within(bobRow).getByText('externe')).toBeInTheDocument();

    await u.click(screen.getByRole('link', { name: 'eve' }));
    const evePanel = await screen.findByRole('region', { name: 'eve' });
    await u.click(within(evePanel).getByRole('checkbox', { name: /Membre externe/ }));
    expect(await within(evePanel).findByRole('alert')).toHaveTextContent('Ce membre a un rôle');
  });

  it('offers no role at creation without roles:write', async () => {
    server(['assets:read', 'members:read', 'members:write']);
    const u = userEvent.setup();
    renderApp('/admin/users');
    await u.click(await screen.findByRole('button', { name: '+ Nouvel utilisateur' }));
    expect(screen.queryByRole('radiogroup', { name: 'Rôle' })).not.toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Rôle' })).not.toBeInTheDocument();
  });

  it('shows what a member may open, and by which rules', async () => {
    server(['assets:read', 'members:read', 'policies:read']);
    const u = userEvent.setup();
    renderApp('/admin/users');
    await u.click(await screen.findByRole('link', { name: 'bob' }));
    const panel = await screen.findByRole('region', { name: 'bob' });
    expect(within(panel).getByText('Accès effectifs')).toBeInTheDocument();
    const row = (await within(panel).findByRole('link', { name: 'web-01' })).closest('li') as HTMLElement;
    expect(within(row).getByText('ssh')).toBeInTheDocument();
    expect(within(row).getByText('privilégié')).toBeInTheDocument();
    expect(within(row).getByText('session · ↓ fichiers')).toHaveAttribute('title', 'shell et commandes, réception de fichiers');
    expect(await within(row).findByRole('link', { name: 'web-prod' })).toHaveAttribute('href', '/admin/policies/p-web');
    expect(within(row).getByRole('link', { name: 'pas-la-nuit' })).toHaveClass('bad');
  });

  it('hides effective access without policies:read', async () => {
    server(['assets:read', 'members:read']);
    const u = userEvent.setup();
    renderApp('/admin/users');
    await u.click(await screen.findByRole('link', { name: 'bob' }));
    const panel = await screen.findByRole('region', { name: 'bob' });
    expect(within(panel).queryByText('Accès effectifs')).not.toBeInTheDocument();
  });
});
