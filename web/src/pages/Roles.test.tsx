// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const at = '2026-11-19T08:00:00Z';
const ASSIGNABLE = ['organization:update', 'members:read', 'members:write', 'groups:read', 'groups:write', 'roles:read', 'assets:read', 'assets:write', 'sessions:read', 'sessions:monitor', 'audit:read'];
const desk = { id: 'r-desk', org_id: ORG.id, name: 'Server desk', description: '', permissions: ['assets:read', 'assets:write'], bindings: 2, created_at: at, updated_at: at };

function server(permissions: string[]) {
  const items = [desk];
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `/orgs/${ORG.id}/roles`, () => ({
      status: 200,
      body: {
        items,
        assignable_permissions: ASSIGNABLE,
        built_in: [
          { role: 'org_admin', permissions: ['organization:read', 'roles:write', 'assets:write'], bindings: 2 },
          { role: 'org_auditor', permissions: ['organization:read', 'audit:read'], bindings: 0 },
          { role: 'org_operator', permissions: ['organization:read', 'assets:read', 'assets:write'], bindings: 0 },
          { role: 'org_access_manager', permissions: ['organization:read', 'groups:write'], bindings: 0 },
          { role: 'org_supervisor', permissions: ['organization:read', 'sessions:read', 'sessions:monitor'], bindings: 0 },
        ],
      },
    })),
    on('POST', `/orgs/${ORG.id}/roles`, (c) => {
      const r = { ...desk, id: 'r-new', bindings: 0, ...(c.body as object) };
      items.push(r);
      return { status: 201, body: r };
    }),
    on('PATCH', `/orgs/${ORG.id}/roles/r-desk`, (c) => ({ status: 200, body: { ...desk, ...(c.body as object) } })),
    on('GET', `/orgs/${ORG.id}/role-bindings`, () => ({
      status: 200,
      body: {
        items: [
          { id: 'b1', org_id: ORG.id, custom_role_id: 'r-desk', user_id: 'u-ana' },
          { id: 'b2', org_id: ORG.id, custom_role_id: 'r-desk', group_id: 'g-ops' },
        ],
      },
    })),
    on('GET', /^\/orgs\/[^/]+\/members\?/, () => ({ status: 200, body: { items: [{ id: 'u-ana', username: 'ana', display_name: 'Ana Duval', status: 'active', created_at: at, updated_at: at }] } })),
    on('GET', /^\/orgs\/[^/]+\/groups\?/, () => ({ status: 200, body: { items: [{ id: 'g-ops', org_id: ORG.id, name: 'ops', description: '', status: 'active', created_at: at, updated_at: at }] } })),
    on('GET', /.*/, () => ({ status: 200, body: { items: [] } })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('roles', () => {
  it('lists the built-in roles and the custom ones, and starts a role from a built-in one', async () => {
    server(['organization:read', 'roles:read', 'roles:write']);
    const u = userEvent.setup();
    renderApp('/admin/roles');
    expect(await screen.findByRole('heading', { name: 'Rôles' })).toBeInTheDocument();
    expect(await screen.findByRole('link', { name: 'Server desk' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'opérateur' })).toBeInTheDocument();
    // A built-in role counts who holds it, like a custom one.
    expect(within(screen.getByRole('link', { name: 'administrateur' }).closest('tr') as HTMLElement).getAllByRole('cell').at(-1)).toHaveTextContent('2');

    // A built-in role cannot be changed, only copied; what only the administrator holds is not carried over.
    await u.click(screen.getByRole('link', { name: 'administrateur' }));
    const panel = await screen.findByRole('region', { name: 'administrateur' });
    expect(within(panel).queryByRole('button', { name: 'modifier' })).not.toBeInTheDocument();
    await u.click(within(panel).getByRole('button', { name: /à partir de celui-ci/ }));
    const form = await screen.findByRole('form', { name: 'Nouveau rôle' });
    expect(within(form).getByLabelText('Nom')).toHaveValue('administrateur (copie)');
    expect(within(form).getByText(/1 droit\(s\) de ce rôle restent réservés/)).toBeInTheDocument();
    expect(within(form).getByRole('checkbox', { name: /créer et modifier les assets/ })).toBeChecked();
    expect(within(form).queryByRole('checkbox', { name: /donner et retirer les rôles/ })).not.toBeInTheDocument();
    await u.click(within(form).getByRole('button', { name: 'annuler' }));
  });

  it('creates a custom role by ticking rights, a change bringing its read', async () => {
    const calls = server(['organization:read', 'roles:read', 'roles:write']);
    const u = userEvent.setup();
    renderApp('/admin/roles?m=new');
    const form = await screen.findByRole('form', { name: 'Nouveau rôle' });
    await u.type(within(form).getByLabelText('Nom'), 'Live desk');
    await u.click(within(form).getByRole('checkbox', { name: /regarder une session en direct/ }));
    expect(within(form).getByRole('checkbox', { name: /voir les sessions/ })).toBeChecked();
    // Taking away the read takes away what needs it.
    await u.click(within(form).getByRole('checkbox', { name: /voir les sessions/ }));
    expect(within(form).getByRole('checkbox', { name: /regarder une session en direct/ })).not.toBeChecked();
    expect(within(form).getByRole('button', { name: /créer/ })).toBeDisabled();
    await u.click(within(form).getByRole('checkbox', { name: /regarder une session en direct/ }));
    await u.click(within(form).getByRole('checkbox', { name: /lire le journal/ }));
    await u.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.method === 'POST' &&
            c.path === `/orgs/${ORG.id}/roles` &&
            JSON.stringify(c.body) === JSON.stringify({ name: 'Live desk', permissions: ['sessions:read', 'sessions:monitor', 'audit:read'] }),
        ),
      ).toBe(true);
    });
    expect(await screen.findByRole('region', { name: 'Live desk' })).toBeInTheDocument();
  });

  it('edits a custom role and says the change applies at once', async () => {
    const calls = server(['organization:read', 'roles:read', 'roles:write']);
    const u = userEvent.setup();
    renderApp('/admin/roles?r=custom:r-desk');
    const panel = await screen.findByRole('region', { name: 'Server desk' });
    await u.click(within(panel).getByRole('button', { name: 'modifier' }));
    const form = await screen.findByRole('form', { name: 'Modifier le rôle' });
    expect(within(form).getByText(/s’appliquent tout de suite/)).toBeInTheDocument();
    await u.click(within(form).getByRole('checkbox', { name: /voir les groupes/ }));
    await u.click(within(form).getByRole('button', { name: /enregistrer/ }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'PATCH' && JSON.stringify((c.body as { permissions: string[] }).permissions) === JSON.stringify(['groups:read', 'assets:read', 'assets:write']))).toBe(true);
    });
  });

  it('is read only without roles:write', async () => {
    server(['organization:read', 'roles:read']);
    const u = userEvent.setup();
    renderApp('/admin/roles');
    await u.click(await screen.findByRole('link', { name: 'Server desk' }));
    const panel = await screen.findByRole('region', { name: 'Server desk' });
    expect(within(panel).getByTitle(/créer et modifier les assets/)).toHaveTextContent('●');
    expect(within(panel).queryByRole('button', { name: 'modifier' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ Nouveau rôle' })).not.toBeInTheDocument();
  });

  it('names who holds a role, members and groups', async () => {
    server(['organization:read', 'roles:read']);
    const u = userEvent.setup();
    renderApp('/admin/roles');
    await u.click(await screen.findByRole('link', { name: 'Server desk' }));
    const panel = await screen.findByRole('region', { name: 'Server desk' });
    expect(await within(panel).findByRole('link', { name: 'ana' })).toHaveAttribute('href', '/admin/users?u=u-ana');
    expect(within(panel).getByRole('link', { name: '@ops' })).toHaveAttribute('href', '/admin/groups?g=g-ops');
  });

  it('compares the roles side by side', async () => {
    server(['organization:read', 'roles:read']);
    const u = userEvent.setup();
    renderApp('/admin/roles');
    await u.click(await screen.findByRole('button', { name: 'Comparer les rôles' }));
    const grid = await screen.findByRole('table', { name: 'Comparer les rôles' });
    const row = within(grid).getByText('Sessions').closest('tr');
    if (!row) throw new Error('no sessions line');
    // Supervisor: sees the sessions and watches them (one action).
    expect(row).toHaveTextContent('○+1');
  });
});
