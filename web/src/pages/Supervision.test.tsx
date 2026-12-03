// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const at = '2026-11-20T08:00:00Z';
const SAM = '0193a9b0-0000-7000-8000-0000000000a1';
const OPS = '0193a9b0-0000-7000-8000-0000000000b1';
const user = (id: string, username: string) => ({ id, username, display_name: username, status: 'active', created_at: at, updated_at: at });
const link = { id: 'l-1', org_id: ORG.id, created_at: at, supervisor: { kind: 'user', id: SAM, name: 'sam' }, target: { kind: 'group', id: OPS, name: 'Ops' } };

function server(permissions: string[], scope: { all: boolean; total: number } = { all: false, total: 3 }) {
  const links = [link];
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', /\/supervision-links\?/, (c) => ({ status: 200, body: { items: c.path.includes('q=zzz') ? [] : links } })),
    on('POST', `/orgs/${ORG.id}/supervision-links`, () => ({ status: 201, body: link })),
    on('DELETE', `/orgs/${ORG.id}/supervision-links/l-1`, () => {
      links.length = 0;
      return { status: 204 };
    }),
    on('GET', /\/supervision-scope\?/, () => ({
      status: 200,
      body: { ...scope, items: [{ id: SAM, username: 'sam', display_name: 'Sam', status: 'active' }, { id: 'u-bob', username: 'bob', display_name: 'Bob', status: 'active' }] },
    })),
    // The pickers search on the server.
    on('GET', /\/members\?.*q=sa/, () => ({ status: 200, body: { items: [user(SAM, 'sam')] } })),
    on('GET', /\/groups\?.*q=op/, () => ({ status: 200, body: { items: [{ id: OPS, org_id: ORG.id, name: 'Ops', description: '', status: 'active', created_at: at, updated_at: at }] } })),
    on('GET', /.*/, () => ({ status: 200, body: { items: [] } })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('supervision', () => {
  it('lists who oversees whom, filters on the server and shows what a supervisor sees', async () => {
    const calls = server(['organization:read', 'roles:read']);
    const u = userEvent.setup();
    renderApp('/admin/supervision');
    expect(await screen.findByRole('heading', { name: 'Supervision' })).toBeInTheDocument();
    const row = (await screen.findByRole('link', { name: 'sam' })).closest('tr') as HTMLElement;
    expect(within(row).getByText('Ops')).toBeInTheDocument();
    // Read only: nothing to attach or detach.
    expect(screen.queryByRole('button', { name: /rattacher/ })).not.toBeInTheDocument();
    expect(within(row).queryByRole('button', { name: 'détacher' })).not.toBeInTheDocument();

    await u.click(screen.getByRole('link', { name: 'sam' }));
    const panel = await screen.findByRole('region', { name: 'ce que voit sam' });
    expect(await within(panel).findByText(/2 personne\(s\) supervisée\(s\)/)).toBeInTheDocument();
    expect(within(panel).getByText('bob')).toBeInTheDocument();
    expect(calls.some((c) => c.path.includes(`/supervision-scope?`) && c.path.includes(`user_id=${SAM}`))).toBe(true);

    await u.type(screen.getByRole('textbox', { name: /filtrer par nom/ }), 'zzz');
    expect(await screen.findByText('Aucun rattachement ne correspond.')).toBeInTheDocument();
  });

  it('attaches a group to a supervisor found by search, and detaches', async () => {
    const calls = server(['organization:read', 'roles:read', 'roles:write']);
    const u = userEvent.setup();
    renderApp('/admin/supervision');
    await u.click(await screen.findByRole('button', { name: /\+ rattacher/ }));
    const form = await screen.findByRole('form', { name: 'rattacher' });
    const submit = within(form).getByRole('button', { name: /rattacher ↵/ });
    expect(submit).toBeDisabled();
    await u.type(within(form).getByRole('combobox', { name: 'superviseur' }), 'sa');
    await u.click(await within(form).findByRole('option', { name: 'sam' }));
    await u.type(within(form).getByRole('combobox', { name: 'supervise' }), 'op');
    await u.click(await within(form).findByRole('option', { name: 'Ops' }));
    await u.click(submit);
    await waitFor(() => {
      expect(
        calls.some(
          (c) => c.method === 'POST' && c.path === `/orgs/${ORG.id}/supervision-links` && JSON.stringify(c.body) === JSON.stringify({ supervisor_user_id: SAM, group_id: OPS }),
        ),
      ).toBe(true);
    });

    // The whole organization needs no target.
    await u.click(within(form).getByRole('button', { name: 'toute l’organisation' }));
    await u.click(submit);
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'POST' && JSON.stringify(c.body) === JSON.stringify({ supervisor_user_id: SAM, whole_org: true }))).toBe(true);
    });

    const row = (await screen.findByRole('link', { name: 'sam' })).closest('tr') as HTMLElement;
    await u.click(within(row).getByRole('button', { name: 'détacher' }));
    await u.click(within(row).getByRole('button', { name: 'confirmer' }));
    expect(await screen.findByText(/Aucun rattachement : les superviseurs/)).toBeInTheDocument();
  });

  it('tells a supervisor that the sessions listed are those of the people they oversee', async () => {
    server(['organization:read', 'sessions:read']);
    renderApp('/admin/sessions');
    expect(await screen.findByText('Vous voyez vos sessions et celles des 2 personne(s) que vous supervisez.')).toBeInTheDocument();
  });

  it('says nothing to who sees the whole organization', async () => {
    server(['organization:read', 'sessions:read'], { all: true, total: 40 });
    renderApp('/admin/sessions');
    expect(await screen.findByRole('heading', { name: /essions/ })).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.queryByText(/que vous supervisez/)).not.toBeInTheDocument();
    });
  });
});
