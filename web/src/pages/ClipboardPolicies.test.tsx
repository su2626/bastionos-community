// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const ts = '2026-12-21T10:00:00Z';
const noPaste = {
  id: '0193a9b0-0000-7000-8000-00000000f301',
  org_id: ORG.id,
  name: 'Pas de collage en prod',
  description: '',
  status: 'active',
  priority: 10,
  subjects: { users: [], groups: [] },
  everyone: true,
  user_filter: [],
  targets: { nodes: [], assets: [], accounts: [] },
  asset_filter: [{ attr: 'node', op: 'equals', values: ['Production'] }],
  account_names: [],
  operations: ['paste'],
  action: 'deny',
  copy_max_chars: 0,
  paste_max_chars: 0,
  download_max_bytes: 0,
  upload_max_bytes: 0,
  version: 1,
  created_at: ts,
  updated_at: ts,
};

function server(permissions: string[], policies: unknown[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `${base}/clipboard-policies?limit=200`, () => ({ status: 200, body: { items: policies } })),
    on('GET', `${base}/members?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('GET', `${base}/groups?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('GET', `${base}/nodes?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('GET', `${base}/assets?limit=500`, () => ({ status: 200, body: { items: [] } })),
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

describe('clipboard policies', () => {
  it('lists the rules with their filter', async () => {
    server(admin, [noPaste]);
    renderApp('/admin/clipboard-policies');
    const row = (await screen.findByRole('button', { name: 'Pas de collage en prod' })).closest('tr') as HTMLElement;
    expect(within(row).getByText('refuser')).toBeInTheDocument();
    expect(within(row).getByText('dossier est Production')).toBeInTheDocument();
  });

  it('creates an allow with limits and a user filter', async () => {
    const calls = server(admin, [], [on('POST', `${base}/clipboard-policies`, (c) => ({ status: 201, body: { ...noPaste, ...(c.body as object) } }))]);
    const user = userEvent.setup();
    renderApp('/admin/clipboard-policies');
    await user.click(await screen.findByRole('button', { name: '+ nouvelle règle' }));
    const form = screen.getByRole('form', { name: 'nouvelle règle' });
    await user.type(within(form).getByLabelText('nom'), 'Textes courts');
    await user.type(within(form).getByLabelText('texte copié, au plus'), '500');
    await user.click(within(form).getByRole('checkbox', { name: 'utilisateurs choisis par attribut' }));
    expect(within(form).getByRole('button', { name: 'créer ↵' })).toBeDisabled();
    await user.click(within(form).getByRole('button', { name: '+ condition' }));
    await user.type(within(form).getByRole('textbox', { name: 'valeurs' }), 'support, dba');
    await user.click(within(form).getByRole('button', { name: 'créer ↵' }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'POST')).toHaveLength(1);
    });
    expect(calls.find((c) => c.method === 'POST')?.body).toMatchObject({
      name: 'Textes courts',
      operations: ['copy', 'paste'],
      action: 'allow',
      copy_max_chars: 500,
      paste_max_chars: 0,
      user_filter: [{ attr: 'group', op: 'equals', values: ['support', 'dba'] }],
      subjects: { users: [], groups: [] },
    });
  });
});
