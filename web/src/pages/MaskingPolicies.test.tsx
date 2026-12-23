// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const ts = '2026-11-29T10:00:00Z';
const support = { id: '0193a9b0-0000-7000-8000-00000000e011', org_id: ORG.id, name: 'support', description: '', status: 'active', created_at: ts, updated_at: ts };
const cards = {
  id: '0193a9b0-0000-7000-8000-00000000f201',
  org_id: ORG.id,
  name: 'Cartes',
  description: 'pour le support',
  status: 'active',
  priority: 10,
  columns: ['card_number', '*iban*'],
  method: 'partial',
  keep_start: 0,
  keep_end: 4,
  protocols: ['postgresql'],
  subjects: { users: [], groups: [support.id] },
  everyone: false,
  user_filter: [],
  targets: { nodes: [], assets: [], accounts: [] },
  asset_filter: [],
  account_names: [],
  mask_text: '******',
  version: 2,
  created_at: ts,
  updated_at: ts,
};
const emails = { ...cards, id: '0193a9b0-0000-7000-8000-00000000f202', name: 'E-mails', description: '', priority: 20, columns: ['email'], method: 'email', keep_end: 0, protocols: [], subjects: { users: [], groups: [] }, everyone: true, version: 1 };

function server(permissions: string[], policies: unknown[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', `${base}/masking-policies?limit=200`, () => ({ status: 200, body: { items: policies } })),
    on('GET', `${base}/members?limit=500`, () => ({ status: 200, body: { items: [] } })),
    on('GET', `${base}/groups?limit=500`, () => ({ status: 200, body: { items: [support] } })),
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

describe('masking policies', () => {
  it('lists policies with their columns, mask and scope', async () => {
    server(admin, [cards, emails]);
    renderApp('/admin/masking-policies');
    const first = (await screen.findByRole('button', { name: 'Cartes' })).closest('tr') as HTMLElement;
    expect(within(first).getByText('*iban*')).toBeInTheDocument();
    expect(within(first).getByText('partiel, 0 + 4 gardés')).toBeInTheDocument();
    expect(await within(first).findByText('@support')).toBeInTheDocument();
    expect(within(first).getByText('postgresql')).toBeInTheDocument();
    const second = screen.getByRole('button', { name: 'E-mails' }).closest('tr') as HTMLElement;
    expect(within(second).getByText('tout le monde')).toBeInTheDocument();
    expect(within(second).getByText('toutes les bases')).toBeInTheDocument();
    expect(screen.getByText('2 politiques actives')).toBeInTheDocument();
  });

  it('creates a policy with a preview of the mask', async () => {
    const calls = server(admin, [], [on('POST', `${base}/masking-policies`, (c) => ({ status: 201, body: { ...cards, ...(c.body as object) } }))]);
    renderApp('/admin/masking-policies');
    await userEvent.click(await screen.findByRole('button', { name: '+ nouvelle politique de masquage' }));
    const form = screen.getByRole('form', { name: 'nouvelle politique de masquage' });
    await userEvent.type(within(form).getByLabelText('nom'), 'Téléphones');
    await userEvent.type(within(form).getByLabelText('colonnes'), '*');
    expect(within(form).getByText(/masquerait toutes les colonnes/)).toBeInTheDocument();
    expect(within(form).getByRole('button', { name: 'créer ↵' })).toBeDisabled();
    await userEvent.clear(within(form).getByLabelText('colonnes'));
    await userEvent.type(within(form).getByLabelText('colonnes'), 'phone*, mobile');
    await userEvent.type(within(form).getByLabelText('aperçu'), '+41791234567');
    expect(within(form).getByText('********4567')).toBeInTheDocument();
    await userEvent.clear(within(form).getByLabelText('à la fin'));
    await userEvent.type(within(form).getByLabelText('à la fin'), '2');
    await userEvent.type(within(form).getByLabelText('au début'), '{backspace}3');
    expect(within(form).getByText('+41*******67')).toBeInTheDocument();
    await userEvent.click(within(form).getByLabelText('SQL Server'));
    await userEvent.click(within(form).getByRole('button', { name: 'créer ↵' }));
    await waitFor(() => {
      expect(screen.queryByRole('form', { name: 'nouvelle politique de masquage' })).not.toBeInTheDocument();
    });
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({
      name: 'Téléphones',
      description: '',
      priority: 100,
      status: 'active',
      columns: ['phone*', 'mobile'],
      method: 'partial',
      keep_start: 3,
      keep_end: 2,
      mask_text: '******',
      protocols: ['sqlserver'],
      subjects: { users: [], groups: [] },
      user_filter: [],
      targets: { nodes: [], assets: [], accounts: [] },
      asset_filter: [],
      account_names: [],
    });
  });

  it('is read only without policies:write', async () => {
    server(['assets:read', 'policies:read'], [cards]);
    renderApp('/admin/masking-policies');
    expect(await screen.findByText('Cartes')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ nouvelle politique de masquage' })).not.toBeInTheDocument();
  });
});
