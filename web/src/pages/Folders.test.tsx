// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { createEvent, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-12-31T08:00:00Z';
const NONE = '00000000-0000-0000-0000-000000000000';

interface Folder { id: string; name: string; parent_id?: string }

/** Three assets, two of them filed nowhere, and the folders prod/web and lab. */
function server({ write = true, refuse = '' }: { write?: boolean; refuse?: string } = {}) {
  const folders: Folder[] = [{ id: 'n-prod', name: 'prod' }, { id: 'n-web', name: 'web', parent_id: 'n-prod' }, { id: 'n-lab', name: 'lab' }];
  const where = new Map<string, string | undefined>([['web-01', 'n-web'], ['db-01', undefined], ['db-02', undefined]]);
  const asset = (name: string) => ({
    id: `a-${name}`, org_id: ORG.id, name, address: `${name}.lan`, platform: 'linux', description: '', status: 'active',
    ...(where.get(name) ? { node_id: where.get(name) } : {}),
    protocols: [{ name: 'ssh', port: 22 }], tags: [], active_accounts: 1, created_at: at, updated_at: at,
  });
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: ['assets:read', ...(write ? ['assets:write'] : [])] } })),
    on('GET', '/platforms', () => ({ status: 200, body: { items: [{ id: 'linux', display_name: 'Linux', category: 'host', protocols: [{ name: 'ssh', port: 22 }], default_protocols: ['ssh'] }] } })),
    on('GET', `${base}/nodes?limit=500`, () => ({
      status: 200,
      body: { items: folders.map((f) => ({ ...f, org_id: ORG.id, assets: [...where.values()].filter((n) => n === f.id).length, created_at: at, updated_at: at })) },
    })),
    on('POST', `${base}/nodes`, (c) => {
      const f = { id: `n-${String(folders.length)}`, ...(c.body as { name: string; parent_id?: string }) };
      folders.push(f);
      return { status: 201, body: { ...f, org_id: ORG.id, created_at: at, updated_at: at } };
    }),
    on('PATCH', /\/nodes\//, () => ({ status: 200, body: {} })),
    on('GET', `${base}/inventory/summary`, () => ({ status: 200, body: { assets_active: 3, assets_disabled: 0, assets_without_account: 0, accounts_active: 0, accounts_privileged: 0, nodes: 3 } })),
    on('GET', /\/asset-tags/, () => ({ status: 200, body: { items: [] } })),
    on('GET', /\/my-targets/, () => ({ status: 200, body: { truncated: false, nodes: [], assets: [] } })),
    on('GET', /\/assets\?/, (c) => {
      const n = new URLSearchParams(c.path.split('?')[1]).get('node_id');
      return { status: 200, body: { items: [...where.keys()].filter((k) => !n || (where.get(k) ?? NONE) === n).map(asset) } };
    }),
    on('PATCH', /\/assets\/a-/, (c) => {
      const name = c.path.split('/a-')[1] ?? '';
      if (name === refuse) return { status: 404, body: { code: 'NOT_FOUND', title: 'Not found' } };
      const to = (c.body as { node_id: string }).node_id;
      where.set(name, to === NONE ? undefined : to);
      return { status: 200, body: asset(name) };
    }),
  ]);
}

const moves = (calls: ReturnType<typeof server>) => calls.filter((c) => c.method === 'PATCH').map((c) => [c.path.split('/').pop(), c.body]);

/** Drags one element onto another; the row under the pointer is what takes the drop. */
function drag(from: HTMLElement, to: HTMLElement): boolean {
  const dataTransfer = { setData: () => undefined, effectAllowed: '', dropEffect: '' };
  fireEvent.dragStart(from, { dataTransfer });
  const over = createEvent.dragOver(to, { dataTransfer });
  fireEvent(to, over);
  fireEvent.drop(to, { dataTransfer });
  fireEvent.dragEnd(from, { dataTransfer });
  return over.defaultPrevented;
}

const open = async () => {
  renderApp('/admin/assets');
  await screen.findByText('db-02');
  return screen.findByRole('navigation', { name: 'dossiers' });
};
const around = (el: HTMLElement, sel: string): HTMLElement => {
  const up = el.closest<HTMLElement>(sel);
  if (!up) throw new Error(`no ${sel} around`);
  return up;
};
const rowOf = (name: string) => around(screen.getByRole('link', { name }), 'tr');
const folder = (tree: HTMLElement, name: string) => within(tree).getByRole('button', { name });

beforeEach(() => { localStorage.setItem('bastionos.lang', 'fr'); });
afterEach(() => { localStorage.clear(); });

describe('filing assets in folders', () => {
  it('counts what each folder holds and shows the assets filed nowhere', async () => {
    const calls = server();
    const tree = await open();
    await within(tree).findByRole('button', { name: 'web' });
    expect(folder(tree, 'prod').closest('.tree-row')).toHaveTextContent('prod1');
    expect(folder(tree, 'lab').closest('.tree-row')).toHaveTextContent('lab0');
    expect(folder(tree, 'Sans dossier').closest('.tree-row')).toHaveTextContent('Sans dossier2');
    await userEvent.click(folder(tree, 'Sans dossier'));
    await waitFor(() => { expect(screen.queryByText('web-01')).not.toBeInTheDocument(); });
    expect(calls.some((c) => c.path.includes(`node_id=${NONE}`))).toBe(true);
  });

  it('files the asset dropped on a folder, and undoes it', async () => {
    const calls = server();
    const tree = await open();
    drag(rowOf('db-01'), folder(tree, 'lab'));
    expect(await screen.findByText('1 asset(s) rangé(s) dans lab')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'annuler' }));
    await waitFor(() => { expect(moves(calls)).toEqual([['a-db-01', { node_id: 'n-lab' }], ['a-db-01', { node_id: NONE }]]); });
  });

  it('drags every ticked asset together, and refuses the folder they are in', async () => {
    const calls = server();
    const u = userEvent.setup();
    const tree = await open();
    expect(drag(rowOf('web-01'), folder(tree, 'web'))).toBe(false);
    await u.click(screen.getByRole('checkbox', { name: 'cocher db-01' }));
    await u.click(screen.getByRole('checkbox', { name: 'cocher db-02' }));
    drag(rowOf('db-02'), folder(tree, 'web'));
    await screen.findByText('2 asset(s) rangé(s) dans prod / web');
    expect(moves(calls)).toEqual([['a-db-01', { node_id: 'n-web' }], ['a-db-02', { node_id: 'n-web' }]]);
  });

  it('files the ticked assets in a folder created on the way', async () => {
    const calls = server();
    const u = userEvent.setup();
    await open();
    await u.click(screen.getByRole('checkbox', { name: 'cocher db-01' }));
    await u.click(screen.getByRole('button', { name: 'ranger dans un dossier' }));
    await u.type(screen.getByRole('textbox', { name: 'chercher un dossier' }), 'Bases{Enter}');
    await screen.findByText('1 asset(s) rangé(s) dans Bases');
    expect(moves(calls)).toEqual([['a-db-01', { node_id: 'n-3' }]]);
  });

  it('keeps ticked the assets that could not be moved', async () => {
    server({ refuse: 'db-02' });
    const u = userEvent.setup();
    const tree = await open();
    await u.click(screen.getByRole('checkbox', { name: 'cocher db-01' }));
    await u.click(screen.getByRole('checkbox', { name: 'cocher db-02' }));
    drag(rowOf('db-01'), folder(tree, 'lab'));
    expect(await screen.findByText('1 asset(s) rangé(s) dans lab · 1 asset(s) non déplacé(s)')).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'cocher db-01' })).not.toBeChecked();
    expect(screen.getByRole('checkbox', { name: 'cocher db-02' })).toBeChecked();
  });

  it('moves a folder by a drop, never into itself', async () => {
    const calls = server();
    const tree = await open();
    expect(drag(around(folder(tree, 'prod'), '.tree-row'), folder(tree, 'web'))).toBe(false);
    drag(around(folder(tree, 'web'), '.tree-row'), folder(tree, 'lab'));
    await waitFor(() => { expect(moves(calls)).toEqual([['n-web', { parent_id: 'n-lab' }]]); });
  });

  it('only shows the folders to who cannot change the assets', async () => {
    server({ write: false });
    const tree = await open();
    expect(within(tree).queryByRole('button', { name: 'nouveau dossier' })).not.toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: 'cocher db-01' })).not.toBeInTheDocument();
    expect(rowOf('db-01')).toHaveAttribute('draggable', 'false');
  });
});
