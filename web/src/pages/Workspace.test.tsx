// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;

const account = (id: string, username: string, actions: string[]) => ({ id, username, credential_type: 'password', privileged: false, actions });
const web = {
  id: 'a-web',
  name: 'web-01',
  address: '10.0.0.11',
  platform: 'linux',
  node_id: 'n-web',
  tags: [],
  access: [{ protocol: 'ssh', port: 22, accounts: [account('c-deploy', 'deploy', ['download']), account('c-root', 'root', ['connect', 'upload'])] }],
};
const win = {
  id: 'a-win',
  name: 'srv-win-rdp',
  address: '10.20.30.123',
  platform: 'windows',
  tags: [],
  access: [{ protocol: 'rdp', port: 3389, accounts: [account('c-su', 'SuTecost', ['connect'])] }],
};
const pg = {
  id: 'a-pg',
  name: 'pg-01',
  address: '10.0.1.5',
  platform: 'postgresql',
  node_id: 'n-db',
  tags: [],
  access: [{ protocol: 'postgresql', port: 5432, accounts: [account('c-pg', 'postgres', ['connect'])] }],
};
const nodes = [
  { id: 'n-prod', name: 'production' },
  { id: 'n-web', parent_id: 'n-prod', name: 'web' },
  { id: 'n-db', parent_id: 'n-prod', name: 'bases' },
];
const page = (items: object[]) => ({
  items,
  total: items.length,
  platforms: { linux: 1, windows: 1, postgresql: 1 },
  nodes,
  truncated: false,
  ssh_gateway: { port: 2222 },
});

function server(uiTheme: 'amber' | 'paper' = 'amber') {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: uiTheme, terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    on('GET', new RegExp(`^${base}/my-access`), (c) => {
      const q = new URL(c.path, 'http://x').searchParams;
      let items = [pg, win, web];
      const platforms = q.getAll('platform');
      if (platforms.length) items = items.filter((a) => platforms.includes(a.platform));
      const text = q.get('q');
      if (text) items = items.filter((a) => a.name.includes(text));
      return { status: 200, body: page(items) };
    }),
    on('POST', `${base}/database-tokens`, () => ({
      status: 201,
      body: {
        id: 'tk',
        account_id: 'c-pg',
        asset_name: 'pg-01',
        account_username: 'postgres',
        protocol: 'postgresql',
        port: 15432,
        user_name: 'alice#postgres@pg-01',
        gateway: { port: 15432 },
        token: 'secret-once',
        created_at: '2026-11-23T10:00:00Z',
        expires_at: '2026-11-23T18:00:00Z',
      },
    })),
    on('POST', `${base}/terminal-tickets`, () => ({
      status: 201,
      body: {
        ticket: 'T'.repeat(64),
        mode: 'rdp',
        account_id: 'c-su',
        asset_name: 'srv-win-rdp',
        account_username: 'SuTecost',
        expires_at: '2026-11-23T10:05:00Z',
        rdp_gateway: { host: 'bastion.example', port: 13389 },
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

const row = (name: string) => screen.getByText(name, { selector: 'b' }).closest('li') as HTMLElement;

describe('workspace', () => {
  it('lists every access, whatever the protocol, with its kind and the ways to open it', async () => {
    server();
    renderApp('/');
    expect(await screen.findByRole('heading', { name: 'Mes accès' })).toBeInTheDocument();
    await screen.findByText('srv-win-rdp', { selector: 'b' });
    // A desktop by RDP is listed, with its icon and a button that opens it in a tab of the terminal space.
    const desk = row('srv-win-rdp');
    expect(within(desk).getByRole('img', { name: 'Windows' })).toBeInTheDocument();
    expect(within(desk).getByRole('link', { name: 'Bureau RDP sur srv-win-rdp avec SuTecost' })).toHaveAttribute(
      'href',
      '/terminal?asset=a-win&account=c-su&mode=rdp',
    );
    // A database: the workbench and a native client.
    const db = row('pg-01');
    expect(within(db).getByRole('img', { name: 'PostgreSQL' })).toBeInTheDocument();
    expect(within(db).getByRole('link', { name: /^Atelier SQL/ })).toHaveAttribute('href', '/terminal?asset=a-pg&account=c-pg&mode=sql');
    expect(within(db).getByRole('button', { name: /^Client natif/ })).toBeInTheDocument();
    expect(within(screen.getByRole('region', { name: 'production / bases' })).getByText('pg-01')).toBeInTheDocument();
    // A Linux host: the account that opens a shell comes first; files only for deploy.
    const host = row('web-01');
    const account = within(host).getByRole('combobox');
    expect(account).toHaveDisplayValue('root');
    expect(within(host).getByRole('link', { name: 'Terminal sur web-01 avec root' })).toHaveAttribute('href', '/terminal?asset=a-web&account=c-root');
    expect(within(host).getByRole('link', { name: 'Fichiers sur web-01 avec root' })).toHaveAttribute('href', '/terminal?asset=a-web&account=c-root&mode=sftp');
    await userEvent.setup().selectOptions(account, 'deploy');
    expect(within(host).queryByRole('link', { name: /^Terminal/ })).not.toBeInTheDocument();
    expect(within(host).getByRole('link', { name: 'Fichiers sur web-01 avec deploy' })).toHaveClass('pri');
  });

  it('filters by type and by text on the server', async () => {
    const calls = server();
    const user = userEvent.setup();
    renderApp('/');
    const kinds = await screen.findByRole('group', { name: 'Types d’asset' });
    await screen.findByText('pg-01', { selector: 'b' });
    await user.click(within(kinds).getByRole('button', { name: /Windows/ }));
    await waitFor(() => {
      expect(screen.queryByText('pg-01', { selector: 'b' })).not.toBeInTheDocument();
    });
    expect(screen.getByText('srv-win-rdp', { selector: 'b' })).toBeInTheDocument();
    expect(calls.some((c) => c.path.includes('platform=windows'))).toBe(true);
    await user.click(within(kinds).getByRole('button', { name: /Windows/ }));
    await user.type(screen.getByRole('searchbox', { name: 'Chercher parmi mes accès' }), 'web');
    await waitFor(() => {
      expect(calls.some((c) => c.path.includes('q=web'))).toBe(true);
    });
    await waitFor(() => {
      expect(screen.queryByText('srv-win-rdp', { selector: 'b' })).not.toBeInTheDocument();
    });
  });

  it('folds a folder and keeps it folded', async () => {
    server();
    const user = userEvent.setup();
    const { unmount } = renderApp('/');
    const folder = within(await screen.findByRole('region', { name: 'production / bases' }));
    await user.click(folder.getByRole('button', { name: /bases/ }));
    expect(screen.queryByText('pg-01', { selector: 'b' })).not.toBeInTheDocument();
    unmount();
    renderApp('/');
    await screen.findByText('web-01', { selector: 'b' });
    expect(screen.queryByText('pg-01', { selector: 'b' })).not.toBeInTheDocument();
  });

  it('puts the favourites first, and shows a native client token once', async () => {
    server();
    const user = userEvent.setup();
    renderApp('/');
    await screen.findByText('pg-01', { selector: 'b' });
    await user.click(within(row('srv-win-rdp')).getByRole('button', { name: 'Ajouter srv-win-rdp aux favoris' }));
    const favourites = screen.getByRole('region', { name: 'Favoris' });
    expect(within(favourites).getByText('srv-win-rdp')).toBeInTheDocument();
    await user.click(within(row('pg-01')).getByRole('button', { name: /^Client natif/ }));
    expect(await screen.findByText('secret-once')).toBeInTheDocument();
  });

  it('downloads a .rdp file with a native ticket, never the secret', async () => {
    const calls = server();
    const user = userEvent.setup();
    const blobs: Blob[] = [];
    const create = vi.fn((b: Blob) => { blobs.push(b); return 'blob:x'; });
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: create, revokeObjectURL: vi.fn() }));
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    try {
      renderApp('/');
      await screen.findByText('srv-win-rdp', { selector: 'b' });
      await user.click(within(row('srv-win-rdp')).getByRole('button', { name: 'Fichier .rdp sur srv-win-rdp avec SuTecost' }));
      expect(await screen.findByRole('status')).toHaveTextContent('srv-win-rdp.rdp');
      const post = calls.find((c) => c.path === `${base}/terminal-tickets`);
      expect(post?.body).toEqual({ account: 'SuTecost', asset: 'srv-win-rdp', mode: 'rdp', client: 'native' });
      expect(blobs).toHaveLength(1);
      const text = await (blobs[0] as Blob).text();
      expect(text).toContain('full address:s:bastion.example:13389\r\n');
      expect(text).toContain(`username:s:${'T'.repeat(64)}\r\n`);
      expect(text).toContain('prompt for credentials:i:0');
      expect(text).toContain('redirectclipboard:i:1');
      expect(text).toContain('redirectprinters:i:0');
      expect(text).not.toContain('password');
    } finally {
      click.mockRestore();
      vi.unstubAllGlobals();
    }
  });
});

describe('nothing allowed yet', () => {
  const empty = (targets: object[]) =>
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
      on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
      on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
      on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'access-workflow', entitled: true, configured: true }] } })),
      on('GET', new RegExp(`^${base}/my-access`), () => ({ status: 200, body: { ...page([]), platforms: {}, nodes: [] } })),
      on('GET', new RegExp(`^${base}/access-request-targets`), () => ({ status: 200, body: { items: targets } })),
      on('GET', new RegExp(`^${base}/access-requests\\?`), () => ({ status: 200, body: { items: [] } })),
    ]);

  it('offers to ask for an access when a workflow lets the user', async () => {
    empty([{ id: 'c-1', username: 'root', asset_id: 'a-1', asset_name: 'web-01', protocols: ['ssh'] }]);
    renderApp('/');
    await userEvent.click(await screen.findByRole('link', { name: 'demander un accès' }));
    expect(await screen.findByRole('form', { name: 'demander un accès' })).toBeInTheDocument();
  });

  it('sends to an administrator when nothing can be requested', async () => {
    empty([]);
    renderApp('/');
    expect(await screen.findByText(/Un administrateur doit vous donner une règle/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'demander un accès' })).toBeNull();
  });
});
