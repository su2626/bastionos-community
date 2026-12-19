// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const RAIL = 'navigation de la console';

/** A WebSocket to a fake gateway, as in Connect.test.tsx. */
class FakeSocket {
  static all: FakeSocket[] = [];
  static readonly OPEN = 1;
  readonly url: string;
  readyState = 0;
  binaryType = 'blob';
  sent: (string | Uint8Array)[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string | ArrayBuffer }) => void) | null = null;
  onclose: (() => void) | null = null;
  closed = false;
  constructor(url: string) {
    this.url = url;
    FakeSocket.all.push(this);
    setTimeout(() => {
      this.readyState = 1;
      this.onopen?.();
    }, 0);
  }
  send(data: string | Uint8Array) {
    this.sent.push(data);
  }
  close() {
    this.closed = true;
    this.readyState = 3;
  }
  control(m: object) {
    this.onmessage?.({ data: JSON.stringify(m) });
  }
  binary(s: string) {
    this.onmessage?.({ data: new TextEncoder().encode(s).buffer });
  }
  /** The text messages the page sent, parsed. */
  controls(): Record<string, unknown>[] {
    return this.sent.filter((d) => typeof d === 'string').map((d) => JSON.parse(d) as Record<string, unknown>);
  }
  last(): Record<string, unknown> | undefined {
    return this.controls().at(-1);
  }
}

const account = (id: string, username: string, actions: string[], privileged = false) => ({
  id,
  username,
  credential_type: 'password',
  privileged,
  actions,
});
const targets = {
  truncated: false,
  ssh_gateway: { port: 2222 },
  nodes: [
    { id: 'n-prod', name: 'production' },
    { id: 'n-web', parent_id: 'n-prod', name: 'web' },
    { id: 'n-db', parent_id: 'n-prod', name: 'bases' },
  ],
  assets: [
    {
      id: 'a-web1',
      name: 'web-01',
      address: '10.0.0.11',
      platform: 'linux',
      node_id: 'n-web',
      ssh_port: 22,
      accounts: [account('c-deploy', 'deploy', ['download']), account('c-root', 'root', ['connect'], true), account('c-ops', 'ops', ['connect', 'upload'])],
    },
    { id: 'a-web2', name: 'web-02', address: '10.0.0.12', platform: 'linux', node_id: 'n-web', ssh_port: 22, accounts: [account('c-r2', 'root', ['connect'])] },
    { id: 'a-pg', name: 'pg-01', address: '10.0.1.5', platform: 'linux', node_id: 'n-db', ssh_port: 22, accounts: [account('c-pg', 'postgres', ['connect'])] },
    { id: 'a-lab', name: 'lab', address: '192.168.1.9', platform: 'linux', ssh_port: 22, accounts: [account('c-lab', 'me', ['connect'])] },
  ],
};

interface Fixture {
  truncated: boolean;
  ssh_gateway: { port: number };
  nodes: object[];
  assets: { id: string; name: string; address: string; platform: string; node_id?: string; ssh_port: number; accounts: object[]; protocols?: string[]; access?: object[] }[];
}

/**
 * The SSH targets (and the Telnet ones) as GET /my-access gives them: each
 * asset with its protocols and their accounts; access adds others (RDP, SQL…).
 */
function accessOf(ssh: Fixture, telnet?: Fixture) {
  const tn = new Map((telnet?.assets ?? []).map((a) => [a.id, a]));
  const items = ssh.assets.map(({ ssh_port, accounts, access, ...a }) => {
    const t = tn.get(a.id);
    return {
      id: a.id,
      name: a.name,
      address: a.address,
      platform: a.platform,
      ...(a.node_id ? { node_id: a.node_id } : {}),
      tags: [],
      access: [
        ...(accounts.length ? [{ protocol: 'ssh', port: ssh_port, accounts }] : []),
        ...(t ? [{ protocol: 'telnet', port: t.ssh_port, accounts: t.accounts }] : []),
        ...(access ?? []),
      ],
    };
  });
  for (const t of telnet?.assets ?? []) {
    if (ssh.assets.some((a) => a.id === t.id)) continue;
    items.push({
      id: t.id,
      name: t.name,
      address: t.address,
      platform: t.platform,
      ...(t.node_id ? { node_id: t.node_id } : {}),
      tags: [],
      access: [{ protocol: 'telnet', port: t.ssh_port, accounts: t.accounts }],
    });
  }
  const nodes = [...ssh.nodes, ...(telnet?.nodes ?? []).filter((n) => !ssh.nodes.some((m) => (m as { id: string }).id === (n as { id: string }).id))];
  return { items, total: items.length, platforms: {}, nodes, truncated: ssh.truncated, ssh_gateway: ssh.ssh_gateway };
}

function server(body: Fixture = targets, uiTheme: 'amber' | 'classic' = 'amber', telnet?: Fixture) {
  return fakeServer([
    ...(telnet ? [on('GET', `${base}/my-targets?protocol=telnet`, () => ({ status: 200, body: telnet }))] : []),
    on('GET', new RegExp(`^${base}/my-access\\?`), () => ({ status: 200, body: accessOf(body, telnet) })),
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: uiTheme, terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    on('GET', `${base}/my-targets`, () => ({ status: 200, body })),
    on('PATCH', '/me/preferences', (c) => ({ status: 200, body: { ui_theme: uiTheme, terminal_theme: 'bastion', locale: 'fr', ...(c.body as object) } })),
    on('POST', `${base}/terminal-tickets`, (c) => {
      const b = c.body as { account: string; asset: string; mode?: string };
      return {
        status: 201,
        body: { ticket: 'tk', account_id: 'x', asset_name: b.asset, account_username: b.account, mode: b.mode ?? 'ssh', expires_at: '2026-11-18T09:00:30Z' },
      };
    }),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
  FakeSocket.all = [];
  vi.stubGlobal('WebSocket', FakeSocket);
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {
        // Not needed here.
      }
      disconnect() {
        // Not needed here.
      }
    },
  );
});

afterEach(() => {
  localStorage.clear();
  vi.unstubAllGlobals();
});

/** The session panel is closed on arrival: the terminals take the room. */
const openPanel = () => {
  const toggle = screen.getByRole('button', { name: 'afficher ou masquer le panneau de session' });
  expect(toggle).toHaveAttribute('aria-pressed', 'false');
  fireEvent.click(toggle);
};

const names = (tree: HTMLElement) =>
  within(tree)
    .getAllByRole('treeitem')
    .map((li) => li.textContent.replace(/[☆★]/g, '').replace(/\s+/g, ' ').trim());

describe('terminal space', () => {
  it('takes the whole page, without the menu, in both skins', async () => {
    for (const skin of ['amber', 'classic'] as const) {
      server(targets, skin);
      const { unmount } = renderApp('/terminal');
      await screen.findByRole('tree', { name: 'mes accès' });
      expect(screen.queryByRole('navigation', { name: RAIL })).not.toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'afficher ou masquer le panneau de session' })).toHaveAttribute('aria-pressed', 'false');
      unmount();
    }
    // Elsewhere, the menu is there.
    server();
    renderApp('/shares');
    expect(await screen.findByRole('navigation', { name: RAIL })).toBeInTheDocument();
  });

  it('shows the allowed assets in their nodes, and filters them', async () => {
    server();
    const user = userEvent.setup();
    renderApp('/terminal');
    const tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    expect(names(tree)).toEqual([
      '▾ production/ 3',
      '▾ bases/ 1',
      'pg-01 10.0.1.5',
      '▾ web/ 2',
      'web-01 10.0.0.11',
      'web-02 10.0.0.12',
      'lab 192.168.1.9',
    ]);
    // A click folds a node.
    await user.click(within(tree).getByText('web/'));
    expect(names(tree)).toContain('▸ web/ 2');
    expect(names(tree)).not.toContain('web-01 10.0.0.11');
    // A filter opens every node holding a match, and only those.
    await user.type(screen.getByLabelText('Filtrer les accès'), '10.0.0.12');
    expect(names(tree)).toEqual(['▾ production/ 1', '▾ web/ 1', 'web-02 10.0.0.12']);
  });

  it('opens sessions from the tree, one tab each, several on the same target, and brings one back', async () => {
    const calls = server();
    const user = userEvent.setup();
    renderApp('/terminal');
    const tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    await user.dblClick(within(tree).getByText('web-01'));
    const dialog = screen.getByRole('dialog', { name: 'se connecter à web-01' });
    // deploy only has files: it is not offered for a shell.
    expect(within(dialog).getByRole('tab', { name: /SFTP/ })).toBeEnabled();
    expect(within(dialog).getByRole('tab', { name: /SSH/ })).toHaveAttribute('aria-selected', 'true');
    const accounts = within(dialog).getByRole('combobox');
    expect(within(accounts).getAllByRole('option').map((o) => (o as HTMLOptionElement).value)).toEqual(['c-root', 'c-ops']);
    expect(accounts).toHaveValue('c-root');
    // The application method shows the command for an SSH client.
    await user.click(within(dialog).getByRole('button', { name: 'application' }));
    expect(within(dialog).getByText("ssh -p 2222 'alice#root@web-01#acme'@localhost")).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: /ouvrir/ })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'intégré' }));
    await user.selectOptions(accounts, 'c-ops');
    await user.click(within(dialog).getByRole('button', { name: /ouvrir/ }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(1);
    });
    expect(calls.filter((c) => c.method === 'POST').map((c) => c.body)).toEqual([{ account: 'ops', asset: 'web-01' }]);
    expect(screen.getByRole('tab', { name: /ops@web-01/ })).toHaveAttribute('aria-selected', 'true');
    (FakeSocket.all[0] as FakeSocket).control({ type: 'ready', connection: 'conn-42', recorded: true });
    expect(await screen.findByText('connecté à ops@web-01')).toBeInTheDocument();
    // The right pane describes the active session.
    expect(screen.getByText('conn-42')).toBeInTheDocument();
    expect(screen.getByText('enregistrée')).toBeInTheDocument();
    expect(screen.getByText('connecté en tant que alice')).toBeInTheDocument();
    expect(screen.getByText('1 connecté(s)')).toBeInTheDocument();
    // The terminal theme is chosen here too: the user's preference, saved.
    const theme = screen.getByLabelText('thème du terminal');
    expect(theme).toHaveValue('bastion');
    await user.selectOptions(theme, 'dracula');
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PATCH' && c.path === '/me/preferences')?.body).toEqual({ terminal_theme: 'dracula' });
    });
    expect(screen.getByLabelText('thème du terminal')).toHaveValue('dracula');
    // And the suggestions while typing, on by default.
    const suggestBox = screen.getByRole('checkbox', { name: 'suggestions pendant la frappe' });
    expect(suggestBox).toBeChecked();
    await user.click(suggestBox);
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'PATCH' && JSON.stringify(c.body) === '{"terminal_suggestions":false}')).toBe(true);
    });
    await waitFor(() => {
      expect(screen.getByRole('checkbox', { name: 'suggestions pendant la frappe' })).not.toBeChecked();
    });

    // A new tab shows the selected asset; its direct button opens the
    // first account with a shell.
    await user.click(screen.getByRole('button', { name: 'nouvelle session' }));
    await user.click(within(tree).getByText('pg-01'));
    const card = screen.getByRole('region', { name: 'fiche de pg-01' });
    expect(within(card).getByRole('button', { name: /fichiers SFTP/ })).toBeDisabled();
    await user.click(within(card).getByRole('button', { name: 'terminal SSH (postgres)' }));
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(2);
    });
    expect(screen.getByRole('tab', { name: /postgres@pg-01/ })).toHaveAttribute('aria-selected', 'true');

    // Opening ops@web-01 again opens a second session on it, numbered.
    await user.dblClick(within(tree).getByText('web-01'));
    const again = screen.getByRole('dialog', { name: 'se connecter à web-01' });
    await user.selectOptions(within(again).getByRole('combobox'), 'c-ops');
    await user.click(within(again).getByRole('button', { name: /ouvrir/ }));
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(3);
    });
    expect(screen.getByRole('tab', { name: /ops@web-01 \(2\)/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getAllByRole('tab', { name: /ops@web-01/ })).toHaveLength(2);
    expect(calls.filter((c) => c.method === 'POST').map((c) => c.body)).toEqual([
      { account: 'ops', asset: 'web-01' },
      { account: 'postgres', asset: 'pg-01' },
      { account: 'ops', asset: 'web-01' },
    ]);

    // A new session page: the asset card lists the sessions open on it, to come back to.
    await user.click(screen.getByRole('button', { name: 'nouvelle session' }));
    expect(screen.getByRole('heading', { name: 'nouvelle session' })).toBeInTheDocument();
    expect(within(screen.getByRole('group', { name: 'Sessions ouvertes, non affichées :' })).getAllByRole('button')).toHaveLength(3);
    await user.click(within(tree).getByText('web-01'));
    const open = within(screen.getByRole('region', { name: 'fiche de web-01' })).getByRole('group', { name: 'Ouvertes sur cet asset (2) :' });
    await user.click(within(open).getByRole('button', { name: /revenir à ops@web-01$/ }));
    expect(screen.getAllByRole('tab', { name: /ops@web-01/ })[0]).toHaveAttribute('aria-selected', 'true');
    expect(FakeSocket.all).toHaveLength(3);

    // × closes the tab and its session; the other one on the same target stays.
    await user.click(screen.getByRole('button', { name: 'fermer ops@web-01' }));
    expect(FakeSocket.all[0]?.closed).toBe(true);
    expect(FakeSocket.all[2]?.closed).toBe(false);
    expect(screen.getAllByRole('tab', { name: /ops@web-01/ })).toHaveLength(1);
    expect(screen.getByRole('tab', { name: /postgres@pg-01/ })).toHaveAttribute('aria-selected', 'true');
  });

  it('works from the keyboard', async () => {
    server();
    const user = userEvent.setup();
    renderApp('/terminal');
    const tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    tree.focus();
    // production, bases, pg-01: Enter on an asset opens the window.
    fireEvent.keyDown(tree, { key: 'ArrowDown' });
    fireEvent.keyDown(tree, { key: 'ArrowDown' });
    expect(within(tree).getByText('pg-01').closest('li')).toHaveAttribute('aria-selected', 'true');
    fireEvent.keyDown(tree, { key: 'Enter' });
    const dialog = screen.getByRole('dialog', { name: 'se connecter à pg-01' });
    expect(within(dialog).getByRole('tab', { name: /SSH/ })).toHaveFocus();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(0);
    // ← goes up to the node, ← again folds it.
    fireEvent.keyDown(tree, { key: 'ArrowLeft' });
    fireEvent.keyDown(tree, { key: 'ArrowLeft' });
    expect(names(tree)).toContain('▸ bases/ 1');
    expect(names(tree)).not.toContain('pg-01 10.0.1.5');
  });

  it('keeps recent connections, favourites and the automatic choice', async () => {
    server();
    const user = userEvent.setup();
    const first = renderApp('/terminal');
    let tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    expect(screen.getByText('Aucune pour l’instant.')).toBeInTheDocument();
    // ☆ files an asset in the favourites.
    await user.click(screen.getByRole('button', { name: 'ajouter lab aux favoris' }));
    const favs = screen.getByRole('region', { name: 'favoris' });
    expect(within(favs).getByText('lab')).toBeInTheDocument();
    // Connecting automatically: the next double click opens directly.
    await user.dblClick(within(tree).getByText('web-02'));
    const dialog = screen.getByRole('dialog', { name: 'se connecter à web-02' });
    await user.click(within(dialog).getByRole('checkbox', { name: 'se connecter automatiquement' }));
    await user.click(within(dialog).getByRole('button', { name: /ouvrir/ }));
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(1);
    });
    const recent = screen.getByRole('region', { name: 'connexions récentes' });
    expect(within(recent).getByText('root@web-02')).toBeInTheDocument();
    first.unmount();

    // A new page keeps them all.
    renderApp('/terminal');
    tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    expect(within(screen.getByRole('region', { name: 'favoris' })).getByText('lab')).toBeInTheDocument();
    await user.dblClick(within(tree).getByText('web-02'));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /root@web-02/ })).toHaveAttribute('aria-selected', 'true');
    // A right click still offers the choice, with the remembered one checked.
    fireEvent.contextMenu(within(tree).getByText('web-02'));
    const again = screen.getByRole('dialog', { name: 'se connecter à web-02' });
    expect(within(again).getByRole('checkbox', { name: 'se connecter automatiquement' })).toBeChecked();
    await user.keyboard('{Escape}');
    // A recent connection opens in one click.
    await user.click(screen.getByRole('button', { name: 'fermer root@web-02' }));
    await user.click(within(screen.getByRole('region', { name: 'connexions récentes' })).getByText('root@web-02'));
    expect(screen.getByRole('tab', { name: /root@web-02/ })).toHaveAttribute('aria-selected', 'true');
  });

  it('shows up to four sessions side by side, each with its own keys', async () => {
    server();
    // A hidden panel has no accessible name: found through its tab.
    const panel = (name: RegExp) => document.getElementById(screen.getByRole('tab', { name }).getAttribute('aria-controls') ?? '') as HTMLElement;
    const user = userEvent.setup();
    renderApp('/terminal');
    const tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    const card = async (asset: string, button: string) => {
      await user.click(within(tree).getByText(asset));
      await user.click(within(screen.getByRole('region', { name: `fiche de ${asset}` })).getByRole('button', { name: button }));
    };
    await card('pg-01', 'terminal SSH (postgres)');
    await user.click(screen.getByRole('button', { name: 'nouvelle session' }));
    await card('lab', 'terminal SSH (me)');
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(2);
    });
    const [pg, lab] = FakeSocket.all as [FakeSocket, FakeSocket];
    expect(panel(/postgres@pg-01/)).not.toBeVisible();

    // Ctrl+Shift+2: side by side, the hidden tab fills the new pane.
    const keys = screen.getByLabelText('clavier du terminal sur me@lab');
    fireEvent.keyDown(keys, { key: '2', code: 'Digit2', ctrlKey: true, shiftKey: true });
    expect(screen.getByRole('button', { name: 'deux côte à côte' })).toHaveAttribute('aria-pressed', 'true');
    expect(panel(/postgres@pg-01/)).toBeVisible();
    expect(panel(/me@lab/)).toBeVisible();
    // The split key did not reach the shell.
    expect(lab.sent.filter((d) => typeof d !== 'string')).toHaveLength(0);
    expect(screen.getByText('2/2 volet(s)')).toBeInTheDocument();

    // The keys go to the pane with the focus, and only there.
    pg.control({ type: 'ready', connection: 'conn-pg' });
    lab.control({ type: 'ready', connection: 'conn-lab' });
    await screen.findByText('connecté à me@lab');
    const pgKeys = screen.getByLabelText('clavier du terminal sur postgres@pg-01');
    await user.click(pgKeys);
    expect(pgKeys).toHaveFocus();
    expect(screen.getByRole('tab', { name: /postgres@pg-01/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('conn-pg')).toBeInTheDocument();
    fireEvent.keyDown(pgKeys, { key: 'Enter' });
    expect(pg.sent.filter((d) => typeof d !== 'string')).toHaveLength(1);
    expect(lab.sent.filter((d) => typeof d !== 'string')).toHaveLength(0);
    // lab stayed on the left, pg-01 came on the right: Ctrl+Shift+← moves the keys there.
    fireEvent.keyDown(pgKeys, { key: 'ArrowLeft', code: 'ArrowLeft', ctrlKey: true, shiftKey: true });
    await waitFor(() => {
      expect(screen.getByLabelText('clavier du terminal sur me@lab')).toHaveFocus();
    });
    expect(screen.getByRole('tab', { name: /me@lab/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('conn-lab')).toBeInTheDocument();

    // A grid of four: two free panes offer nothing more, then a third session fills one.
    await user.click(screen.getByRole('button', { name: 'quatre en grille' }));
    expect(screen.getAllByRole('region', { name: /volet libre/ })).toHaveLength(2);
    // A click on the last free pane gives it the keys; the asset's card opens there.
    await user.click(screen.getByRole('region', { name: 'volet libre 4' }));
    await card('web-02', 'terminal SSH (root)');
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(3);
    });
    expect(screen.getAllByRole('region', { name: /volet libre/ })).toHaveLength(1);
    expect(panel(/root@web-02/)).toBeVisible();
    expect(panel(/root@web-02/)).toHaveClass('slot-3');
    expect(pg.closed || lab.closed).toBe(false);

    // Removed from its pane, a session stays open in its tab, offered in the free pane.
    await user.click(within(panel(/postgres@pg-01/)).getByRole('button', { name: 'retirer' }));
    expect(pg.closed).toBe(false);
    expect(panel(/postgres@pg-01/)).not.toBeVisible();
    const free = screen.getAllByRole('region', { name: /volet libre/ })[0] as HTMLElement;
    await user.click(within(free).getByRole('button', { name: 'afficher postgres@pg-01 ici' }));
    expect(panel(/postgres@pg-01/)).toBeVisible();

    // Back to one: the pane with the keys stays in front; nothing was closed.
    await user.click(screen.getByRole('button', { name: 'un seul terminal' }));
    expect(panel(/postgres@pg-01/)).toBeVisible();
    expect(panel(/me@lab/)).not.toBeVisible();
    expect(FakeSocket.all.some((w) => w.closed)).toBe(false);
  });

  it('broadcasts what is typed in a source to the targets chosen, each as its own keys (ADR-0148)', async () => {
    server();
    const panel = (name: RegExp) => document.getElementById(screen.getByRole('tab', { name }).getAttribute('aria-controls') ?? '') as HTMLElement;
    const user = userEvent.setup();
    renderApp('/terminal');
    const tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    const card = async (asset: string, button: string) => {
      await user.click(within(tree).getByText(asset));
      await user.click(within(screen.getByRole('region', { name: `fiche de ${asset}` })).getByRole('button', { name: button }));
    };
    await card('pg-01', 'terminal SSH (postgres)');
    await user.click(screen.getByRole('button', { name: 'nouvelle session' }));
    await card('lab', 'terminal SSH (me)');
    await user.click(screen.getByRole('button', { name: 'nouvelle session' }));
    await card('web-02', 'terminal SSH (root)');
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(3);
    });
    const [pg, lab, web] = FakeSocket.all as [FakeSocket, FakeSocket, FakeSocket];
    for (const w of [pg, lab, web]) w.control({ type: 'ready' });
    const keysOf = (w: FakeSocket) => w.sent.filter((d) => typeof d !== 'string').map((d) => new TextDecoder().decode(d)).join('');

    // The menu of a tab: broadcast from it, to two of the others.
    fireEvent.contextMenu(screen.getByRole('tab', { name: /me@lab/ }));
    const menu = screen.getByRole('menu', { name: /me@lab/ });
    await user.click(within(menu).getByRole('menuitem', { name: 'Diffuser depuis cet onglet…' }));
    const dialog = screen.getByRole('dialog', { name: 'Diffuser depuis me@lab' });
    expect(within(dialog).getByText('cibles 0/3')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'diffuser' })).toBeDisabled();
    await user.click(within(dialog).getByRole('checkbox', { name: /postgres@pg-01/ }));
    await user.click(within(dialog).getByRole('checkbox', { name: /root@web-02/ }));
    await user.click(within(dialog).getByRole('button', { name: 'diffuser' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    // All three on screen, the source with the keys; the gateway of each is told the group.
    expect(screen.getByRole('button', { name: 'quatre en grille' })).toHaveAttribute('aria-pressed', 'true');
    for (const n of [/postgres@pg-01/, /me@lab/, /root@web-02/]) expect(panel(n)).toBeVisible();
    const group = lab.last()?.group as string;
    expect(group).toMatch(/^[0-9a-f-]{36}$/);
    expect(pg.last()).toEqual({ type: 'broadcast', group });
    expect(web.last()).toEqual({ type: 'broadcast', group });
    expect(screen.getByText('diffusion me@lab → 2')).toBeInTheDocument();

    // Typed in the source: sent to each target as keys of its own.
    const src = screen.getByLabelText('clavier du terminal sur me@lab');
    fireEvent.input(src, { target: { value: 'uptime' } });
    fireEvent.keyDown(src, { key: 'Enter' });
    expect(keysOf(lab)).toBe('uptime\r');
    expect(keysOf(pg)).toBe('uptime\r');
    expect(keysOf(web)).toBe('uptime\r');
    // An arrow is encoded as each terminal expects it.
    web.binary('\x1b[?1h');
    await waitFor(() => {
      fireEvent.keyDown(src, { key: 'ArrowUp' });
      expect(keysOf(web)).toContain('\x1bOA');
    });
    expect(keysOf(pg)).toContain('\x1b[A');
    // Typed in a target: only there.
    fireEvent.input(screen.getByLabelText('clavier du terminal sur postgres@pg-01'), { target: { value: 'id' } });
    expect(keysOf(pg).endsWith('id')).toBe(true);
    expect(keysOf(lab)).not.toContain('id');

    // A target leaves: told to its gateway, no longer typed in.
    await user.click(within(panel(/root@web-02/)).getByRole('button', { name: 'Ne plus recevoir la diffusion' }));
    expect(web.last()).toEqual({ type: 'broadcast', group: '' });
    const before = keysOf(web);
    fireEvent.input(screen.getByLabelText('clavier du terminal sur me@lab'), { target: { value: 'w' } });
    expect(keysOf(web)).toBe(before);
    expect(keysOf(pg).endsWith('w')).toBe(true);

    // The source's session ends: so does the broadcast, and what is still
    // typed in the source reaches no target.
    lab.control({ type: 'exit', status: 0, reason: 'target_closed' });
    await waitFor(() => {
      expect(pg.last()).toEqual({ type: 'broadcast', group: '' });
    });
    expect(screen.queryByText(/diffusion me@lab/)).not.toBeInTheDocument();
    const after = keysOf(pg);
    fireEvent.input(screen.getByLabelText('clavier du terminal sur me@lab'), { target: { value: 'reboot' } });
    expect(keysOf(pg)).toBe(after);
  });

  it('ends a broadcast when its source tab is closed (ADR-0148)', async () => {
    server();
    const panel = (name: RegExp) => document.getElementById(screen.getByRole('tab', { name }).getAttribute('aria-controls') ?? '') as HTMLElement;
    const user = userEvent.setup();
    renderApp('/terminal');
    const tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    const card = async (asset: string, button: string) => {
      await user.click(within(tree).getByText(asset));
      await user.click(within(screen.getByRole('region', { name: `fiche de ${asset}` })).getByRole('button', { name: button }));
    };
    await card('pg-01', 'terminal SSH (postgres)');
    await user.click(screen.getByRole('button', { name: 'nouvelle session' }));
    await card('lab', 'terminal SSH (me)');
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(2);
    });
    const [pg, lab] = FakeSocket.all as [FakeSocket, FakeSocket];
    for (const w of [pg, lab]) w.control({ type: 'ready' });
    // The button beside the layouts starts one from the terminal in front.
    await user.click(screen.getByRole('button', { name: 'diffuser la saisie' }));
    const dialog = screen.getByRole('dialog', { name: 'Diffuser depuis me@lab' });
    await user.click(within(dialog).getByRole('checkbox', { name: /postgres@pg-01/ }));
    await user.click(within(dialog).getByRole('button', { name: 'diffuser' }));
    expect(screen.getByRole('button', { name: 'deux côte à côte' })).toHaveAttribute('aria-pressed', 'true');
    await user.click(within(panel(/me@lab/)).getByRole('button', { name: 'déconnecter' }));
    expect(pg.last()).toEqual({ type: 'broadcast', group: '' });
    expect(screen.queryByText(/diffusion me@lab/)).not.toBeInTheDocument();
    expect(lab.closed).toBe(true);
  });

  it('resizes the panes with the divider and finds the layout again on the next visit', async () => {
    server();
    const user = userEvent.setup();
    const first = renderApp('/terminal');
    let tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    await user.click(within(tree).getByText('pg-01'));
    await user.click(within(screen.getByRole('region', { name: 'fiche de pg-01' })).getByRole('button', { name: 'terminal SSH (postgres)' }));
    await user.click(screen.getByRole('button', { name: 'deux côte à côte' }));
    const divider = screen.getByRole('separator', { name: 'séparation entre les colonnes' });
    expect(divider).toHaveAttribute('aria-valuenow', '50');
    expect(screen.queryByRole('separator', { name: 'séparation entre les lignes' })).not.toBeInTheDocument();
    const main = divider.parentElement as HTMLElement;

    // The arrows move it, never past 15 % of the space.
    divider.focus();
    await user.keyboard('{ArrowRight}{ArrowRight}');
    expect(divider).toHaveAttribute('aria-valuenow', '60');
    expect(main.style.gridTemplateColumns).toMatch(/0\.6fr.*0\.4fr/);
    await user.keyboard('{ArrowLeft}'.repeat(12));
    expect(divider).toHaveAttribute('aria-valuenow', '15');
    // A double click shares the space equally again.
    await user.dblClick(divider);
    expect(divider).toHaveAttribute('aria-valuenow', '50');
    await user.keyboard('{ArrowLeft}');
    expect(divider).toHaveAttribute('aria-valuenow', '45');

    // A grid of four has both dividers; the column keeps its place.
    await user.click(screen.getByRole('button', { name: 'quatre en grille' }));
    expect(screen.getByRole('separator', { name: 'séparation entre les colonnes' })).toHaveAttribute('aria-valuenow', '45');
    expect(screen.getByRole('separator', { name: 'séparation entre les lignes' })).toHaveAttribute('aria-valuenow', '50');
    // Zoomed, no divider.
    fireEvent.keyDown(screen.getByLabelText('clavier du terminal sur postgres@pg-01'), { key: 'Enter', code: 'Enter', ctrlKey: true, shiftKey: true });
    expect(screen.queryByRole('separator')).not.toBeInTheDocument();
    first.unmount();

    // Next visit: no session survives, the layout and the sizes do.
    renderApp('/terminal');
    tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    expect(screen.getByRole('button', { name: 'quatre en grille' })).toHaveAttribute('aria-pressed', 'true');
    // With nothing open, the space is the new session page, not four empty panes.
    expect(screen.queryByRole('region', { name: /volet libre/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('separator')).not.toBeInTheDocument();
    await user.click(within(tree).getByText('lab'));
    await user.click(within(screen.getByRole('region', { name: 'fiche de lab' })).getByRole('button', { name: 'terminal SSH (me)' }));
    expect(screen.getAllByRole('region', { name: /volet libre/ })).toHaveLength(3);
    expect(screen.getByRole('separator', { name: 'séparation entre les colonnes' })).toHaveAttribute('aria-valuenow', '45');
  });

  it('says when nothing is allowed', async () => {
    server({ truncated: false, ssh_gateway: { port: 22 }, nodes: [], assets: [] });
    renderApp('/terminal');
    expect(await screen.findByText(/Aucun accès pour l’instant/)).toBeInTheDocument();
  });

  it('browses files in a tab of their own, as the actions allow', async () => {
    const calls = server();
    const user = userEvent.setup();
    renderApp('/terminal');
    const tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    await user.dblClick(within(tree).getByText('web-01'));
    const dialog = screen.getByRole('dialog', { name: 'se connecter à web-01' });
    await user.click(within(dialog).getByRole('tab', { name: /SFTP/ }));
    const accounts = within(dialog).getByRole('combobox');
    // Only the accounts with download or upload.
    expect(within(accounts).getAllByRole('option').map((o) => (o as HTMLOptionElement).value)).toEqual(['c-deploy', 'c-ops']);
    await user.click(within(dialog).getByRole('button', { name: 'application' }));
    expect(within(dialog).getByText("sftp -P 2222 'alice#deploy@web-01#acme'@localhost")).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'intégré' }));
    await user.click(within(dialog).getByRole('button', { name: /ouvrir/ }));
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(1);
    });
    expect(calls.filter((c) => c.method === 'POST').map((c) => c.body)).toEqual([{ account: 'deploy', asset: 'web-01', mode: 'sftp' }]);
    expect(screen.getByRole('tab', { name: /deploy@web-01/ })).toHaveAttribute('aria-selected', 'true');
    const ws = FakeSocket.all[0] as FakeSocket;
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'start', ticket: 'tk' });
    });
    ws.control({ type: 'ready', connection: 'conn-7', recorded: false, mode: 'sftp', home: '/home/deploy', actions: ['download'] });
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'list', id: 1, path: '/home/deploy' });
    });
    ws.control({
      type: 'result',
      id: 1,
      ok: true,
      path: '/home/deploy',
      entries: [
        { name: 'app.log', dir: false, size: 2048, mode: '-rw-r--r--', mtime: '2026-11-18T08:00:00Z' },
        { name: 'logs', dir: true, size: 4096, mode: 'drwxr-xr-x', mtime: '2026-11-18T07:00:00Z' },
      ],
    });
    const files = await screen.findByRole('region', { name: 'fichiers de deploy@web-01' });
    expect(await within(files).findByText('app.log')).toBeInTheDocument();
    expect(within(files).getByText('2.0 KiB')).toBeInTheDocument();
    expect(screen.getByText('connecté à deploy@web-01')).toBeInTheDocument();
    // The right pane: protocol SFTP, no screen recording.
    expect(screen.getByText('non enregistré en vidéo ; chaque opération est journalisée')).toBeInTheDocument();
    // Download only: no upload, rename or delete.
    expect(within(files).queryByRole('button', { name: 'déposer des fichiers' })).not.toBeInTheDocument();
    expect(within(files).queryByRole('button', { name: 'supprimer app.log' })).not.toBeInTheDocument();
    expect(within(files).getByText(/Lecture seule/)).toBeInTheDocument();

    // A download: size, content, result.
    await user.click(within(files).getByRole('button', { name: 'télécharger app.log' }));
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'get', id: 2, path: '/home/deploy/app.log' });
    });
    ws.control({ type: 'file', id: 2, size: 5 });
    ws.binary('hello');
    ws.control({ type: 'result', id: 2, ok: true });
    const xfers = await within(files).findByRole('list', { name: 'transferts' });
    expect(await within(xfers).findByText('terminé')).toBeInTheDocument();

    // Into a folder, then a refusal.
    await user.click(within(files).getByRole('button', { name: 'logs/' }));
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'list', id: 3, path: '/home/deploy/logs' });
    });
    ws.control({ type: 'result', id: 3, ok: false, error: 'denied' });
    expect(await within(files).findByRole('alert')).toHaveTextContent("Refusé par les règles d'accès.");
    expect(within(files).getByLabelText('chemin')).toHaveValue('/home/deploy/logs');
    // The rows still shown are those of /home/deploy: their actions stay there.
    await user.click(within(files).getByRole('button', { name: 'télécharger app.log' }));
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'get', id: 4, path: '/home/deploy/app.log' });
    });
    ws.control({ type: 'result', id: 4, ok: false, error: 'failed' });

    // The connection ends: the tab says so.
    ws.control({ type: 'exit', reason: 'terminated' });
    expect(await screen.findByText('session terminée par un administrateur')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'se reconnecter' })).toBeInTheDocument();
  });

  it('uploads, creates folders, renames and deletes with upload', async () => {
    server();
    const user = userEvent.setup();
    renderApp('/terminal');
    const tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    await user.click(within(tree).getByText('web-01'));
    const card = screen.getByRole('region', { name: 'fiche de web-01' });
    // The direct button opens the first account with files.
    expect(within(card).getByRole('button', { name: 'fichiers SFTP en deploy' })).toBeEnabled();
    await user.dblClick(within(tree).getByText('web-01'));
    const dialog = screen.getByRole('dialog', { name: 'se connecter à web-01' });
    await user.click(within(dialog).getByRole('tab', { name: /SFTP/ }));
    await user.selectOptions(within(dialog).getByRole('combobox'), 'c-ops');
    await user.click(within(dialog).getByRole('button', { name: /ouvrir/ }));
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(1);
    });
    const ws = FakeSocket.all[0] as FakeSocket;
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'start', ticket: 'tk' });
    });
    ws.control({ type: 'ready', connection: 'c', mode: 'sftp', home: '/srv', actions: ['connect', 'upload'] });
    const entries = [{ name: 'old.txt', dir: false, size: 3, mode: '-rw-r--r--', mtime: '2026-11-18T08:00:00Z' }];
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'list', id: 1, path: '/srv' });
    });
    ws.control({ type: 'result', id: 1, ok: true, path: '/srv', entries });
    const files = await screen.findByRole('region', { name: 'fichiers de ops@web-01' });
    expect(await within(files).findByText('old.txt')).toBeInTheDocument();
    expect(within(files).getByText(/Dépôt seul/)).toBeInTheDocument();
    // Upload only: no download.
    expect(within(files).queryByRole('button', { name: 'télécharger old.txt' })).not.toBeInTheDocument();

    // Upload: put, accepted, the bytes, the result, then the folder again.
    await user.upload(within(files).getByLabelText('fichiers à déposer'), new File(['abc'], 'new.txt'));
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'put', id: 2, path: '/srv/new.txt', size: 3 });
    });
    ws.control({ type: 'accept', id: 2 });
    await waitFor(() => {
      expect(ws.sent.some((d) => typeof d !== 'string')).toBe(true);
    });
    ws.control({ type: 'result', id: 2, ok: true });
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'list', id: 3, path: '/srv' });
    });
    ws.control({ type: 'result', id: 3, ok: true, path: '/srv', entries });

    // A new folder; an invalid name is refused in the page.
    await user.click(within(files).getByRole('button', { name: 'nouveau dossier' }));
    await user.type(within(files).getByLabelText('nom du dossier'), '..{Enter}');
    expect(within(files).getByRole('alert')).toHaveTextContent('Nom invalide');
    await user.clear(within(files).getByLabelText('nom du dossier'));
    await user.type(within(files).getByLabelText('nom du dossier'), 'backup{Enter}');
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'mkdir', id: 4, path: '/srv/backup' });
    });
    ws.control({ type: 'result', id: 4, ok: true });
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'list', id: 5, path: '/srv' });
    });
    ws.control({ type: 'result', id: 5, ok: true, path: '/srv', entries });

    // Rename.
    await user.click(await within(files).findByRole('button', { name: 'renommer old.txt' }));
    const name = within(files).getByLabelText('nouveau nom de old.txt');
    await user.clear(name);
    await user.type(name, 'older.txt{Enter}');
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'rename', id: 6, path: '/srv/old.txt', to: '/srv/older.txt' });
    });
    ws.control({ type: 'result', id: 6, ok: true });
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'list', id: 7, path: '/srv' });
    });
    ws.control({ type: 'result', id: 7, ok: true, path: '/srv', entries });

    // Delete asks for a confirmation.
    await user.click(await within(files).findByRole('button', { name: 'supprimer old.txt' }));
    expect(ws.controls()).toHaveLength(8);
    await user.click(within(files).getByRole('button', { name: 'confirmer la suppression' }));
    await waitFor(() => {
      expect(ws.last()).toEqual({ type: 'remove', id: 8, path: '/srv/old.txt' });
    });
  });

  it('opens Telnet targets in the web terminal (ADR-0074)', async () => {
    const telnet = {
      truncated: false,
      ssh_gateway: { port: 2222 },
      nodes: [{ id: 'n-net', name: 'réseau' }],
      assets: [
        { id: 'a-sw', name: 'sw-01', address: '10.0.9.1', platform: 'network', node_id: 'n-net', ssh_port: 23, protocols: ['telnet'], accounts: [account('c-sw', 'admin', ['connect'])] },
        // Offers SSH too, which this user may not open.
        { id: 'a-rt', name: 'rt-01', address: '10.0.9.2', platform: 'network', node_id: 'n-net', ssh_port: 23, protocols: ['ssh', 'telnet'], accounts: [account('c-rt', 'admin', ['connect'])] },
        { id: 'a-web1', name: 'web-01', address: '10.0.0.11', platform: 'linux', node_id: 'n-web', ssh_port: 2323, protocols: ['ssh', 'telnet'], accounts: [account('c-tn', 'root', ['connect'])] },
      ],
    };
    const calls = server(targets, 'amber', telnet);
    const user = userEvent.setup();
    renderApp('/terminal');
    const tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    // A device reached by Telnet only: its card opens Telnet.
    await user.click(within(tree).getByText('sw-01'));
    const card = screen.getByRole('region', { name: /sw-01/ });
    expect(within(card).queryByRole('button', { name: /SSH/ })).not.toBeInTheDocument();
    expect(within(card).getByText('Telnet 23')).toBeInTheDocument();
    await user.click(within(card).getByRole('button', { name: 'terminal Telnet (admin)' }));
    await waitFor(() => {
      expect(FakeSocket.all).toHaveLength(1);
    });
    expect(calls.filter((c) => c.method === 'POST').map((c) => c.body)).toEqual([{ account: 'admin', asset: 'sw-01', mode: 'telnet' }]);
    (FakeSocket.all[0] as FakeSocket).control({ type: 'ready', connection: 'conn-7', recorded: true });
    // Telnet only: an SSH client reaches it by Telnet.
    await user.dblClick(within(tree).getByText('sw-01'));
    let dialog = screen.getByRole('dialog', { name: 'se connecter à sw-01' });
    expect(within(dialog).queryByRole('tab', { name: /SSH/ })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'application' }));
    expect(within(dialog).getByText("ssh -p 2222 'alice#admin@sw-01#acme'@localhost")).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: /fermer/ }));
    // Offering SSH this user may not open: Telnet, and no SSH client command.
    await user.dblClick(within(tree).getByText('rt-01'));
    dialog = screen.getByRole('dialog', { name: 'se connecter à rt-01' });
    expect(within(dialog).getByRole('tab', { name: 'Telnet' })).toHaveAttribute('aria-selected', 'true');
    expect(within(dialog).queryByRole('tab', { name: /SSH/ })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'application' }));
    expect(within(dialog).queryByText(/^ssh /)).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: /fermer/ }));
    expect((await screen.findAllByText('TELNET')).length).toBeGreaterThan(0);

    // An asset reached both ways: Telnet is a mode of its window, opened
    // in the web terminal; an SSH client would reach it by SSH.
    await user.dblClick(within(tree).getByText('web-01'));
    dialog = screen.getByRole('dialog', { name: 'se connecter à web-01' });
    await user.click(within(dialog).getByRole('tab', { name: 'Telnet' }));
    const accounts = within(dialog).getByRole('combobox');
    expect(within(accounts).getAllByRole('option').map((o) => (o as HTMLOptionElement).value)).toEqual(['c-tn']);
    await user.click(within(dialog).getByRole('button', { name: 'application' }));
    expect(within(dialog).queryByText(/^ssh /)).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'intégré' }));
    await user.click(within(dialog).getByRole('button', { name: /ouvrir/ }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'POST')).toHaveLength(2);
    });
    expect(calls.filter((c) => c.method === 'POST')[1]?.body).toEqual({ account: 'root', asset: 'web-01', mode: 'telnet' });
  });

  it('opens the connection window for an asset named in the address', async () => {
    server();
    renderApp('/terminal?asset=WEB-01');
    expect(await screen.findByRole('dialog', { name: 'se connecter à web-01' })).toBeInTheDocument();
  });

  it('lists desktops, databases and clusters in the same tree, each opening in a tab', async () => {
    const all: Fixture = {
      ...targets,
      assets: [
        ...targets.assets,
        { id: 'a-win', name: 'win-01', address: '10.0.2.1', platform: 'windows', node_id: 'n-prod', ssh_port: 22, accounts: [],
          access: [{ protocol: 'rdp', port: 3389, accounts: [account('c-adm', 'Administrator', ['connect'])] }] },
        { id: 'a-sql', name: 'pgsql-01', address: '10.0.1.6', platform: 'postgresql', node_id: 'n-db', ssh_port: 22, accounts: [],
          access: [{ protocol: 'postgresql', port: 5432, accounts: [account('c-app', 'app', ['connect'])] }] },
        { id: 'a-redis', name: 'cache-01', address: '10.0.1.7', platform: 'redis', node_id: 'n-db', ssh_port: 22, accounts: [],
          access: [{ protocol: 'redis', port: 6379, accounts: [account('c-def', 'default', ['connect'])] }] },
      ],
    };
    const calls = server(all);
    const user = userEvent.setup();
    renderApp('/terminal');
    const tree = await screen.findByRole('tree', { name: 'mes accès' });
    openPanel();
    // One tree, whatever the protocol, each asset with the icon of its kind.
    expect(within(tree).getByRole('img', { name: 'Windows' })).toBeInTheDocument();
    expect(within(tree).getByRole('img', { name: 'PostgreSQL' })).toBeInTheDocument();
    expect(within(tree).getByRole('img', { name: 'Redis' })).toBeInTheDocument();
    expect(within(tree).getAllByRole('img', { name: 'Linux' })).toHaveLength(4);

    // A desktop opens in a tab of its own, with a ticket of mode rdp.
    await user.dblClick(within(tree).getByText('win-01'));
    let dialog = screen.getByRole('dialog', { name: 'se connecter à win-01' });
    expect(within(dialog).getByRole('tab', { name: 'RDP · bureau' })).toHaveAttribute('aria-selected', 'true');
    expect(within(dialog).queryByRole('tab', { name: /SSH/ })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: /ouvrir/ }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'POST' && (c.body as { mode?: string }).mode === 'rdp')).toBe(true);
    });
    expect(screen.getByRole('tab', { name: /Administrator@win-01\s*RDP/ })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByRole('toolbar', { name: /bureau/i })).toBeInTheDocument();

    // A database opens the SQL workbench in the next tab.
    await user.dblClick(within(tree).getByText('pgsql-01'));
    dialog = screen.getByRole('dialog', { name: 'se connecter à pgsql-01' });
    expect(within(dialog).getByRole('tab', { name: 'atelier SQL' })).toHaveAttribute('aria-selected', 'true');
    await user.click(within(dialog).getByRole('button', { name: /ouvrir/ }));
    await waitFor(() => {
      expect(FakeSocket.all.some((w) => w.url.endsWith('/sql/ws'))).toBe(true);
    });
    expect(screen.getByRole('tab', { name: /app@pgsql-01\s*SQL/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getAllByRole('tab', { name: /@/ })).toHaveLength(2);

    // Redis has no client in the browser: the window asks for a token for the client of the computer.
    await user.dblClick(within(tree).getByText('cache-01'));
    dialog = screen.getByRole('dialog', { name: 'se connecter à cache-01' });
    expect(within(dialog).getByRole('tab', { name: /Redis/ })).toHaveAttribute('aria-selected', 'true');
    expect(within(dialog).queryByRole('button', { name: /ouvrir/ })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Obtenir un jeton' }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'POST' && c.path.endsWith('/database-tokens'))).toBe(true);
    });
    expect(calls.find((c) => c.path.endsWith('/database-tokens'))?.body).toEqual({ asset: 'cache-01', account: 'default', ttl_minutes: 480 });
  });
});
