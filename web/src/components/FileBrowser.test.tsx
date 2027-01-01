// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DemoFiles } from '../demo/files';
import { fakeServer, on, ORG } from '../test/server';
import { folderHandle, type Tree } from '../test/localfs';
import { FileBrowser, type FileTarget } from './FileBrowser';

// Tested on its own; it needs the signed-in user.
vi.mock('./Watermark', () => ({ Watermark: () => null }));

/** A gateway in front of the demo's SFTP server. */
class Gateway {
  static actions: string[] = [];
  /** What db-01 allows. */
  static peerActions: string[] = [];
  /** The open sessions, by asset. */
  static open = new Map<string, Gateway>();
  static requests: Record<string, unknown>[] = [];
  static delay = 0;
  /** Uploads overwrite in place. */
  static inPlace = false;
  binaryType = 'blob';
  bufferedAmount = 0;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string | ArrayBuffer }) => void) | null = null;
  onclose: (() => void) | null = null;
  readonly files = new DemoFiles('/home/ops', (m) => { this.say(m); }, (b) => this.onmessage?.({ data: b }), { delay: Gateway.delay });
  constructor() {
    setTimeout(() => this.onopen?.(), 0);
  }
  say(m: unknown) {
    const accept = Gateway.inPlace && (m as { type: string }).type === 'accept';
    this.onmessage?.({ data: JSON.stringify(accept ? { ...(m as object), in_place: true } : m) });
  }
  send(data: string | ArrayBuffer) {
    if (typeof data !== 'string') {
      if (Gateway.inPlace) return; // never ends by itself
      this.files.binary(new Uint8Array(data));
      return;
    }
    const m = JSON.parse(data) as Record<string, unknown>;
    if (m.type === 'start') {
      const asset = m.ticket as string;
      Gateway.open.set(asset, this);
      this.say({ type: 'ready', connection: 'c', mode: 'sftp', home: '/home/ops', link: this.files.link, actions: asset === 'web-01' ? Gateway.actions : Gateway.peerActions });
    }
    else {
      Gateway.requests.push(m);
      this.files.request(m);
    }
  }
  close() {
    for (const [k, g] of Gateway.open) if (g === this) Gateway.open.delete(k);
    this.files.dispose();
  }
}

const of = (type: string) => Gateway.requests.filter((r) => r.type === type).map((r) => Object.fromEntries(Object.entries(r).filter(([k]) => k !== 'id' && k !== 'type')));

async function open(actions = ['upload', 'download'], peers?: FileTarget[]) {
  Gateway.actions = actions;
  const user = userEvent.setup();
  const view = render(<FileBrowser org={ORG.id} account="ops" asset="web-01" attempt={0} {...(peers ? { peers } : {})} onState={() => undefined} />);
  const server = await screen.findByRole('region', { name: 'fichiers du serveur' });
  await within(server).findByRole('treeitem', { name: /README\.md/ });
  return { user, view, server, here: screen.getByRole('region', { name: 'fichiers de ce poste' }), row: (name: RegExp) => within(server).getByRole('treeitem', { name }) };
}

const file = (name: string, text = 'abc') => new File([text], name);
const add = (files: File[]) => { fireEvent.change(document.querySelector('input[type=file][multiple]') as HTMLInputElement, { target: { files } }); };

describe('file browser', () => {
  beforeEach(() => {
    Gateway.requests = [];
    Gateway.delay = 0;
    Gateway.inPlace = false;
    Gateway.open.clear();
    Gateway.peerActions = ['upload', 'download'];
    vi.stubGlobal('WebSocket', Gateway);
    fakeServer([on('POST', `/orgs/${ORG.id}/terminal-tickets`, (r) => {
      const { asset } = r.body as { asset: string };
      return { status: 201, body: { ticket: asset, asset_name: asset, account_username: 'ops' } };
    })]);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('sends the files of this computer to the folder on screen, and shows them there', async () => {
    const { user, here, server } = await open();
    expect(within(here).getByText('Glissez des fichiers ou des dossiers ici')).toBeInTheDocument();
    const send = screen.getByRole('button', { name: 'déposer sur le serveur' });
    expect(send).toBeDisabled();
    add([file('new.txt'), file('other.txt')]);
    await user.click(await within(here).findByRole('treeitem', { name: /new\.txt/ }));
    await user.click(send);
    expect(await within(server).findByRole('treeitem', { name: /new\.txt/ })).toBeInTheDocument();
    expect(of('put')).toEqual([{ path: '/home/ops/new.txt', size: 3 }]);
    expect(await screen.findByText(/^terminé/)).toBeInTheDocument();
  });

  it('asks before it replaces a file', async () => {
    const { user, here } = await open();
    add([file('README.md'), file('deploy.yml'), file('plain.txt')]);
    const first = await within(here).findByRole('treeitem', { name: /README/ });
    await user.click(first);
    fireEvent.keyDown(within(here).getByRole('tree'), { key: 'a', ctrlKey: true });
    await user.click(screen.getByRole('button', { name: 'déposer sur le serveur' }));
    let dialog = await screen.findByRole('dialog', { name: 'deploy.yml existe déjà' });
    // Another one is there already: the answer may serve for it too.
    expect(within(dialog).getByRole('checkbox', { name: 'faire de même pour les suivants' })).not.toBeChecked();
    await user.click(within(dialog).getByRole('button', { name: 'ignorer' }));
    dialog = await screen.findByRole('dialog', { name: 'README.md existe déjà' });
    expect(within(dialog).queryByRole('checkbox')).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'garder les deux' }));
    await waitFor(() => {
      expect(of('put').map((r) => r.path)).toEqual(['/home/ops/plain.txt', '/home/ops/README (2).md']);
    });
  });

  it('downloads into the folder opened on this computer', async () => {
    const disk: Tree = { projet: { 'notes.txt': 'n' } };
    vi.stubGlobal('showDirectoryPicker', () => Promise.resolve(folderHandle('travail', disk)));
    const { user, here, server, row } = await open();
    await user.click(within(here).getAllByRole('button', { name: 'ouvrir un dossier' })[0] as HTMLElement);
    await user.dblClick(await within(here).findByRole('treeitem', { name: /projet/ }));
    expect(await within(here).findByRole('treeitem', { name: /notes\.txt/ })).toBeInTheDocument();
    // A double click on a file sends it to the other side.
    await user.dblClick(row(/README\.md/));
    expect(await within(here).findByRole('treeitem', { name: /README\.md/ })).toBeInTheDocument();
    expect(Object.keys(disk.projet as Tree)).toEqual(['notes.txt', 'README.md']);
    expect(within(server).getAllByRole('treeitem').length).toBeGreaterThan(3);
  });

  it('opens folders in place, goes into them, and types a path', async () => {
    const { user, server, row } = await open();
    const tree = within(server).getByRole('tree');
    await user.click(row(/scripts/));
    fireEvent.keyDown(tree, { key: 'ArrowRight' });
    expect(await within(server).findByRole('treeitem', { name: /deploy\.sh/ })).toHaveAttribute('aria-level', '2');
    fireEvent.keyDown(tree, { key: 'ArrowLeft' });
    await waitFor(() => {
      expect(within(server).queryByRole('treeitem', { name: /deploy\.sh/ })).not.toBeInTheDocument();
    });
    fireEvent.keyDown(tree, { key: 'Enter' });
    await within(server).findByRole('treeitem', { name: /deploy\.sh/ });
    await user.click(within(server).getByRole('button', { name: 'home' }));
    await within(server).findByRole('treeitem', { name: /ops/ });
    await user.click(within(server).getByRole('button', { name: 'chemin' }));
    const path = within(server).getByRole('textbox', { name: 'chemin' });
    await user.clear(path);
    await user.type(path, '/srv/www/{Enter}');
    await within(server).findByRole('treeitem', { name: /index\.html/ });
    // Hidden files on demand.
    await user.click(within(server).getByRole('button', { name: 'dossier personnel' }));
    await within(server).findByRole('treeitem', { name: /README/ });
    expect(within(server).queryByRole('treeitem', { name: /bashrc/ })).not.toBeInTheDocument();
    await user.click(within(server).getByRole('button', { name: 'fichiers cachés' }));
    expect(within(server).getByRole('treeitem', { name: /bashrc/ })).toBeInTheDocument();
  });

  it('creates, renames and deletes on the server', async () => {
    const { user, server, row } = await open();
    await user.click(within(server).getByRole('button', { name: 'nouveau dossier' }));
    await user.type(within(server).getByLabelText('nom du dossier'), '..{Enter}');
    expect(screen.getByRole('alert')).toHaveTextContent('Nom invalide');
    await user.click(within(server).getByRole('button', { name: 'nouveau dossier' }));
    await user.type(within(server).getByLabelText('nom du dossier'), 'neuf{Enter}');
    await user.click(await within(server).findByRole('treeitem', { name: /neuf/ }));
    fireEvent.keyDown(within(server).getByRole('tree'), { key: 'F2' });
    const name = within(server).getByLabelText('nouveau nom de neuf');
    await user.clear(name);
    await user.type(name, 'vieux{Enter}');
    await within(server).findByRole('treeitem', { name: /vieux/ });
    expect(of('rename')).toEqual([{ path: '/home/ops/neuf', to: '/home/ops/vieux' }]);

    // Delete: from the menu, after a confirmation, with what the folder holds.
    fireEvent.contextMenu(row(/releases/));
    await user.click(await screen.findByRole('menuitem', { name: 'supprimer' }));
    const dialog = screen.getByRole('dialog', { name: 'Supprimer releases ?' });
    expect(of('remove')).toEqual([]);
    await user.click(within(dialog).getByRole('button', { name: 'supprimer' }));
    await waitFor(() => {
      expect(within(server).queryByRole('treeitem', { name: /releases/ })).not.toBeInTheDocument();
    });
    expect(of('remove')).toHaveLength(3);
    expect(of('rmdir').at(-1)).toEqual({ path: '/home/ops/releases' });
  });

  it('drags from the server to this computer, and stops a transfer', async () => {
    // Long enough to be stopped, however slow the machine.
    Gateway.delay = 50;
    const { user, server, here } = await open();
    await user.dblClick(within(server).getByRole('treeitem', { name: /backups/ }));
    const big = await within(server).findByRole('treeitem', { name: /^app-2026-12-28/ });
    const dataTransfer = { types: [], setData: () => undefined, effectAllowed: '', dropEffect: '' };
    fireEvent.dragStart(big, { dataTransfer });
    fireEvent.drop(here, { dataTransfer });
    await user.click(await screen.findByRole('button', { name: /^arrêter app-2026-12-28/ }));
    expect(await screen.findByText('Arrêté.')).toBeInTheDocument();
    expect(of('cancel')).toHaveLength(1);
    expect(screen.getByRole('button', { name: /^recommencer app-2026-12-28/ })).toBeInTheDocument();
  });

  it('asks before it stops an upload that overwrites in place', async () => {
    Gateway.inPlace = true;
    const { user, here } = await open();
    add([file('new.txt')]);
    await user.dblClick(await within(here).findByRole('treeitem', { name: /new\.txt/ }));
    const stop = await screen.findByRole('button', { name: 'arrêter new.txt' });
    await waitFor(() => { expect(of('put')).toHaveLength(1); });
    await new Promise((r) => setTimeout(r, 20));
    await user.click(stop);
    await user.click(within(screen.getByRole('dialog', { name: 'Arrêter new.txt ?' })).getByRole('button', { name: 'continuer' }));
    expect(of('cancel')).toHaveLength(0);
    await user.click(stop);
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'arrêter' }));
    expect(await screen.findByText('Arrêté.')).toBeInTheDocument();
    expect(of('cancel')).toHaveLength(1);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  const PEERS = [{ account: 'ops', asset: 'db-01' }, { account: 'root', asset: 'db-01' }];
  const choose = async (user: ReturnType<typeof userEvent.setup>, name: string) => {
    await user.click(screen.getByRole('combobox', { name: /^choisir le côté gauche/ }));
    await user.click(await screen.findByRole('option', { name }));
  };

  it('copies from one asset to another, both ways', async () => {
    const { user, server, row } = await open(undefined, PEERS);
    await choose(user, 'ops@db-01');
    const left = await screen.findByRole('region', { name: 'fichiers de ops@db-01' });
    await user.click(await within(left).findByRole('treeitem', { name: /deploy\.yml/ }));
    await user.click(screen.getByRole('button', { name: 'copier vers ops@web-01' }));
    const dialog = await screen.findByRole('dialog', { name: 'deploy.yml existe déjà' });
    await user.click(within(dialog).getByRole('button', { name: 'garder les deux' }));
    await within(server).findByRole('treeitem', { name: /deploy \(2\)\.yml/ });
    expect(of('copy')).toEqual([{ path: '/home/ops/deploy (2).yml', link: Gateway.open.get('db-01')?.files.link, source: '/home/ops/deploy.yml' }]);
    // Back, by a drag.
    const dataTransfer = { types: [], setData: () => undefined, effectAllowed: '', dropEffect: '' };
    fireEvent.dragStart(row(/deploy \(2\)/), { dataTransfer });
    fireEvent.drop(left, { dataTransfer });
    await within(left).findByRole('treeitem', { name: /deploy \(2\)\.yml/ });
    expect(of('put')).toEqual([]);
    expect(of('get')).toEqual([]);
    // What the server's pane does, this one does too.
    await user.click(within(left).getByRole('button', { name: 'nouveau dossier' }));
    await user.type(within(left).getByLabelText('nom du dossier'), 'neuf{Enter}');
    await within(left).findByRole('treeitem', { name: /neuf/ });
    expect(within(server).queryByRole('treeitem', { name: /neuf/ })).not.toBeInTheDocument();
    // This computer again: the other session ends.
    await choose(user, 'Ce poste');
    expect(await screen.findByRole('region', { name: 'fichiers de ce poste' })).toBeInTheDocument();
    expect([...Gateway.open.keys()]).toEqual(['web-01']);
  });

  it('keeps the other asset while a copy needs it, and says when its session ends', async () => {
    Gateway.delay = 50;
    const { user } = await open(undefined, PEERS);
    await choose(user, 'ops@db-01');
    const left = await screen.findByRole('region', { name: 'fichiers de ops@db-01' });
    await user.dblClick(await within(left).findByRole('treeitem', { name: /backups/ }));
    await user.dblClick(await within(left).findByRole('treeitem', { name: /^app-2026-12-28/ }));
    const stop = await screen.findByRole('button', { name: /^arrêter app-2026-12-28/ });
    expect(screen.getByRole('combobox', { name: /^choisir le côté gauche/ })).toBeDisabled();
    await user.click(stop);
    expect(await screen.findByText('Arrêté.')).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: /^choisir le côté gauche/ })).toBeEnabled();
    act(() => { Gateway.open.get('db-01')?.say({ type: 'exit', reason: 'terminated' }); });
    expect(within(left).queryByRole('tree')).not.toBeInTheDocument();
    await user.click(within(left).getByRole('button', { name: 'se reconnecter' }));
    expect(await within(left).findByRole('treeitem', { name: /README/ })).toBeInTheDocument();
  });

  it('copies only where both assets allow it', async () => {
    Gateway.peerActions = ['download'];
    const { user } = await open(undefined, PEERS);
    await choose(user, 'ops@db-01');
    const left = await screen.findByRole('region', { name: 'fichiers de ops@db-01' });
    await within(left).findByText('téléchargement seul');
    expect(screen.getByRole('button', { name: 'copier vers ops@web-01' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'copier vers ops@db-01' })).not.toBeInTheDocument();
    expect(within(left).queryByRole('button', { name: 'nouveau dossier' })).not.toBeInTheDocument();
  });

  it('offers only what the access policies allow', async () => {
    const { server, row } = await open(['upload']);
    expect(within(server).getByText('dépôt seul')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'télécharger' })).not.toBeInTheDocument();
    fireEvent.contextMenu(row(/README/));
    expect(await screen.findByRole('menuitem', { name: 'renommer' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'télécharger' })).not.toBeInTheDocument();
  });
});
