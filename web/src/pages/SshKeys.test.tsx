// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as download from '../lib/download';
import { renderApp } from '../test/render';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
  vi.restoreAllMocks();
});

const ID = '7c9e6679-7425-40de-944b-e07fc1f90ae7';

function server(names: string[], refuse?: { status: number; code: string }) {
  const key = (name: string, i: number) => ({
    id: i ? `${ID.slice(0, -1)}${String(i)}` : ID,
    name,
    public_key: 'ssh-ed25519 AAAA',
    fingerprint: `SHA256:empreinte-${name}`,
    created_at: '2026-12-16T10:00:00Z',
  });
  let items = names.map(key);
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    on('GET', '/me/ssh-keys', () => ({ status: 200, body: { items, ssh_gateway: { host: 'bastion.example', port: 2222 } } })),
    on('POST', '/me/ssh-keys', (c) => {
      if (refuse) return { status: refuse.status, body: { code: refuse.code, title: 'refused', status: refuse.status } };
      const k = key((c.body as { name?: string }).name ?? 'commentaire', 0);
      items = [k];
      return { status: 201, body: k };
    }),
    on('DELETE', `/me/ssh-keys/${ID}`, () => {
      items = [];
      return { status: 204 };
    }),
  ]);
}

describe('SSH keys in the settings', () => {
  it('generates a key, keeps the private half in the browser, then removes the key', async () => {
    const save = vi.spyOn(download, 'downloadFile').mockImplementation(() => undefined);
    const calls = server([]);
    const user = userEvent.setup();
    renderApp('/settings?s=sshkeys');
    expect(await screen.findByText('aucune clé')).toBeInTheDocument();
    await user.type(screen.getByLabelText('nom'), 'portable');
    await user.click(screen.getByRole('button', { name: 'générer et télécharger' }));
    expect(await screen.findByText(/bastionos-portable\.key/, { selector: 'p' })).toBeInTheDocument();
    expect(screen.getByText('ssh -i ~/.ssh/bastionos-portable.key -p 2222 alice@bastion.example')).toBeInTheDocument();

    expect(save).toHaveBeenCalledTimes(1);
    const [file, name] = save.mock.calls[0] ?? [];
    expect(name).toBe('bastionos-portable.key');
    expect(await file?.text()).toMatch(/^-----BEGIN OPENSSH PRIVATE KEY-----\n/);
    const sent = JSON.stringify(calls.filter((c) => c.method === 'POST').map((c) => c.body));
    expect(sent).toContain('ssh-ed25519 ');
    expect(sent).not.toContain('PRIVATE');

    await user.click(screen.getByRole('button', { name: 'c’est rangé' }));
    expect(screen.queryByText(/bastionos-portable\.key/)).not.toBeInTheDocument();
    const list = screen.getByRole('list', { name: 'clés SSH' });
    expect(within(list).getByText('SHA256:empreinte-portable')).toBeInTheDocument();
    await user.click(within(list).getByRole('button', { name: 'retirer' }));
    await user.click(within(list).getByRole('button', { name: 'retirer « portable » ?' }));
    expect(await screen.findByText('aucune clé')).toBeInTheDocument();
  });

  it('takes a pasted public key, named by its comment', async () => {
    const calls = server([]);
    const user = userEvent.setup();
    renderApp('/settings?s=sshkeys');
    await user.click(await screen.findByRole('radio', { name: 'coller une clé publique' }));
    await user.type(screen.getByLabelText('clé publique'), 'ssh-ed25519 AAAA moi@portable');
    await user.click(screen.getByRole('button', { name: 'ajouter' }));
    expect(await screen.findByText('ssh -p 2222 alice@bastion.example')).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ public_key: 'ssh-ed25519 AAAA moi@portable' });
    expect(screen.getByLabelText('clé publique')).toHaveValue('');
  });

  it('says so when a private key was pasted', async () => {
    server([], { status: 400, code: 'PRIVATE_KEY_GIVEN' });
    const user = userEvent.setup();
    renderApp('/settings?s=sshkeys');
    await user.click(await screen.findByRole('radio', { name: 'coller une clé publique' }));
    await user.type(screen.getByLabelText('clé publique'), 'x');
    await user.click(screen.getByRole('button', { name: 'ajouter' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('C’est une clé privée');
  });

  it('downloads nothing when the server refuses the key', async () => {
    const save = vi.spyOn(download, 'downloadFile').mockImplementation(() => undefined);
    server([], { status: 409, code: 'TOO_MANY_SSH_KEYS' });
    const user = userEvent.setup();
    renderApp('/settings?s=sshkeys');
    await user.type(await screen.findByLabelText('nom'), 'portable');
    await user.click(screen.getByRole('button', { name: 'générer et télécharger' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Nombre maximal');
    expect(save).not.toHaveBeenCalled();
  });

  it('offers ssh-keygen when the browser cannot make a key', async () => {
    vi.spyOn(crypto.subtle, 'generateKey').mockRejectedValueOnce(new DOMException('no', 'NotSupportedError'));
    const calls = server([]);
    const user = userEvent.setup();
    renderApp('/settings?s=sshkeys');
    await user.type(await screen.findByLabelText('nom'), 'portable');
    await user.click(screen.getByRole('button', { name: 'générer et télécharger' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('ssh-keygen -t ed25519');
    expect(calls.some((c) => c.method === 'POST')).toBe(false);
  });

  it('adds no more than the server takes', async () => {
    server(Array.from({ length: 20 }, (_, i) => `k${String(i)}`));
    renderApp('/settings?s=sshkeys');
    await waitFor(() => {
      expect(screen.getByText(/20 \/ 20/)).toBeInTheDocument();
    });
    expect(screen.queryByRole('form', { name: 'nouvelle clé' })).not.toBeInTheDocument();
  });
});
