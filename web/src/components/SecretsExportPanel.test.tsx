// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;

function server(perms: string[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [] } })),
    on('GET', new RegExp(`^${base}/(nodes|assets|accounts|account-templates|members|groups|zones)`), () => ({ status: 200, body: { items: [] } })),
    ...extra,
  ]);
}

const posted = (calls: Call[]) => calls.filter((c) => c.method === 'POST' && c.path === `${base}/account-exports`);

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('export of the accounts with their secrets', () => {
  it('asks for the passphrase twice and downloads the encrypted file', async () => {
    const calls = server(['accounts:read', 'secrets:export'], [
      on('POST', `${base}/account-exports`, () => ({ status: 200, raw: 'pgp', type: 'application/octet-stream' })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/accounts');
    await user.click(await screen.findByRole('button', { name: 'exporter avec les secrets' }));
    await user.type(screen.getByLabelText('phrase de passe'), 'short');
    expect(screen.getByText('12 caractères au moins.')).toBeInTheDocument();
    await user.type(screen.getByLabelText('phrase de passe'), ' but long now');
    await user.type(screen.getByLabelText('phrase de passe, à nouveau'), 'different!!!!');
    expect(screen.getByText('Les deux phrases de passe diffèrent.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'exporter' })).toBeDisabled();
    await user.clear(screen.getByLabelText('phrase de passe, à nouveau'));
    await user.type(screen.getByLabelText('phrase de passe, à nouveau'), 'short but long now');
    // The code of the authenticator app, each time.
    expect(screen.getByRole('button', { name: 'exporter' })).toBeDisabled();
    await user.type(screen.getByLabelText('code MFA'), '123 456');
    await user.click(screen.getByRole('button', { name: 'exporter' }));
    await waitFor(() => { expect(posted(calls)).toHaveLength(1); });
    expect(posted(calls)[0]?.body).toEqual({ passphrase: 'short but long now', code: '123456' });
    expect(await screen.findByText('Fichier téléchargé.')).toBeInTheDocument();
    expect(screen.getByLabelText('code MFA')).toHaveValue('');
  });

  it('says to set up an authenticator app when the member has none', async () => {
    server(['accounts:read', 'secrets:export'], [
      on('POST', `${base}/account-exports`, () => ({
        status: 403,
        body: { type: 'about:blank', title: 'Authenticator app required', status: 403, code: 'MFA_REQUIRED' },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/accounts');
    await user.click(await screen.findByRole('button', { name: 'exporter avec les secrets' }));
    await user.type(screen.getByLabelText('phrase de passe'), 'long enough passphrase');
    await user.type(screen.getByLabelText('phrase de passe, à nouveau'), 'long enough passphrase');
    await user.type(screen.getByLabelText('code MFA'), '123456');
    await user.click(screen.getByRole('button', { name: 'exporter' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Activez d’abord une application d’authentification');
  });

  it('is offered only to those holding secrets:export', async () => {
    server(['accounts:read', 'accounts:write', 'secrets:write']);
    renderApp('/admin/accounts');
    expect(await screen.findByRole('button', { name: /nouveau|new/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'exporter avec les secrets' })).not.toBeInTheDocument();
  });
});
