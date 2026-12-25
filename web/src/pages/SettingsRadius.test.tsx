// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const off = {
  enabled: false,
  active: false,
  servers: [],
  has_secret: false,
  nas_identifier: 'bastionos',
  timeout_seconds: 5,
  user_attribute: 'username',
};

function server(permissions: string[], extra: Parameters<typeof fakeServer>[0]) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } })),
    ...extra,
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('RADIUS settings', () => {
  it('turns RADIUS on with two servers and a secret, which is not kept in the form', async () => {
    const calls = server(['installation:organizations:read', 'installation:users:read', 'installation:users:write'], [
      on('GET', '/installation/radius', () => ({ status: 200, body: off })),
      on('PUT', '/installation/radius', (c: Call) => ({
        status: 200,
        body: { ...(c.body as object), active: true, has_secret: true, updated_at: '2026-11-25T10:00:00Z', updated_by: 'alice' },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/settings?s=radius');
    expect(await screen.findByText('Second facteur RADIUS')).toBeInTheDocument();
    const save = screen.getByRole('button', { name: 'enregistrer' });
    await user.click(screen.getByLabelText('Demander le code du jeton à la connexion'));
    // On, without a server nor a secret: not yet.
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText('Serveurs'), 'radius1.corp.example{enter}radius2.corp.example:1645');
    await user.type(screen.getByLabelText('Secret partagé'), 'short');
    expect(screen.getByText('Entre 16 et 128 caractères.')).toBeInTheDocument();
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText('Secret partagé'), '-but-long-enough');
    await user.selectOptions(screen.getByLabelText('Nom envoyé (User-Name)'), 'email');
    await user.click(save);
    expect(await screen.findByText('actif')).toBeInTheDocument();
    const put = calls.find((c) => c.method === 'PUT');
    expect(put?.body).toEqual({
      enabled: true,
      servers: ['radius1.corp.example', 'radius2.corp.example:1645'],
      secret: 'short-but-long-enough',
      nas_identifier: 'bastionos',
      timeout_seconds: 5,
      user_attribute: 'email',
    });
    expect(screen.getByLabelText('Secret partagé')).toHaveValue('');
    expect(screen.getByLabelText('Secret partagé')).toHaveAttribute('placeholder', 'enregistré, laisser vide pour le garder');
  });

  it('asks for the shared secret again for another server, not for the same ones', async () => {
    server(['installation:organizations:read', 'installation:users:read', 'installation:users:write'], [
      on('GET', '/installation/radius', () => ({
        status: 200, body: { ...off, enabled: true, active: true, servers: ['r1.corp.example:1812', 'r2.corp.example:1812'], has_secret: true },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/settings?s=radius');
    const servers = await screen.findByLabelText('Serveurs');
    const save = screen.getByRole('button', { name: 'enregistrer' });
    await user.clear(servers);
    await user.type(servers, 'r2.corp.example{enter}r1.corp.example:1812');
    expect(save).toBeEnabled();
    await user.type(servers, '{enter}r3.corp.example');
    expect(screen.getByText('La destination change : ressaisissez le secret.')).toBeInTheDocument();
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText('Secret partagé'), 'another-long-enough');
    expect(save).toBeEnabled();
  });

  it('is read only without the right to manage users, and says when the license closes it', async () => {
    server(['installation:organizations:read', 'installation:users:read'], [
      on('GET', '/installation/radius', () => ({ status: 200, body: { ...off, enabled: true, servers: ['radius.corp:1812'], has_secret: true } })),
    ]);
    renderApp('/settings?s=radius');
    expect(await screen.findByText(/Lecture seule/)).toBeInTheDocument();
    expect(screen.getByText(/La licence n’ouvre pas RADIUS/)).toBeInTheDocument();
    expect(screen.getByLabelText('Serveurs')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'enregistrer' })).toBeNull();
  });
});
