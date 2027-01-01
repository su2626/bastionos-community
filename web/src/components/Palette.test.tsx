// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const ADMIN = ['assets:read', 'accounts:read', 'members:read', 'groups:read', 'policies:read', 'sessions:read', 'audit:read'];
const targets = {
  assets: [
    { id: 'a1', name: 'prd-pg-01', address: '10.2.1.24', platform: 'linux', tags: [], ssh_port: 22, accounts: [{ id: 'c1', username: 'postgres', credential_type: 'password', privileged: false, actions: ['connect'] }] },
    { id: 'a2', name: 'files-01', address: '10.2.1.30', platform: 'linux', tags: [], ssh_port: 22, accounts: [{ id: 'c2', username: 'drop', credential_type: 'password', privileged: false, actions: ['upload'] }] },
  ],
  nodes: [],
  truncated: false,
  ssh_gateway: { port: 2222 },
};

function serve(ui_theme: 'amber' | 'classic' = 'amber') {
  fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme, terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: ADMIN } })),
    on('GET', `/orgs/${ORG.id}/my-targets`, () => ({ status: 200, body: targets })),
    on('GET', /.*/, () => ({ status: 200, body: { items: [], total: 0, platforms: {}, nodes: [], assets: [], truncated: false } })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
  delete document.documentElement.dataset.theme;
  delete document.documentElement.dataset.skin;
});

describe('command palette', () => {
  it('opens with Ctrl+K, finds a page without its accents and goes there', async () => {
    serve();
    const user = userEvent.setup();
    renderApp('/');
    await screen.findByRole('heading', { name: 'Mes accès' });
    await user.keyboard('{Control>}k{/Control}');
    const box = screen.getByRole('combobox', { name: 'Aller à, se connecter' });
    expect(box).toHaveFocus();
    await user.type(box, 'regles');
    const options = within(screen.getByRole('listbox', { name: 'résultats' })).getAllByRole('option');
    expect(options).toHaveLength(1);
    expect(options[0]).toHaveTextContent('Règles d’accès');
    await user.keyboard('{Enter}');
    expect(screen.queryByRole('dialog', { name: 'Aller à, se connecter' })).not.toBeInTheDocument();
    expect(await screen.findByRole('heading', { name: 'Règles d’accès' })).toBeInTheDocument();
  });

  it('leaves Ctrl+K to the remote shell inside a web terminal', async () => {
    serve();
    const user = userEvent.setup();
    renderApp('/');
    await screen.findByRole('heading', { name: 'Mes accès' });
    const term = document.createElement('div');
    term.className = 'webterm';
    const input = document.createElement('textarea');
    term.append(input);
    document.body.append(term);
    input.focus();
    await user.keyboard('{Control>}k{/Control}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    term.remove();
  });

  it('offers the assets the caller may open a shell on, with their first account', async () => {
    serve('classic');
    const user = userEvent.setup();
    renderApp('/');
    await user.click(await screen.findByRole('button', { name: 'Aller à, se connecter' }));
    await user.type(screen.getByRole('combobox'), '10.2.1');
    expect(await screen.findByRole('option', { name: /postgres@prd-pg-01/ })).toHaveTextContent('10.2.1.24');
    // files-01 allows files only: no shell to offer.
    expect(screen.queryByRole('option', { name: /files-01/ })).not.toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
});
