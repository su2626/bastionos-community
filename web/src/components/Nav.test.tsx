// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const USER = sessionInfo().user.id;
const orgs = on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } }));
const perms = (permissions: string[]) => on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } }));
const ADMIN = ['assets:read', 'accounts:read', 'members:read', 'groups:read', 'policies:read', 'sessions:read', 'audit:read'];
const quiet = on('GET', /.*/, () => ({ status: 200, body: { items: [], total: 0, platforms: {}, nodes: [], assets: [], truncated: false, assets_active: 0, assets_disabled: 0, assets_without_account: 0, accounts_active: 0, accounts_privileged: 0 } }));

function serve(permissions: string[], ui_theme: 'amber' | 'classic' = 'amber') {
  fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme, terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    orgs,
    perms(permissions),
    quiet,
  ]);
}

const nav = () => screen.getByRole('navigation', { name: 'navigation de la console' });
const codes = () => within(nav()).getAllByRole('link').map((a) => a.querySelector('b')?.textContent);

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
  delete document.documentElement.dataset.theme;
  delete document.documentElement.dataset.skin;
});

describe('console rail', () => {
  it('gives a user without admin rights the workspace only, without a selector', async () => {
    serve([]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Mes accès' });
    expect(within(nav()).queryByRole('group', { name: 'espaces' })).not.toBeInTheDocument();
    expect(codes()).toEqual(['ACC', 'TRM', 'BDD', 'ADH', 'PRT', 'APP', 'VAL', 'COX', 'PAR']);
    expect(within(nav()).getByRole('link', { name: /terminal/ })).toHaveAttribute('target', '_blank');
  });

  it('shows each role by function its own pages only', async () => {
    // An operator (inventory, zones, connectors and relays with it): no identities, no policies, no audit space.
    serve(['organization:read', 'assets:read', 'assets:write', 'accounts:read', 'accounts:write', 'secrets:write']);
    renderApp('/admin/assets');
    await waitFor(() => {
      expect(codes()).toEqual(['TAB', 'AST', 'CPT', 'ZON', 'CNX', 'RLS', 'PAR']);
    });
    expect(within(nav()).queryByRole('button', { name: 'AUD' })).not.toBeInTheDocument();
  });

  it('opens the console to a custom role without the inventory, on its first page', async () => {
    // Groups and the audit log only: no dashboard, no assets.
    serve(['organization:read', 'groups:read', 'audit:read']);
    renderApp('/admin');
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Groupes' })).toBeInTheDocument();
    });
    expect(codes()).toEqual(['GRP', 'PAR']);
    expect(within(nav()).getByRole('button', { name: 'AUD' })).toBeInTheDocument();
  });

  it('gives a supervisor the sessions and commands without the audit log', async () => {
    serve(['organization:read', 'members:read', 'assets:read', 'sessions:read', 'sessions:terminate', 'sessions:monitor', 'recordings:read']);
    renderApp('/admin/sessions');
    await waitFor(() => {
      expect(codes()).toEqual(['SES', 'CDE', 'RCH', 'PAR']);
    });
  });

  it('opens the space of the page, switches spaces and remembers it for shared pages', async () => {
    serve(ADMIN);
    const user = userEvent.setup();
    renderApp('/admin/users');
    await waitFor(() => {
      expect(within(nav()).getByRole('button', { name: 'CON' })).toHaveAttribute('aria-pressed', 'true');
    });
    expect(codes()).toEqual(['TAB', 'AST', 'CPT', 'ZON', 'CNX', 'RLS', 'UTI', 'GRP', 'POL', 'CMD', 'MSQ', 'PPR', 'PAR']);
    expect(within(nav()).getByText('Identités')).toBeInTheDocument();

    await user.click(within(nav()).getByRole('button', { name: 'AUD' }));
    await waitFor(() => {
      expect(codes()).toEqual(['TDB', 'SES', 'CDE', 'TRF', 'LOG', 'CHG', 'ACS', 'JRN', 'PAR']);
    });
    expect(within(nav()).getByRole('link', { name: /tableau/ })).toHaveClass('active');

    // The settings belong to every space: the last one opened stays.
    await user.click(within(nav()).getByRole('link', { name: /réglages/ }));
    expect(within(nav()).getByRole('button', { name: 'AUD' })).toHaveAttribute('aria-pressed', 'true');
    expect(JSON.parse(localStorage.getItem(`bastionos.nav.${USER}`) ?? '{}')).toEqual({ space: 'audit' });
  });

  it('folds to the codes with the button or g m, and remembers it', async () => {
    serve(ADMIN);
    const user = userEvent.setup();
    localStorage.setItem(`bastionos.nav.${USER}`, JSON.stringify({ space: 'console' }));
    renderApp('/settings');
    await screen.findByRole('button', { name: /replier/ });
    expect(nav()).not.toHaveClass('folded');
    await user.click(within(nav()).getByRole('button', { name: /replier/ }));
    expect(nav()).toHaveClass('folded');
    // Folded, each link keeps its name for screen readers and as a tooltip.
    expect(within(nav()).getByRole('link', { name: 'assets' })).toHaveAttribute('title', 'assets');
    expect(JSON.parse(localStorage.getItem(`bastionos.nav.${USER}`) ?? '{}')).toMatchObject({ collapsed: true });
    await user.keyboard('gm');
    expect(nav()).not.toHaveClass('folded');
  });

  it('switches spaces with g and a digit', async () => {
    serve(ADMIN);
    const user = userEvent.setup();
    renderApp('/');
    await screen.findByRole('heading', { name: 'Mes accès' });
    await user.keyboard('g3');
    await waitFor(() => {
      expect(within(nav()).getByRole('button', { name: 'AUD' })).toHaveAttribute('aria-pressed', 'true');
    });
    await user.keyboard('g1');
    expect(await screen.findByRole('heading', { name: 'Mes accès' })).toBeInTheDocument();
  });
});

describe('classic menu', () => {
  it('lists the spaces in the selector and folds to the codes', async () => {
    localStorage.setItem(`bastionos.nav.${USER}`, JSON.stringify({ collapsed: false }));
    serve(ADMIN, 'classic');
    const user = userEvent.setup();
    renderApp('/admin/policies');
    const spaces = await within(await screen.findByRole('navigation', { name: 'navigation de la console' })).findByRole('group', { name: 'espaces' });
    expect(screen.getByRole('navigation', { name: 'fil d’Ariane' }).textContent).toBe('Console/Contrôle d’accès/Règles d’accès');
    expect(within(spaces).getAllByRole('button').map((b) => b.getAttribute('aria-label'))).toEqual(['Espace de travail', 'Console', 'Audit']);
    expect(within(spaces).getByRole('button', { name: 'Console' })).toHaveAttribute('aria-pressed', 'true');
    await user.click(within(spaces).getByRole('button', { name: 'Audit' }));
    await waitFor(() => {
      expect(within(nav()).getAllByRole('link').map((a) => a.querySelector('.lb')?.textContent)).toEqual(['Tableau de bord d’audit', 'Sessions', 'Commandes', 'Transferts de fichiers', 'Connexions à BastionOS', 'Changements d’admin', 'Accès et demandes', 'Journal d’audit', 'Paramètres']);
    });

    await user.click(within(nav()).getByRole('button', { name: /replier/ }));
    expect(nav()).toHaveClass('folded');
    const link = within(nav()).getByRole('link', { name: 'Journal d’audit' });
    expect(link.querySelector('.lb')).toBeNull();
    expect(link.querySelector('.code')?.textContent).not.toBe('');
  });

  it('shows an asset page under its list in the breadcrumb', async () => {
    serve(ADMIN, 'classic');
    renderApp('/admin/assets/0193a9b0-0000-7000-8000-000000000999');
    await waitFor(() => {
      expect(screen.getByRole('navigation', { name: 'fil d’Ariane' }).textContent).toBe('Console/Ressources/Assets/Fiche');
    });
  });
});
