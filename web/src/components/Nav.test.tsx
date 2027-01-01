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

function serve(permissions: string[]) {
  fakeServer([on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })), orgs, perms(permissions), quiet]);
}

const nav = () => screen.getByRole('navigation', { name: 'navigation de la console' });
const entries = () => within(nav()).getAllByRole('link').map((a) => a.querySelector('.lb')?.textContent);
const tabs = () => within(screen.getByRole('navigation', { name: 'Pages liées' })).getAllByRole('link').map((a) => a.textContent);
const space = (name: string) => within(screen.getByRole('group', { name: 'espaces' })).getByRole('button', { name });

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
  delete document.documentElement.dataset.theme;
});

describe('menu', () => {
  it('gives a user without admin rights the workspace only, without a choice of spaces', async () => {
    serve([]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Mes accès' });
    expect(screen.queryByRole('group', { name: 'espaces' })).not.toBeInTheDocument();
    expect(entries()).toEqual(['Mes accès', 'Terminal web', 'À approuver', 'Commandes ad hoc', 'Sessions partagées']);
    expect(within(nav()).getByRole('link', { name: /Terminal/ })).toHaveAttribute('target', '_blank');
  });

  it('shows each role by function its own pages only', async () => {
    // An operator (inventory, zones, connectors and relays with it): no identities, no policies, no audit space.
    serve(['organization:read', 'assets:read', 'assets:write', 'accounts:read', 'accounts:write', 'secrets:write']);
    renderApp('/admin/zones');
    await waitFor(() => {
      expect(entries()).toEqual(['Tableau de bord', 'Assets', 'Comptes', 'Réseau']);
    });
    expect(tabs()).toHaveLength(3);
    expect(screen.queryByRole('button', { name: 'Audit' })).not.toBeInTheDocument();
  });

  it('opens the console to a custom role without the inventory, on its first page, without tabs for one page', async () => {
    // Groups and the audit log only: no dashboard, no assets.
    serve(['organization:read', 'groups:read', 'audit:read']);
    renderApp('/admin');
    expect(await screen.findByRole('heading', { name: 'Groupes' })).toBeInTheDocument();
    expect(entries()).toEqual(['Groupes']);
    expect(screen.queryByRole('navigation', { name: 'Pages liées' })).not.toBeInTheDocument();
    expect(space('Audit')).toBeInTheDocument();
  });

  it('gives a supervisor the sessions and commands without the audit log', async () => {
    serve(['organization:read', 'members:read', 'assets:read', 'sessions:read', 'sessions:terminate', 'sessions:monitor', 'recordings:read']);
    renderApp('/admin/sessions');
    await waitFor(() => {
      expect(entries()).toEqual(['Sessions']);
    });
    expect(tabs()).toHaveLength(3);
  });

  it('keeps the entry open on each page behind its tabs', async () => {
    serve(ADMIN);
    const user = userEvent.setup();
    renderApp('/admin/users');
    expect(await screen.findByRole('navigation', { name: 'Pages liées' })).toBeInTheDocument();
    expect(within(nav()).getByRole('link', { name: 'Utilisateurs' })).toHaveClass('active');
    await user.click(within(screen.getByRole('navigation', { name: 'Pages liées' })).getByRole('link', { name: 'groupes' }));
    expect(await screen.findByRole('heading', { name: 'Groupes' })).toBeInTheDocument();
    expect(within(nav()).getByRole('link', { name: 'Utilisateurs' })).toHaveClass('active');
  });

  it('opens the space of the page, switches spaces and remembers it for shared pages', async () => {
    serve(ADMIN);
    const user = userEvent.setup();
    renderApp('/admin/users');
    await waitFor(() => {
      expect(space('Console')).toHaveAttribute('aria-pressed', 'true');
    });
    expect(entries()).toEqual(['Tableau de bord', 'Assets', 'Comptes', 'Réseau', 'Utilisateurs', 'Règles']);
    await user.click(space('Audit'));
    await waitFor(() => {
      expect(entries()).toEqual(['Vue d’ensemble', 'Sessions', 'Journal']);
    });
    expect(within(nav()).getByRole('link', { name: 'Vue d’ensemble' })).toHaveClass('active');

    // The settings belong to every space: the last one opened stays.
    await user.click(screen.getByRole('button', { name: /Alice Martin/ }));
    await user.click(screen.getByRole('link', { name: 'Paramètres' }));
    expect(space('Audit')).toHaveAttribute('aria-pressed', 'true');
    expect(JSON.parse(localStorage.getItem(`bastionos.nav.${USER}`) ?? '{}')).toEqual({ space: 'audit' });
  });

  it('folds a section to its name', async () => {
    serve(ADMIN);
    const user = userEvent.setup();
    renderApp('/admin/users');
    const section = await screen.findByRole('button', { name: 'Ressources' });
    await user.click(section);
    expect(section).toHaveAttribute('aria-expanded', 'false');
    expect(within(nav()).queryByRole('link', { name: 'Assets' })).not.toBeInTheDocument();
  });

  it('folds to the symbols with the button or g m, and remembers it', async () => {
    serve(ADMIN);
    const user = userEvent.setup();
    localStorage.setItem(`bastionos.nav.${USER}`, JSON.stringify({ space: 'console' }));
    renderApp('/settings');
    const fold = await screen.findByRole('button', { name: 'Afficher ou masquer le menu' });
    expect(nav()).not.toHaveClass('folded');
    await user.click(fold);
    expect(nav()).toHaveClass('folded');
    // Folded, each link keeps its name for screen readers and as a tooltip.
    expect(within(nav()).getByRole('link', { name: 'Assets' })).toHaveAttribute('title', 'Assets');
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
      expect(space('Audit')).toHaveAttribute('aria-pressed', 'true');
    });
    await user.keyboard('g1');
    expect(await screen.findByRole('heading', { name: 'Mes accès' })).toBeInTheDocument();
  });

  it('lists the keyboard shortcuts from the menu of the user', async () => {
    serve([]);
    const user = userEvent.setup();
    renderApp('/');
    await user.click(await screen.findByRole('button', { name: /Alice Martin/ }));
    await user.click(screen.getByRole('button', { name: 'Raccourcis clavier' }));
    expect(screen.getByRole('dialog', { name: 'Raccourcis clavier' })).toHaveTextContent('ctrl k');
  });
});
