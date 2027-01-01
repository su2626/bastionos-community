// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from './test/server';
import { renderApp } from './test/render';

const unauthorized = { status: 401, body: { type: 'about:blank', title: 'Not authenticated', status: 401, code: 'UNAUTHENTICATED' } };
const orgs = on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } }));
const adminPerms = on('GET', `/orgs/${ORG.id}/permissions`, () => ({
  status: 200,
  body: { permissions: ['assets:read', 'assets:write', 'accounts:read', 'accounts:write', 'audit:read'] },
}));

beforeEach(() => {
  // Before sign-in, the language is the visitor's choice (jsdom says en-US).
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
  delete document.documentElement.dataset.theme;
});

describe('sign-in', () => {
  it('sends visitors to the sign-in page, shows refused credentials, then opens the portal', async () => {
    let signedIn = false;
    const calls = fakeServer([
      on('GET', '/auth/session', () => (signedIn ? { status: 200, body: sessionInfo() } : unauthorized)),
      on('POST', '/auth/login', (c) => {
        const ok = (c.body as { password: string }).password === 'correct horse';
        signedIn = ok;
        return ok
          ? { status: 200, body: sessionInfo() }
          : { status: 401, body: { type: 'about:blank', title: 'Invalid credentials', status: 401, code: 'INVALID_CREDENTIALS' } };
      }),
      orgs,
      on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    ]);
    const user = userEvent.setup();
    renderApp('/');
    await user.type(await screen.findByLabelText('identifiant'), 'alice');
    await user.type(screen.getByLabelText('mot de passe'), 'wrong');
    await user.click(screen.getByRole('button', { name: /se connecter/ }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Identifiant ou mot de passe incorrect.');
    expect(screen.getByLabelText('mot de passe')).toHaveValue('');

    await user.type(screen.getByLabelText('mot de passe'), 'correct horse');
    await user.click(screen.getByRole('button', { name: /se connecter/ }));
    expect(await screen.findByRole('heading', { name: 'Mes accès' })).toBeInTheDocument();
    // A user without inventory permission gets no link to the admin console.
    expect(screen.queryByText(/console admin/)).not.toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'POST' && c.path === '/auth/login')).toHaveLength(2);
  });

  it('keeps users without the inventory permission out of the console', async () => {
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      orgs,
      on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    ]);
    renderApp('/admin/assets');
    expect(await screen.findByRole('heading', { name: 'Mes accès' })).toBeInTheDocument();
  });
});

describe('session ended by the server', () => {
  const ended = 'Votre session a été fermée. Reconnectez-vous ou contactez votre administrateur.';

  it('says so on the sign-in page, then forgets it once signed in again', async () => {
    let open = true;
    fakeServer([
      on('GET', '/auth/session', () => (open ? { status: 200, body: sessionInfo() } : unauthorized)),
      on('POST', '/auth/login', () => {
        open = true;
        return { status: 200, body: sessionInfo() };
      }),
      on('POST', '/auth/logout', () => ({ status: 204 })),
      orgs,
      adminPerms,
      on('PATCH', '/me/preferences', () => {
        open = false;
        return unauthorized;
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/settings');
    await user.click(await screen.findByRole('button', { name: /Alice Martin/ }));
    await user.click(screen.getByRole('button', { name: 'Passer en clair' }));
    expect(await screen.findByText(ended)).toBeInTheDocument();

    await user.type(screen.getByLabelText('identifiant'), 'alice');
    await user.type(screen.getByLabelText('mot de passe'), 'correct horse');
    await user.click(screen.getByRole('button', { name: /se connecter/ }));
    await user.click(await screen.findByRole('button', { name: /Alice Martin/ }));
    await user.click(screen.getByRole('button', { name: 'déconnexion' }));
    expect(await screen.findByLabelText('identifiant')).toBeInTheDocument();
    expect(screen.queryByText(ended)).not.toBeInTheDocument();
  });

  it('says so when reading the session again finds it closed', async () => {
    let open = true;
    fakeServer([
      on('GET', '/auth/session', () => (open ? { status: 200, body: sessionInfo() } : unauthorized)),
      orgs,
      adminPerms,
      on('PATCH', '/me/preferences', () => {
        open = false;
        return { status: 500, body: { type: 'about:blank', title: 'Internal error', status: 500, code: 'INTERNAL' } };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/settings');
    await user.click(await screen.findByRole('button', { name: /Alice Martin/ }));
    await user.click(screen.getByRole('button', { name: 'Passer en clair' }));
    expect(await screen.findByText(ended)).toBeInTheDocument();
  });

  it('says nothing to a visitor who was not signed in', async () => {
    fakeServer([on('GET', '/auth/session', () => unauthorized)]);
    renderApp('/');
    expect(await screen.findByLabelText('identifiant')).toBeInTheDocument();
    expect(screen.queryByText(ended)).not.toBeInTheDocument();
  });
});

describe('preferences', () => {
  it('switches between dark and light from the menu of the user', async () => {
    const calls = fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      orgs,
      adminPerms,
      on('PATCH', '/me/preferences', (c) => ({ status: 200, body: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', ...(c.body as object) } })),
    ]);
    const user = userEvent.setup();
    renderApp('/settings');
    await user.click(await screen.findByRole('button', { name: /Alice Martin/ }));
    await user.click(screen.getByRole('button', { name: 'Passer en clair' }));
    await waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe('light');
    });
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ ui_theme: 'paper' });
    await user.click(await screen.findByRole('button', { name: 'Passer en sombre' }));
    await waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe('dark');
    });
  });

  it('applies the stored theme and saves a new one with the CSRF token', async () => {
    const calls = fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'slate', terminal_theme: 'nord', locale: 'fr', terminal_suggestions: true } }) })),
      orgs,
      adminPerms,
      on('PATCH', '/me/preferences', (c) => ({
        status: 200,
        body: { ui_theme: 'slate', terminal_theme: 'nord', locale: 'fr', ...(c.body as object) },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/settings');
    const ui = await screen.findByRole('radiogroup', { name: 'thème de l’interface' });
    await waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe('dark');
    });
    expect(within(ui).getByRole('radio', { name: /sombre/i })).toHaveAttribute('aria-checked', 'true');

    await user.click(within(ui).getByRole('radio', { name: /clair/i }));
    await waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe('light');
    });
    const patch = calls.find((c) => c.method === 'PATCH');
    expect(patch?.body).toEqual({ ui_theme: 'paper' });
    expect(patch?.headers['X-CSRF-Token']).toBe('csrf-token-for-tests');

    const term = screen.getByRole('radiogroup', { name: 'thème du terminal' });
    expect(within(term).getAllByRole('radio')).toHaveLength(11);
    expect(within(term).getByRole('radio', { name: /nord/ })).toHaveAttribute('aria-checked', 'true');
  });

  it('saves quick successive changes in order, so an older answer cannot undo a newer one', async () => {
    let saved = { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true };
    const calls = fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      orgs,
      adminPerms,
      on('PATCH', '/me/preferences', (c) => {
        const up = c.body as Partial<typeof saved>;
        saved = { ...saved, ...up };
        // The first answer is slow: overlapping saves would get it last.
        return { status: 200, body: saved, delay: up.ui_theme ? 50 : 0 };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/settings');
    const ui = await screen.findByRole('radiogroup', { name: 'thème de l’interface' });
    const term = screen.getByRole('radiogroup', { name: 'thème du terminal' });
    await user.click(within(ui).getByRole('radio', { name: /clair/i }));
    await user.click(within(term).getByRole('radio', { name: /dracula/ }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PATCH')).toHaveLength(2);
    });
    await new Promise((r) => setTimeout(r, 100));
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(within(term).getByRole('radio', { name: /dracula/ })).toHaveAttribute('aria-checked', 'true');
  });

  it('shows the saved preferences when queued saves all fail', async () => {
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      orgs,
      adminPerms,
      on('PATCH', '/me/preferences', (c) => ({
        status: 500,
        body: { type: 'about:blank', title: 'Internal error', status: 500, code: 'INTERNAL' },
        delay: (c.body as { ui_theme?: string }).ui_theme ? 50 : 0,
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/settings');
    const ui = await screen.findByRole('radiogroup', { name: 'thème de l’interface' });
    const term = screen.getByRole('radiogroup', { name: 'thème du terminal' });
    await user.click(within(ui).getByRole('radio', { name: /clair/i }));
    await user.click(within(term).getByRole('radio', { name: /dracula/ }));
    await new Promise((r) => setTimeout(r, 150));
    await waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe('dark');
    });
    expect(within(term).getByRole('radio', { name: /dracula/ })).toHaveAttribute('aria-checked', 'false');
  });

  it('rolls the theme back when saving fails', async () => {
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      orgs,
      adminPerms,
      on('PATCH', '/me/preferences', () => ({ status: 500, body: { type: 'about:blank', title: 'Internal error', status: 500, code: 'INTERNAL' } })),
    ]);
    const user = userEvent.setup();
    renderApp('/settings');
    const ui = await screen.findByRole('radiogroup', { name: 'thème de l’interface' });
    await user.click(within(ui).getByRole('radio', { name: /clair/i }));
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    await waitFor(() => {
      expect(document.documentElement.dataset.theme).toBe('dark');
    });
  });
  it('returns to the sign-in page when the session expired while saving', async () => {
    let expired = false;
    fakeServer([
      on('GET', '/auth/session', () => (expired ? unauthorized : { status: 200, body: sessionInfo() })),
      orgs,
      adminPerms,
      on('PATCH', '/me/preferences', () => {
        expired = true;
        return unauthorized;
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/settings');
    const ui = await screen.findByRole('radiogroup', { name: 'thème de l’interface' });
    await user.click(within(ui).getByRole('radio', { name: /clair/i }));
    // The rollback must not bring the expired session back.
    expect(await screen.findByLabelText('identifiant')).toBeInTheDocument();
    expect(screen.queryByRole('radiogroup', { name: 'thème de l’interface' })).not.toBeInTheDocument();
  });
});

describe('language', () => {
  it('follows the browser when the preference is auto, whatever the sign-in page chose', async () => {
    // beforeEach stored "fr" as the sign-in page's choice; jsdom says en-US.
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'auto', terminal_suggestions: true } }) })),
      orgs,
      adminPerms,
    ]);
    renderApp('/settings');
    expect(await screen.findByRole('radiogroup', { name: 'interface theme' })).toBeInTheDocument();
  });
});

describe('assets', () => {
  it('lists the assets with their node path and opens one', async () => {
    const asset = {
      id: '0193a9b0-0000-7000-8000-00000000b001',
      org_id: ORG.id,
      name: 'prd-web-01',
      address: '10.0.0.11',
      platform: 'linux',
      node_id: '0193a9b0-0000-7000-8000-00000000c002',
      description: '',
      status: 'active',
      protocols: [{ name: 'ssh', port: 22 }],
      tags: [],
      created_at: '2026-11-17T10:00:00Z',
      updated_at: '2026-11-17T10:00:00Z',
    };
    const base = `/orgs/${ORG.id}`;
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      orgs,
      adminPerms,
      on('GET', '/platforms', () => ({
        status: 200,
        body: { items: [{ id: 'linux', display_name: 'Linux', category: 'host', protocols: [{ name: 'ssh', port: 22 }], default_protocols: ['ssh'] }] },
      })),
      on('GET', `${base}/inventory/summary`, () => ({
        status: 200,
        body: { nodes: 2, assets_active: 1, assets_disabled: 0, assets_without_account: 0, accounts_active: 1, accounts_privileged: 1, accounts_without_secret: 1 },
      })),
      // Two pages: the path of the asset's node needs both.
      on('GET', `${base}/nodes?limit=500`, () => ({
        status: 200,
        body: {
          items: [{ id: '0193a9b0-0000-7000-8000-00000000c001', org_id: ORG.id, name: 'production', created_at: '', updated_at: '' }],
          next_cursor: 'page2',
        },
      })),
      on('GET', `${base}/nodes?limit=500&cursor=page2`, () => ({
        status: 200,
        body: {
          items: [{ id: asset.node_id, org_id: ORG.id, parent_id: '0193a9b0-0000-7000-8000-00000000c001', name: 'web', created_at: '', updated_at: '' }],
        },
      })),
      on('GET', /^\/orgs\/[^/]+\/assets\?/, () => ({ status: 200, body: { items: [asset] } })),
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/assets');
    const row = (await screen.findByText('prd-web-01')).closest('tr');
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).getByText('ssh:22')).toBeInTheDocument();
    expect(within(row as HTMLElement).getByRole('img', { name: 'actif' })).toBeInTheDocument();
    // The row opens its sheet beside the list, the name its page.
    await user.click(within(row as HTMLElement).getByText('ssh:22'));
    const sheet = screen.getByRole('complementary', { name: 'prd-web-01' });
    expect(within(sheet).getByText('production / web')).toBeInTheDocument();
    await user.click(within(row as HTMLElement).getByRole('link', { name: 'prd-web-01' }));
    expect(await screen.findByText(/Aucun compte sur cet asset/)).toBeInTheDocument();
  });
});

describe('account secrets', () => {
  const asset = {
    id: '0193a9b0-0000-7000-8000-00000000b001',
    org_id: ORG.id,
    name: 'prd-web-01',
    address: '10.0.0.11',
    platform: 'linux',
    description: '',
    status: 'active',
    protocols: [{ name: 'ssh', port: 22 }],
    tags: [],
    created_at: '2026-11-17T10:00:00Z',
    updated_at: '2026-11-17T10:00:00Z',
  };
  const account = (id: string, username: string, credential_type: 'password' | 'ssh_key', has_secret: boolean) => ({
    id,
    org_id: ORG.id,
    asset_id: asset.id,
    username,
    credential_type,
    privileged: false,
    description: '',
    has_secret,
    ...(has_secret ? { secret_updated_at: '2026-11-17T11:00:00Z' } : {}),
    status: 'active',
    created_at: '2026-11-17T10:00:00Z',
    updated_at: '2026-11-17T10:00:00Z',
  });
  const base = `/orgs/${ORG.id}`;
  const page = (permissions: string[], accounts: () => unknown[], extra: Parameters<typeof fakeServer>[0] = []) =>
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      orgs,
      on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
      on('GET', '/platforms', () => ({ status: 200, body: { items: [] } })),
      on('GET', `${base}/nodes?limit=500`, () => ({ status: 200, body: { items: [] } })),
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: accounts() } })),
      ...extra,
    ]);
  const perms = ['assets:read', 'accounts:read', 'accounts:write', 'secrets:write'];

  it('sends a password to the vault and never shows it again', async () => {
    let stored = false;
    const root = '0193a9b0-0000-7000-8000-00000000d001';
    const calls = page(perms, () => [account(root, 'root', 'password', stored)], [
      on('PUT', `${base}/accounts/${root}/secret`, () => {
        stored = true;
        return { status: 204 };
      }),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    const row = (await screen.findByText('root')).closest('tr') as HTMLElement;
    expect(within(row).getByText('absent')).toBeInTheDocument();
    await user.click(within(row).getByRole('button', { name: 'déposer' }));
    const form = screen.getByRole('form', { name: 'secret de root' });
    const field = within(form).getByLabelText('mot de passe');
    expect(field).toHaveAttribute('type', 'password');
    await user.type(field, 'correct horse');
    await user.click(within(form).getByRole('button', { name: /envoyer au coffre/ }));
    expect(await within(row).findByText('au coffre')).toBeInTheDocument();
    // The form is gone, and with it the only copy of the password.
    expect(screen.queryByRole('form', { name: 'secret de root' })).not.toBeInTheDocument();
    expect(screen.queryByDisplayValue('correct horse')).not.toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'PUT').map((c) => c.body)).toEqual([{ password: 'correct horse' }]);
    expect(within(row).getByRole('button', { name: 'remplacer' })).toBeInTheDocument();
  });

  it('reports a vault failure and asks before destroying a key', async () => {
    let stored = true;
    const deploy = '0193a9b0-0000-7000-8000-00000000d002';
    const calls = page(perms, () => [account(deploy, 'deploy', 'ssh_key', stored)], [
      on('PUT', `${base}/accounts/${deploy}/secret`, () => ({
        status: 503,
        body: { type: 'about:blank', title: 'Secret store unavailable', status: 503, code: 'SECRETS_UNAVAILABLE' },
      })),
      on('DELETE', `${base}/accounts/${deploy}/secret`, () => {
        stored = false;
        return { status: 204 };
      }),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    const row = (await screen.findByText('deploy')).closest('tr') as HTMLElement;
    await user.click(within(row).getByRole('button', { name: 'remplacer' }));
    const form = screen.getByRole('form', { name: 'secret de deploy' });
    // The pasted key is masked until asked for.
    const key = within(form).getByLabelText('clé privée');
    expect(key).toHaveClass('masked');
    await user.click(within(form).getByLabelText('afficher la clé'));
    expect(key).not.toHaveClass('masked');
    await user.type(key, 'KEY');
    await user.click(within(form).getByRole('button', { name: /envoyer au coffre/ }));
    expect(await within(form).findByRole('alert')).toHaveTextContent('Le coffre de secrets ne répond pas');
    // No passphrase typed: none is sent.
    expect(calls.filter((c) => c.method === 'PUT').map((c) => c.body)).toEqual([{ private_key: 'KEY' }]);

    await user.click(within(form).getByRole('button', { name: 'détruire le secret' }));
    expect(calls.filter((c) => c.method === 'DELETE')).toHaveLength(0);
    await user.click(within(form).getByRole('button', { name: 'confirmer la destruction' }));
    expect(await within(row).findByText('absent')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'DELETE')).toHaveLength(1);
  });

  it('offers no secret action without the permission', async () => {
    page(['assets:read', 'accounts:read', 'accounts:write'], () => [account('0193a9b0-0000-7000-8000-00000000d003', 'root', 'password', false)]);
    renderApp(`/admin/assets/${asset.id}`);
    const row = (await screen.findByText('root')).closest('tr') as HTMLElement;
    expect(within(row).queryByRole('button', { name: 'déposer' })).not.toBeInTheDocument();
    expect(within(row).getByRole('button', { name: 'désactiver' })).toBeInTheDocument();
  });
});
