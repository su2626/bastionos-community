// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const license = (features: string[]) => ({
  installation_id: '0193a9b0-0000-7000-8000-0000000f0001',
  status: features.length ? 'active' : 'none',
  edition: features.length ? 'basic' : 'community',
  tier: features.length ? 'basic' : 'community',
  features,
  registry_version: 0,
  modules: [],
  seats: { entitled: 0, used: 1 },
  assets: { max: 0, used: 1 },
  clock_behind: false,
});

const admin = ['installation:organizations:read', 'installation:license:read', 'installation:branding:write'];

function server(features: string[], branding: unknown, permissions = admin) {
  let current = branding;
  const calls = fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', '/system/license', () => ({ status: 200, body: license(features) })),
    on('GET', '/branding', () => ({ status: 200, body: current })),
    on('PUT', '/installation/branding', (c: Call) => {
      const b = c.body as Record<string, string>;
      current = {
        customized: true,
        ...(b.product_name ? { product_name: b.product_name } : {}),
        ...(b.accent ? { accent: b.accent } : {}),
        ...(b.banner_text ? { banner: { text: b.banner_text, level: b.banner_level } } : {}),
      };
      return { status: 200, body: current };
    }),
    on('DELETE', '/installation/branding', () => {
      current = { customized: false };
      return { status: 200, body: current };
    }),
  ]);
  return calls;
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
  document.documentElement.removeAttribute('style');
});

describe('branding', () => {
  it('changes the name, the accent and the banner, shown at once in the bars', async () => {
    const calls = server(['branding', 'sso'], { customized: false });
    const user = userEvent.setup();
    renderApp('/admin/branding');
    await user.type(await screen.findByLabelText('nom affiché'), 'Acme Bastion');
    const hex = screen.getByLabelText('couleur d’accent');
    await user.clear(hex);
    await user.type(hex, '#ffd400');
    // A pale yellow reads on the dark console as it is, but not on the
    // light classic page: the table says which themes darken it.
    const table = await screen.findByRole('table', { name: 'Lisibilité de la couleur d’accent dans chaque thème' });
    expect(within(table).getByRole('rowheader', { name: 'Classique clair' }).closest('tr')).toHaveTextContent('ajustée pour rester lisible');
    // Live preview of the accent.
    expect(document.documentElement.style.getPropertyValue('--hi')).toBe('#ffd400');
    await user.type(screen.getByLabelText('texte'), 'PRODUCTION');
    await user.click(screen.getByRole('button', { name: 'critique' }));
    await user.click(screen.getByRole('button', { name: 'enregistrer' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({
        product_name: 'Acme Bastion',
        accent: '#ffd400',
        banner_text: 'PRODUCTION',
        banner_level: 'critical',
      });
    });
    expect(await screen.findByText('ACME BASTION')).toBeInTheDocument();
    expect(screen.getAllByRole('note').some((n) => n.textContent === 'PRODUCTION' && n.classList.contains('critical'))).toBe(true);
    expect(document.title).toBe('Acme Bastion');
  });

  it('is read only once the license no longer opens it, and can be reset', async () => {
    const calls = server([], { customized: true, product_name: 'Acme Bastion' });
    const user = userEvent.setup();
    renderApp('/admin/branding');
    expect(await screen.findByText(/elle reste affichée telle quelle/)).toBeInTheDocument();
    expect(screen.getByLabelText('nom affiché')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'enregistrer' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'revenir à BastionOS' }));
    await user.click(screen.getByRole('button', { name: 'confirmer' }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'DELETE')).toBe(true);
    });
    expect(await screen.findByText(/fait partie de l’édition Enterprise Basic/)).toBeInTheDocument();
  });

  it('is in the menu only for those who may change it', async () => {
    server(['branding'], { customized: false }, ['installation:organizations:read', 'installation:license:read']);
    renderApp('/admin/license');
    await screen.findByRole('link', { name: /licence/ });
    expect(screen.queryByRole('link', { name: /personnalisation/ })).toBeNull();
  });
});
