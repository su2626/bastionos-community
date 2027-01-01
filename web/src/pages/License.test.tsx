// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const none = {
  installation_id: '0193a9b0-0000-7000-8000-0000000f0001',
  status: 'none',
  edition: 'community',
  tier: 'community',
  features: [],
  registry_version: 0,
  modules: [],
  limited: 'no_license',
  seats: { entitled: 0, used: 3 },
  assets: { max: 0, used: 60 },
  clock_behind: false,
};
const active = {
  ...none,
  status: 'active',
  edition: 'basic',
  tier: 'basic',
  features: ['sso'],
  registry_version: 3,
  modules: ['access-workflow'],
  limited: undefined,
  imported_at: '2026-11-18T09:00:00Z',
  license: {
    license_id: 'lic-0001',
    customer_id: 'cus-acme',
    edition: 'basic',
    tier: 'basic',
    max_assets: 50,
    features: ['sso'],
    kid: 'op-2026-11',
    modules: ['access-workflow'],
    total_privileged_users: 2,
    not_before: '2026-11-17T00:00:00Z',
    not_after: '2027-11-17T00:00:00Z',
    grace_until: '2027-11-24T00:00:00Z',
  },
  seats: { entitled: 2, used: 3, overage_since: '2026-11-18T09:00:00Z', limited_from: '2026-11-25T09:00:00Z' },
  assets: { max: 50, used: 60, overage_since: '2026-11-18T09:00:00Z', refused_from: '2999-11-25T09:00:00Z' },
};

function server(permissions: string[], extra: Parameters<typeof fakeServer>[0]) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } })),
    ...extra,
  ]);
}

const admin = ['installation:organizations:read', 'installation:license:read', 'installation:license:write'];

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('license', () => {
  it('shows Community without a license, and imports one', async () => {
    let state: unknown = none;
    const calls = server(admin, [
      on('GET', '/system/license', () => ({ status: 200, body: state })),
      on('PUT', '/system/license', (c: Call) => {
        const body = c.body as { license: string; registry?: string };
        if (body.license === 'bad') {
          return { status: 422, body: { type: 'x', title: 'License refused', status: 422, code: 'LICENSE_REFUSED', reason: 'revoked' } };
        }
        state = active;
        return { status: 200, body: active };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/license');
    expect(await screen.findByText(/aucune licence · édition Community/)).toBeInTheDocument();
    expect(screen.getByText(/l’installation est en édition Community/)).toBeInTheDocument();
    expect(screen.getByText('3 utilisés sur 0')).toBeInTheDocument();
    expect(screen.getByText('60, sans limite')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /licence/ })).toHaveAttribute('href', '/admin/license');
    expect(screen.getByText(/cœur sous licence AGPL-3.0/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'github.com/su2626/bastionos-community' })).toHaveAttribute(
      'href',
      'https://github.com/su2626/bastionos-community',
    );

    const file = screen.getByLabelText('fichier de licence');
    await user.type(file, 'bad');
    await user.click(screen.getByRole('button', { name: 'importer' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Licence refusée. La licence est révoquée.');

    await user.clear(file);
    await user.type(file, '{{"format":"bastionos-license"}');
    await user.click(screen.getByRole('button', { name: 'importer' }));
    expect(await screen.findByText(/active · édition Enterprise Basic/)).toBeInTheDocument();
    expect(screen.getByText(/lic-0001/)).toBeInTheDocument();
    expect(screen.getByText(/Dépassement depuis le/)).toBeInTheDocument();
    expect(screen.getByText('60 sur 50')).toBeInTheDocument();
    expect(screen.getByText(/les ajouts d’assets seront refusés/)).toBeInTheDocument();
    const put = calls.filter((c) => c.method === 'PUT').at(-1);
    expect(put?.body).toEqual({ license: '{"format":"bastionos-license"}' });
    expect(screen.queryByText(/registre de confiance/)).not.toBeInTheDocument();
  });

  it('takes the license file with its registry, or a registry alone, in the one field', async () => {
    const calls = server(admin, [
      on('GET', '/system/license', () => ({ status: 200, body: none })),
      on('PUT', '/system/license', () => ({ status: 200, body: active })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/license');
    const file = await screen.findByLabelText('fichier de licence');
    await user.click(file);
    await user.paste(JSON.stringify({ license: '{"format":"bastionos-license"}', registry: '{"format":"bastionos-trust-registry"}' }));
    await user.click(screen.getByRole('button', { name: 'importer' }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PUT').at(-1)?.body).toEqual({
        license: '{"format":"bastionos-license"}',
        registry: '{"format":"bastionos-trust-registry"}',
      });
    });
    await waitFor(() => { expect(file).toHaveValue(''); });
    await user.click(file);
    await user.paste('{"format":"bastionos-trust-registry"}');
    await user.click(screen.getByRole('button', { name: 'importer' }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PUT').at(-1)?.body).toEqual({ license: '{"format":"bastionos-trust-registry"}' });
    });
  });

  it('says when additions are refused and when the clock went back', async () => {
    const refused = {
      ...active,
      limited: 'clock_rollback',
      tier: 'community',
      features: [],
      clock_behind: true,
      assets: { max: 50, used: 60, overage_since: '2026-11-01T09:00:00Z', refused_from: '2026-11-08T09:00:00Z' },
    };
    server(admin, [on('GET', '/system/license', () => ({ status: 200, body: refused }))]);
    renderApp('/admin/license');
    expect(await screen.findByText(/les ajouts d’assets sont refusés/)).toBeInTheDocument();
    expect(screen.getByText(/L’horloge du serveur est en retard/)).toBeInTheDocument();
    expect(screen.getByText(/L’horloge du serveur a reculé/)).toBeInTheDocument();
  });

  it('removes the license after a confirmation', async () => {
    let state: unknown = active;
    const calls = server(admin, [
      on('GET', '/system/license', () => ({ status: 200, body: state })),
      on('DELETE', '/system/license', () => {
        state = none;
        return { status: 200, body: none };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/license');
    await user.click(await screen.findByRole('button', { name: 'retirer la licence' }));
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
    await user.click(screen.getByRole('button', { name: 'retirer' }));
    expect(await screen.findByText(/aucune licence · édition Community/)).toBeInTheDocument();
    await waitFor(() => { expect(calls.some((c) => c.method === 'DELETE')).toBe(true); });
  });

  it('is read-only for an auditor and hidden without the permission', async () => {
    server(['installation:organizations:read', 'installation:license:read'], [
      on('GET', '/system/license', () => ({ status: 200, body: active })),
    ]);
    renderApp('/admin/license');
    expect(await screen.findByText(/active · édition Enterprise Basic/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'importer' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'retirer la licence' })).not.toBeInTheDocument();
  });

  it('shows the daily contact, its closing date and a banner when it fails', async () => {
    const contact = {
      mode: 'connected', overdue: true, reporting_off: true, last_at: '2026-11-20T09:00:00Z', closes_at: '2026-12-04T09:00:00Z',
    };
    server(admin, [on('GET', '/system/license', () => ({ status: 200, body: { ...active, contact } }))]);
    renderApp('/admin/license');
    expect(await screen.findByText(/sans contact, arrêt des fonctions Enterprise le/)).toBeInTheDocument();
    expect(screen.getByText(/BASTION_USAGE_REPORT/)).toBeInTheDocument();
    expect(screen.getByText(/Vérifiez la sortie HTTPS/)).toBeInTheDocument();
  });

  it('expects no contact of an isolated license', async () => {
    const contact = { mode: 'isolated', overdue: false, reporting_off: false };
    server(admin, [on('GET', '/system/license', () => ({ status: 200, body: { ...active, contact } }))]);
    renderApp('/admin/license');
    expect(await screen.findByText('licence isolée, aucun contact attendu')).toBeInTheDocument();
    expect(screen.queryByText(/Vérifiez la sortie HTTPS/)).not.toBeInTheDocument();
  });
});
