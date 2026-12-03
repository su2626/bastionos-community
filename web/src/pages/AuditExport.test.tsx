// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-19T08:00:00Z';
const dest = (over: Record<string, unknown> = {}) => ({
  id: 'd-loki',
  name: 'Loki',
  kind: 'loki',
  endpoint: 'https://loki.example.com',
  categories: [],
  auth: 'bearer',
  username: '',
  has_secret: false,
  tenant: '',
  index: '',
  ca_pem: '',
  status: 'active',
  start_at: at,
  delivered: 0,
  backlog: 0,
  last_error: '',
  created_at: at,
  updated_at: at,
  ...over,
});

function server(permissions: string[], initial: ReturnType<typeof dest>[] = []) {
  let items = initial;
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', '/audit-destinations', () => ({ status: 200, body: { items } })),
    on('POST', '/audit-destinations', (c) => {
      items = [dest(c.body as Record<string, unknown>)];
      return { status: 201, body: items[0] };
    }),
    on('PUT', '/audit-destinations/d-loki/secret', () => {
      items = [dest({ ...items[0], has_secret: true })];
      return { status: 204 };
    }),
    on('PATCH', '/audit-destinations/d-loki', (c) => {
      items = [dest({ ...items[0], ...(c.body as Record<string, unknown>) })];
      return { status: 200, body: items[0] };
    }),
    on('PUT', '/audit-destinations/d-loki/client-certificate', () => {
      items = [dest({ ...items[0], client_certificate: { subject: 'CN=bastionos-export', issuer: 'CN=SIEM CA', not_after: '2036-01-01T00:00:00Z', sha256: 'ab'.repeat(32) } })];
      return { status: 200, body: items[0] };
    }),
    on('DELETE', '/audit-destinations/d-loki/client-certificate', () => {
      const rest: Record<string, unknown> = { ...items[0] };
      delete rest.client_certificate;
      items = [dest(rest)];
      return { status: 200, body: items[0] };
    }),
    on('POST', '/audit-destinations/d-loki/test', () => ({ status: 200, body: { delivered: false, error: 'HTTP 401: unauthorized' } })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('audit export', () => {
  it('adds a Loki destination with a token, and shows a failed test', async () => {
    const calls = server(['organization:read', 'installation:audit-export:read', 'installation:audit-export:write']);
    const u = userEvent.setup();
    renderApp('/admin/audit-export');
    expect(await screen.findByRole('heading', { name: 'Export d’audit' })).toBeInTheDocument();
    expect(await screen.findByText(/Aucune destination/)).toBeInTheDocument();

    await u.click(screen.getByRole('button', { name: '+ Nouvelle destination' }));
    const form = screen.getByRole('form', { name: 'Nouvelle destination' });
    const create = within(form).getByRole('button', { name: /Créer/i });
    await u.type(within(form).getByLabelText('Nom'), 'Loki');
    await u.type(within(form).getByLabelText('Adresse'), 'http://loki.example.com');
    await u.selectOptions(within(form).getByLabelText('Authentification'), 'bearer');
    expect(create).toBeDisabled(); // http:// beyond loopback
    await u.clear(within(form).getByLabelText('Adresse'));
    await u.type(within(form).getByLabelText('Adresse'), 'https://loki.example.com');
    await u.click(within(form).getByLabelText('Connexions'));
    await u.click(create);
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path === '/audit-destinations')?.body).toEqual({
        name: 'Loki', kind: 'loki', endpoint: 'https://loki.example.com', auth: 'bearer', username: '', tenant: '', index: '', ca_pem: '',
        categories: ['auth'],
      });
    });

    const panel = await screen.findByRole('region', { name: 'Loki' });
    expect(within(panel).getByText(/secret manquant/)).toBeInTheDocument();
    await u.type(within(panel).getByLabelText('Jeton'), 'token-1');
    await u.click(within(panel).getByRole('button', { name: 'Enregistrer' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ secret: 'token-1' });
    });
    await u.click(within(panel).getByRole('button', { name: 'Envoyer un événement de test' }));
    expect(await screen.findByText('Échec : HTTP 401: unauthorized')).toBeInTheDocument();
  });

  it('keeps the source organization when it is not in the loaded list', async () => {
    const calls = server(['organization:read', 'installation:audit-export:read', 'installation:audit-export:write'], [
      dest({ source_org_id: 'org-elsewhere' }),
    ]);
    const u = userEvent.setup();
    renderApp('/admin/audit-export?d=d-loki');
    const panel = await screen.findByRole('region', { name: 'Loki' });
    await u.click(within(panel).getByRole('button', { name: 'modifier' }));
    const form = screen.getByRole('form', { name: 'Modifier la destination' });
    await u.type(within(form).getByLabelText('Nom'), '2');
    await u.click(within(form).getByRole('button', { name: /enregistrer/i }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PATCH')?.body).toBeDefined();
    });
    const body = calls.find((c) => c.method === 'PATCH')?.body as Record<string, unknown>;
    expect(body.name).toBe('Loki2');
    expect(body).not.toHaveProperty('all_organizations');
    expect(body).not.toHaveProperty('source_org_id');
  });

  it('presents a client certificate, then stops', async () => {
    const calls = server(['organization:read', 'installation:audit-export:read', 'installation:audit-export:write'], [dest({ has_secret: true })]);
    const u = userEvent.setup();
    renderApp('/admin/audit-export?d=d-loki');
    const panel = await screen.findByRole('region', { name: 'Loki' });
    expect(within(panel).getByText('aucun')).toBeInTheDocument();
    await u.type(within(panel).getByLabelText(/^Certificat \(PEM/), 'CERT');
    await u.type(within(panel).getByLabelText(/^Clé privée/), 'KEY');
    await u.click(within(panel).getByRole('button', { name: 'Présenter ce certificat' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PUT' && c.path.endsWith('/client-certificate'))?.body).toEqual({ certificate_pem: 'CERT', key_pem: 'KEY' });
    });
    expect(await within(panel).findByText('CN=bastionos-export')).toBeInTheDocument();
    await u.click(within(panel).getByRole('button', { name: 'Ne plus présenter de certificat' }));
    expect(await within(panel).findByText('aucun')).toBeInTheDocument();
  });

  it('shows the health to a reader, without changes', async () => {
    server(['organization:read', 'installation:audit-export:read'], [
      dest({ has_secret: true, failing_since: at, last_error: 'connection refused', last_error_at: at, backlog: 42 }),
    ]);
    renderApp('/admin/audit-export');
    expect(await screen.findByText('✕ en échec')).toBeInTheDocument();
    expect(screen.getByText('42')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ Nouvelle destination' })).not.toBeInTheDocument();
  });
});
