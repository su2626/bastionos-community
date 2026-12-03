// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { render, screen } from '@testing-library/react';
import { LangContext } from '../lib/i18n';
import { SystemStatus } from './SystemStatus';

function renderEn() {
  return render(
    <LangContext value="en">
      <SystemStatus />
    </LangContext>,
  );
}

function mockFetch(status: number, body: unknown) {
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }),
  );
}

describe('SystemStatus', () => {
  it('shows an operational control plane and its checks', async () => {
    mockFetch(200, { service: 'controlplane', version: '0.1.0', status: 'ready', checks: { postgres: 'ok' } });
    renderEn();
    expect(await screen.findByText('● operational')).toBeInTheDocument();
    expect(screen.getByText('postgres')).toBeInTheDocument();
    expect(screen.getByText('version 0.1.0')).toBeInTheDocument();
  });

  it('renders an unavailable state from a 503 response body', async () => {
    mockFetch(503, { service: 'controlplane', version: '0.1.0', status: 'not_ready', checks: { database: 'failed' } });
    renderEn();
    expect(await screen.findByText('● unavailable')).toBeInTheDocument();
    expect(screen.getByText('failed')).toBeInTheDocument();
  });

  it('renders a degraded state: a shared service is lost, the rest still works', async () => {
    mockFetch(200, {
      service: 'controlplane',
      version: '0.1.0',
      status: 'degraded',
      checks: { database: 'ok', openbao: 'failed' },
    });
    renderEn();
    expect(await screen.findByText('● degraded')).toBeInTheDocument();
    expect(screen.getByText('openbao')).toBeInTheDocument();
    expect(screen.getByText('failed')).toBeInTheDocument();
  });

  it('rejects malformed responses instead of rendering them', async () => {
    mockFetch(200, { status: '<img src=x onerror=alert(1)>' });
    renderEn();
    expect(await screen.findByRole('alert')).toHaveTextContent('unexpected response format');
  });

  it('reports network failures', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('Failed to fetch'));
    renderEn();
    expect(await screen.findByRole('alert')).toHaveTextContent('Control plane unreachable');
  });
});
