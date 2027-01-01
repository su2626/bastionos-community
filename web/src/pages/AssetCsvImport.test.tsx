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
    on('GET', '/platforms', () => ({ status: 200, body: { items: [] } })),
    on('GET', new RegExp(`^${base}/(nodes|assets|members|groups|zones|asset-tags)`), () => ({ status: 200, body: { items: [] } })),
    ...extra,
  ]);
}

const posted = (calls: Call[]) => calls.filter((c) => c.method === 'POST' && c.path === `${base}/asset-csv`);

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('assets CSV import', () => {
  it('reads the file without changing anything, then imports on confirmation', async () => {
    const rows = (dry: boolean) => [
      { line: 2, name: 'web-01', action: 'create', ...(dry ? {} : { asset_id: 'a-web' }) },
      { line: 3, name: 'db-01', action: 'update', fields: ['address'], asset_id: 'a-db' },
      { line: 4, name: 'x', action: 'fail', code: 'UNKNOWN_PLATFORM' },
    ];
    const calls = server(['assets:write', 'assets:read'], [
      on('POST', `${base}/asset-csv`, (c) => {
        const dry = (c.body as { dry_run: boolean }).dry_run;
        return { status: 200, body: { dry_run: dry, rows: rows(dry), new_nodes: ['Paris/Web'] } };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/assets');
    await user.click(await screen.findByRole('button', { name: /importer CSV/ }));
    await user.click(screen.getByRole('button', { name: 'importer CSV' }));
    await user.click(screen.getByLabelText('mettre à jour avec les valeurs du fichier'));
    const csv = 'name,address,platform\nweb-01,10.0.0.1,linux\n';
    await user.upload(screen.getByLabelText('fichier'), new File([csv], 'assets.csv', { type: 'text/csv' }));

    expect(await screen.findByText('plateforme inconnue')).toBeInTheDocument();
    expect(screen.getByText('Dossiers à créer : Paris/Web')).toBeInTheDocument();
    expect(posted(calls)[0]?.body).toEqual({ csv, dry_run: true, update_existing: true });

    await user.click(screen.getByRole('button', { name: 'importer 2 assets' }));
    await waitFor(() => { expect(posted(calls)).toHaveLength(2); });
    expect(posted(calls)[1]?.body).toEqual({ csv, dry_run: false, update_existing: true });
    expect(await screen.findByText(/Import terminé/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'web-01' })).toHaveAttribute('href', '/admin/assets/a-web');
  });

  it('offers the export to readers and the import only to those who may change assets', async () => {
    server(['assets:read']);
    const user = userEvent.setup();
    renderApp('/admin/assets');
    await user.click(await screen.findByRole('button', { name: /importer CSV/ }));
    expect(screen.getByRole('button', { name: 'exporter CSV' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'importer CSV' })).not.toBeInTheDocument();
  });
});
