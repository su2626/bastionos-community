// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const FP = 'AB:CD:EF';

const machine = (key: string, name: string, address: string, over: Record<string, unknown> = {}) => ({
  key,
  name,
  address,
  platform: 'linux',
  type: 'vm',
  power: 'running',
  host: 'pve1',
  description: `Proxmox VM on node pve1`,
  ...over,
});

function server(perms: string[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [] } })),
    on('GET', '/platforms', () => ({
      status: 200,
      body: { items: ['linux', 'windows'].map((id) => ({ id, display_name: id === 'linux' ? 'Linux' : 'Windows', category: 'host', protocols: [] })) },
    })),
    on('GET', new RegExp(`^${base}/(nodes|assets|members|groups|zones|asset-tags)`), () => ({ status: 200, body: { items: [] } })),
    ...extra,
  ]);
}

const posted = (calls: Call[], path: string) => calls.filter((c) => c.method === 'POST' && c.path === path);

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('hypervisor import', () => {
  it('accepts the certificate shown, reads, and imports the machines ticked', async () => {
    let reads = 0;
    const calls = server(['assets:write', 'assets:read'], [
      on('POST', `${base}/hypervisor-imports/preview`, () => {
        reads++;
        if (reads === 1) {
          return {
            status: 200,
            body: {
              machines: [],
              error: { code: 'HYPERVISOR_TLS_FAILED', certificate: { fingerprint: FP, subject: 'CN=pve1', issuer: 'CN=Proxmox Virtual Environment', not_after: '2028-01-01T00:00:00Z', names: ['pve1'] } },
            },
          };
        }
        return {
          status: 200,
          body: {
            machines: [
              machine('proxmox/cluster/lab/qemu/100', 'web-1', '10.0.0.10'),
              machine('proxmox/cluster/lab/qemu/101', 'no-ip', ''),
              machine('proxmox/cluster/lab/lxc/200', 'dns', '10.0.0.53', { type: 'container', asset: { id: 'a-dns', name: 'dns' } }),
              machine('proxmox/cluster/lab/qemu/102', 'legacy', '10.0.0.30', { name_taken: true }),
            ],
          },
        };
      }),
      on('POST', `${base}/hypervisor-imports`, () => ({
        status: 200,
        body: {
          results: [
            { key: 'proxmox/cluster/lab/qemu/100', outcome: 'created', asset_id: 'a-web' },
            { key: 'proxmox/cluster/lab/lxc/200', outcome: 'updated', asset_id: 'a-dns' },
          ],
        },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/assets');
    await user.click(await screen.findByRole('button', { name: /importer CSV/ }));
    await user.click(screen.getByRole('button', { name: 'importer depuis Proxmox ou VMware' }));
    const form = screen.getByRole('form', { name: 'connexion à l’hyperviseur' });
    await user.type(within(form).getByLabelText('adresse'), 'https://pve.example.com:8006');
    await user.type(within(form).getByLabelText('ID du jeton API'), 'bastionos@pve!import');
    await user.type(within(form).getByLabelText('secret du jeton'), 's3cret');
    await user.click(within(form).getByRole('button', { name: 'lire les machines ↵' }));

    // The certificate is shown; accepting it reads again with it pinned.
    expect(await screen.findByText(FP)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'faire confiance à ce certificat et lire' }));
    expect(await screen.findByText('4 machines trouvées')).toBeInTheDocument();
    const reads2 = posted(calls, `${base}/hypervisor-imports/preview`);
    expect(reads2[0]?.body).toEqual({ kind: 'proxmox', url: 'https://pve.example.com:8006', username: 'bastionos@pve!import', secret: 's3cret' });
    expect(reads2[1]?.body).toMatchObject({ fingerprint: FP, secret: 's3cret' });

    // Ticked at first: those with an address and a free name.
    expect(screen.getByLabelText('cocher web-1')).toBeChecked();
    expect(screen.getByLabelText('cocher no-ip')).not.toBeChecked();
    expect(screen.getByLabelText('cocher dns')).toBeChecked();
    expect(screen.getByLabelText('cocher legacy')).not.toBeChecked();
    expect(screen.getByText('déjà importée : dns')).toBeInTheDocument();
    expect(screen.getByText('nom déjà pris')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'importer 2 machines' }));
    await waitFor(() => { expect(posted(calls, `${base}/hypervisor-imports`)).toHaveLength(1); });
    expect(posted(calls, `${base}/hypervisor-imports`)[0]?.body).toEqual({
      kind: 'proxmox',
      url: 'https://pve.example.com:8006',
      machines: [
        { key: 'proxmox/cluster/lab/qemu/100', name: 'web-1', address: '10.0.0.10', platform: 'linux', description: 'Proxmox VM on node pve1' },
        { key: 'proxmox/cluster/lab/lxc/200', name: 'dns', address: '10.0.0.53', platform: 'linux', description: 'Proxmox VM on node pve1' },
      ],
    });
    expect(await screen.findByText('1 créés, 1 mis à jour, 0 refusés.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'asset créé' })).toHaveAttribute('href', '/admin/assets/a-web');
  });

  it('explains an empty read (no machine visible to the token)', async () => {
    server(['assets:write', 'assets:read'], [
      on('POST', `${base}/hypervisor-imports/preview`, () => ({ status: 200, body: { machines: [] } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/assets');
    await user.click(await screen.findByRole('button', { name: /importer CSV/ }));
    await user.click(screen.getByRole('button', { name: 'importer depuis Proxmox ou VMware' }));
    const form = screen.getByRole('form', { name: 'connexion à l’hyperviseur' });
    await user.type(within(form).getByLabelText('adresse'), 'https://pve.example.com:8006');
    await user.type(within(form).getByLabelText('ID du jeton API'), 'bastionos@pve!import');
    await user.type(within(form).getByLabelText('secret du jeton'), 's3cret');
    await user.click(within(form).getByRole('button', { name: 'lire les machines ↵' }));
    expect(await screen.findByText('0 machines trouvées')).toBeInTheDocument();
    expect(screen.getByText(/Privilege Separation/)).toBeInTheDocument();
  });

  it('is offered only to those who may change assets', async () => {
    server(['assets:read']);
    const user = userEvent.setup();
    renderApp('/admin/assets');
    await user.click(await screen.findByRole('button', { name: /importer CSV/ }));
    expect(screen.getByRole('button', { name: 'exporter CSV' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'importer depuis Proxmox ou VMware' })).not.toBeInTheDocument();
  });
});
