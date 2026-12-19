// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-21T02:00:00.000Z';
const NO_ID = '00000000-0000-0000-0000-000000000000';

function source(over: Record<string, unknown> = {}) {
  return {
    id: 'src-1',
    org_id: ORG.id,
    name: 'PVE',
    kind: 'proxmox',
    url: 'https://pve.example.com:8006',
    ca_pem: '',
    username: '',
    status: 'active',
    name_prefix: '',
    tags: [],
    auto_import: false,
    interval_minutes: 0,
    owner: { id: 'u-alice', name: 'alice' },
    created_at: at,
    updated_at: at,
    last_sync: { id: 'y-1', status: 'succeeded', found: 2, ended_at: at },
    items: { new: 2, imported: 0, ignored: 0, changed: 0, missing: 0 },
    ...over,
  };
}

const item = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id,
  source_id: 'src-1',
  source_name: 'PVE',
  source_kind: 'proxmox',
  remote_id: `qemu:${id}`,
  name,
  address: '10.0.0.1',
  platform: 'linux',
  description: '',
  power: 'running',
  status: 'new',
  missing: false,
  changed: false,
  first_seen_at: at,
  seen_at: at,
  ...over,
});

function server(perms: string[], entitled: boolean, extra: Parameters<typeof fakeServer>[0] = [], configured = true) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'infrastructure-discovery', entitled, configured }] } })),
    on('GET', new RegExp(`^${base}/(nodes|assets|members|groups|zones)`), () => ({ status: 200, body: { items: [] } })),
    ...extra,
    on('GET', new RegExp(`^${base}/discovery-syncs`), () => ({ status: 200, body: { items: [] } })),
  ]);
}

const posted = (calls: Call[], path: string) => calls.filter((c) => c.method === 'POST' && c.path === path);

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('discovery', () => {
  it('creates a Proxmox source, its token sent once and never shown', async () => {
    const calls = server(['assets:write', 'assets:read'], true, [
      on('GET', new RegExp(`^${base}/discovery-sources`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/discovery-items`), () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/discovery-sources`, () => ({ status: 201, body: source() })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/discovery');
    expect(await screen.findByText('Aucune source.')).toBeInTheDocument();
    expect(screen.getAllByRole('link', { name: /découverte/i }).length).toBeGreaterThan(0);
    await user.click(screen.getByRole('button', { name: '+ nouvelle source' }));
    const form = screen.getByRole('form', { name: 'nouvelle source' });
    await user.type(within(form).getByLabelText('nom'), 'PVE');
    await user.selectOptions(within(form).getByLabelText('type'), 'proxmox');
    await user.type(within(form).getByLabelText('adresse (https)'), 'https://pve.example.com:8006');
    const create = within(form).getByRole('button', { name: 'créer ↵' });
    // Without its token, nothing is sent.
    expect(create).toBeDisabled();
    await user.type(within(form).getByLabelText('jeton d’API'), 'root@pam!b=secret');
    const interval = within(form).getByLabelText('toutes les (minutes)');
    await user.clear(interval);
    await user.type(interval, '60');
    await user.click(within(form).getByLabelText('importer automatiquement les nouvelles machines et les changements'));
    await user.click(create);
    await waitFor(() => { expect(posted(calls, `${base}/discovery-sources`)).toHaveLength(1); });
    expect(posted(calls, `${base}/discovery-sources`)[0]?.body).toEqual({
      name: 'PVE',
      kind: 'proxmox',
      url: 'https://pve.example.com:8006',
      ca_pem: '',
      username: '',
      credential: 'root@pam!b=secret',
      status: 'active',
      node_id: NO_ID,
      zone_id: NO_ID,
      name_prefix: '',
      tags: [],
      auto_import: true,
      interval_minutes: 60,
    });
  });

  it('creates cloud sources: an AWS access key, a Google Cloud key file', async () => {
    const calls = server(['assets:write', 'assets:read'], true, [
      on('GET', new RegExp(`^${base}/discovery-sources`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/discovery-items`), () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/discovery-sources`, () => ({ status: 201, body: source() })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/discovery');
    await user.click(await screen.findByRole('button', { name: '+ nouvelle source' }));
    let form = screen.getByRole('form', { name: 'nouvelle source' });
    await user.type(within(form).getByLabelText('nom'), 'AWS Paris');
    await user.selectOptions(within(form).getByLabelText('type'), 'aws');
    expect(within(form).getByLabelText('adresse (https)')).toHaveAttribute('placeholder', 'https://ec2.eu-west-3.amazonaws.com');
    await user.type(within(form).getByLabelText('adresse (https)'), 'https://ec2.eu-west-3.amazonaws.com');
    await user.type(within(form).getByLabelText('ID de clé d’accès'), 'AKIAIOSFODNN7EXAMPLE');
    await user.type(within(form).getByLabelText('clé d’accès secrète'), 'not-a-real-secret');
    await user.click(within(form).getByRole('button', { name: 'créer ↵' }));
    await waitFor(() => { expect(posted(calls, `${base}/discovery-sources`)).toHaveLength(1); });
    expect(posted(calls, `${base}/discovery-sources`)[0]?.body).toMatchObject({
      kind: 'aws', url: 'https://ec2.eu-west-3.amazonaws.com', username: 'AKIAIOSFODNN7EXAMPLE', credential: 'not-a-real-secret',
    });

    await user.click(await screen.findByRole('button', { name: '+ nouvelle source' }));
    form = screen.getByRole('form', { name: 'nouvelle source' });
    await user.type(within(form).getByLabelText('nom'), 'GCP');
    await user.selectOptions(within(form).getByLabelText('type'), 'gcp');
    expect(within(form).queryByLabelText('ID de clé d’accès')).toBeNull();
    await user.type(within(form).getByLabelText('adresse (https)'), 'https://compute.googleapis.com/compute/v1/projects/my-project-1');
    const file = within(form).getByLabelText('clé du compte de service (fichier JSON)');
    await user.upload(file, new File(['{"not":"a key"}'], 'x.json', { type: 'application/json' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent('pas une clé de compte de service');
    const key = JSON.stringify({ type: 'service_account', client_email: 'd@my-project-1.iam.gserviceaccount.com', private_key: '-----BEGIN PRIVATE KEY-----' }, null, 2);
    await user.upload(file, new File([key], 'key.json', { type: 'application/json' }));
    expect(await within(form).findByText(/clé de d@my-project-1.iam.gserviceaccount.com chargée/)).toBeInTheDocument();
    // A key still being read when the kind changes never fills the new
    // kind's credential.
    let release: (v: string) => void = () => undefined;
    const slow = new File(['x'], 'slow.json', { type: 'application/json' });
    Object.defineProperty(slow, 'text', { value: () => new Promise<string>((r) => { release = r; }) });
    await user.upload(file, slow);
    await user.selectOptions(within(form).getByLabelText('type'), 'netbox');
    release(key);
    await new Promise((r) => setTimeout(r, 0));
    expect(within(form).getByLabelText('jeton d’API')).toHaveValue('');
    await user.selectOptions(within(form).getByLabelText('type'), 'gcp');
    await user.upload(within(form).getByLabelText('clé du compte de service (fichier JSON)'), new File([key], 'key.json', { type: 'application/json' }));
    expect(await within(form).findByText(/chargée/)).toBeInTheDocument();
    await user.click(within(form).getByRole('button', { name: 'créer ↵' }));
    await waitFor(() => { expect(posted(calls, `${base}/discovery-sources`)).toHaveLength(2); });
    expect(posted(calls, `${base}/discovery-sources`)[1]?.body).toMatchObject({ kind: 'gcp', username: '', credential: key });
  });

  it('asks for the token again when the address changes', async () => {
    server(['assets:write', 'assets:read'], true, [
      on('GET', new RegExp(`^${base}/discovery-sources`), () => ({ status: 200, body: { items: [source()] } })),
      on('GET', new RegExp(`^${base}/discovery-items`), () => ({ status: 200, body: { items: [] } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/discovery');
    await user.click(await screen.findByRole('button', { name: 'PVE' }));
    await user.click(screen.getByRole('button', { name: 'modifier' }));
    const form = screen.getByRole('form', { name: 'Source PVE' });
    const save = within(form).getByRole('button', { name: 'enregistrer ↵' });
    expect(save).toBeEnabled();
    const url = within(form).getByLabelText('adresse (https)');
    await user.clear(url);
    await user.type(url, 'https://other.example.com');
    expect(within(form).getByRole('alert')).toHaveTextContent('saisissez de nouveau le jeton');
    expect(save).toBeDisabled();
  });

  it('reads a source, then imports what it found and ignores the rest', async () => {
    const calls = server(['assets:write', 'assets:read'], true, [
      on('GET', new RegExp(`^${base}/discovery-sources`), () => ({ status: 200, body: { items: [source()] } })),
      on('GET', new RegExp(`^${base}/discovery-items`), () => ({
        status: 200,
        body: { items: [item('101', 'web-01'), item('102', 'db-01', { address: '', error: 'NAME_TAKEN' })] },
      })),
      on('POST', `${base}/discovery-sources/src-1/sync`, () => ({
        status: 202,
        body: { id: 'y-2', org_id: ORG.id, source_name: 'PVE', trigger: 'manual', status: 'running', found: 0, added: 0, changed: 0, missing: 0, imported: 0, started_at: at },
      })),
      on('POST', `${base}/discovery-items/import`, () => ({
        status: 200,
        body: { results: [{ item_id: '101', outcome: 'created', asset_id: 'a-1' }], remaining: 0 },
      })),
      on('POST', `${base}/discovery-items/ignore`, () => ({ status: 200, body: { changed: 1 } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/discovery');
    expect(await screen.findByText('web-01')).toBeInTheDocument();
    expect(screen.getByText('nom déjà pris (NAME_TAKEN)')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'PVE' }));
    await user.click(screen.getByRole('button', { name: 'lire maintenant' }));
    await waitFor(() => { expect(posted(calls, `${base}/discovery-sources/src-1/sync`)).toHaveLength(1); });
    await user.click(screen.getByRole('button', { name: 'importer les nouvelles et les changements (2)' }));
    await waitFor(() => { expect(posted(calls, `${base}/discovery-items/import`)).toHaveLength(1); });
    expect(posted(calls, `${base}/discovery-items/import`)[0]?.body).toEqual({ source_id: 'src-1' });
    expect((await screen.findAllByText('1 créées, 0 mises à jour, 0 refusées.')).length).toBeGreaterThan(0);

    await user.click(screen.getByLabelText('sélectionner db-01'));
    await user.click(screen.getByRole('button', { name: 'ignorer' }));
    await waitFor(() => { expect(posted(calls, `${base}/discovery-items/ignore`)).toHaveLength(1); });
    expect(posted(calls, `${base}/discovery-items/ignore`)[0]?.body).toEqual({ item_ids: ['102'], ignored: true });
    await user.click(screen.getByLabelText('tout sélectionner sur la page'));
    await user.click(screen.getByRole('button', { name: 'importer' }));
    await waitFor(() => { expect(posted(calls, `${base}/discovery-items/import`)).toHaveLength(2); });
    expect(posted(calls, `${base}/discovery-items/import`)[1]?.body).toEqual({ item_ids: ['101', '102'] });
  });

  it('stays readable once the license ends, and a source can still be deleted', async () => {
    const calls = server(['assets:write', 'assets:read'], false, [
      on('GET', new RegExp(`^${base}/discovery-sources`), () => ({ status: 200, body: { items: [source()] } })),
      on('GET', new RegExp(`^${base}/discovery-items`), () => ({ status: 200, body: { items: [item('101', 'web-01')] } })),
      on('DELETE', `${base}/discovery-sources/src-1`, () => ({ status: 204 })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/discovery');
    expect(await screen.findByText(/plus aucune source n’est lue/)).toBeInTheDocument();
    const name = await screen.findByRole('button', { name: 'PVE' });
    expect(await screen.findByText('web-01')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ nouvelle source' })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('sélectionner web-01')).not.toBeInTheDocument();
    await user.click(name);
    expect(screen.queryByRole('button', { name: 'lire maintenant' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'supprimer' }));
    await user.click(screen.getByRole('button', { name: 'confirmer la suppression' }));
    await waitFor(() => { expect(calls.some((c) => c.method === 'DELETE' && c.path === `${base}/discovery-sources/src-1`)).toBe(true); });
  });

  it('ignores a large selection 200 at a time, and pages the sync history', async () => {
    const many = Array.from({ length: 250 }, (_, i) => item(`i${String(i).padStart(3, '0')}`, `vm-${String(i).padStart(3, '0')}`));
    const sync = (id: string) => ({ id, org_id: ORG.id, source_id: 'src-1', source_name: 'PVE', trigger: 'schedule', status: 'succeeded', found: 1, added: 0, changed: 0, missing: 0, imported: 0, started_at: at, ended_at: at });
    const calls = server(['assets:write', 'assets:read'], true, [
      on('GET', new RegExp(`^${base}/discovery-sources`), () => ({ status: 200, body: { items: [source()] } })),
      on('GET', new RegExp(`^${base}/discovery-items`), () => ({ status: 200, body: { items: many } })),
      on('GET', new RegExp(`^${base}/discovery-syncs\\?.*cursor=p2`), () => ({ status: 200, body: { items: [sync('y-old')] } })),
      on('GET', new RegExp(`^${base}/discovery-syncs`), () => ({ status: 200, body: { items: [sync('y-new')], next_cursor: 'p2' } })),
      on('POST', `${base}/discovery-items/ignore`, (c) => ({ status: 200, body: { changed: (c.body as { item_ids: string[] }).item_ids.length } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/discovery');
    expect(await screen.findByText('vm-249')).toBeInTheDocument();
    await user.click(screen.getByLabelText('tout sélectionner sur la page'));
    await user.click(screen.getByRole('button', { name: 'ignorer' }));
    await waitFor(() => { expect(posted(calls, `${base}/discovery-items/ignore`)).toHaveLength(2); });
    const sent = posted(calls, `${base}/discovery-items/ignore`).map((c) => (c.body as { item_ids: string[] }).item_ids.length);
    expect(sent).toEqual([200, 50]);

    const before = calls.filter((c) => c.method === 'GET' && c.path.includes('cursor=p2')).length;
    expect(before).toBe(0);
    const more = screen.getAllByRole('button', { name: 'afficher plus' }).at(-1);
    if (!more) throw new Error('no button to show more syncs');
    await user.click(more);
    await waitFor(() => { expect(calls.some((c) => c.method === 'GET' && c.path.includes('/discovery-syncs') && c.path.includes('cursor=p2'))).toBe(true); });
  });

  it('says when the installation has no such module', async () => {
    server(['assets:read'], false, [], false);
    renderApp('/admin/discovery');
    expect(await screen.findByText(/module premium \(Infrastructure Discovery\)/)).toBeInTheDocument();
  });
  it('creates a network scan source, with ranges and ports and no credential', async () => {
    const calls = server(['assets:write', 'assets:read'], true, [
      on('GET', new RegExp(`^${base}/discovery-sources`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/discovery-items`), () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/discovery-sources`, () => ({ status: 201, body: source({ kind: 'network', url: '', ranges: ['10.0.0.0/24'], ports: [] }) })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/discovery');
    await user.click(await screen.findByRole('button', { name: '+ nouvelle source' }));
    const form = screen.getByRole('form', { name: 'nouvelle source' });
    await user.type(within(form).getByLabelText('nom'), 'LAN');
    await user.selectOptions(within(form).getByLabelText('type'), 'network');
    expect(within(form).queryByLabelText('adresse (https)')).toBeNull();
    expect(within(form).queryByLabelText('jeton d’API')).toBeNull();
    await user.type(within(form).getByLabelText('plages (CIDR, a-b ou IP)'), '10.0.0.0/24{enter}10.0.1.10-50');
    await user.type(within(form).getByLabelText('ports TCP (vide : ports usuels)'), '22, 3389');
    await user.click(within(form).getByRole('button', { name: 'créer ↵' }));
    await waitFor(() => { expect(posted(calls, `${base}/discovery-sources`)).toHaveLength(1); });
    expect(posted(calls, `${base}/discovery-sources`)[0]?.body).toMatchObject({
      name: 'LAN',
      kind: 'network',
      url: '',
      ca_pem: '',
      credential: '',
      ranges: ['10.0.0.0/24', '10.0.1.10-50'],
      ports: [22, 3389],
    });
  });

  it('lists the accounts found and ignores them; creates and runs a scan', async () => {
    const job = {
      id: 'job-1', org_id: ORG.id, name: 'Linux', all_assets: true, node_ids: [], asset_ids: [], status: 'active', interval_minutes: 1440,
      owner: { id: 'u-alice', name: 'alice' }, created_at: at, updated_at: at,
    };
    const found = {
      id: 'fa-1', asset_id: 'a-1', asset_name: 'web-1', username: 'deploy', uid: 0, gid: 0, home: '/root', shell: '/bin/bash',
      groups: ['root'], login: true, privileged: true, system: false, managed: false, ignored: false, missing: false, first_seen_at: at, seen_at: at,
    };
    const calls = server(['assets:read', 'accounts:read', 'accounts:write'], true, [
      on('GET', new RegExp(`^${base}/discovery-sources`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/discovery-items`), () => ({ status: 200, body: { items: [] } })),
      on('GET', `${base}/account-discovery-jobs`, () => ({ status: 200, body: { items: [job] } })),
      on('GET', new RegExp(`^${base}/account-discovery-runs`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/account-discovery-hosts`), () => ({
        status: 200,
        body: { items: [{ asset_id: 'a-1', asset_name: 'web-1', account_id: 'acc-1', username: 'root', status: 'succeeded', scanned_at: at, accounts: 12, unmanaged: 1, privileged: 2 }] },
      })),
      on('GET', new RegExp(`^${base}/discovered-accounts`), () => ({ status: 200, body: { items: [found] } })),
      on('POST', `${base}/discovered-accounts/ignore`, () => ({ status: 200, body: { changed: 1 } })),
      on('POST', `${base}/account-discovery-jobs/job-1/run`, () => ({
        status: 202,
        body: { id: 'r-1', org_id: ORG.id, job_name: 'Linux', trigger: 'manual', status: 'running', hosts: 0, scanned: 0, failed: 0, found: 0, added: 0, started_at: at },
      })),
      on('POST', `${base}/account-discovery-jobs`, () => ({ status: 201, body: { ...job, id: 'job-2', name: 'Web' } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/discovery');
    await user.click(await screen.findByRole('tab', { name: 'Comptes' }));
    expect(await screen.findByText('deploy')).toBeInTheDocument();
    expect(screen.getByText('12 comptes, 1 non gérés, 2 à privilèges')).toBeInTheDocument();
    expect(screen.getByText('toutes les 24 h')).toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: 'sélectionner deploy@web-1' }));
    await user.click(screen.getByRole('button', { name: 'ignorer' }));
    await waitFor(() => { expect(posted(calls, `${base}/discovered-accounts/ignore`)).toHaveLength(1); });
    expect(posted(calls, `${base}/discovered-accounts/ignore`)[0]?.body).toEqual({ ids: ['fa-1'], ignored: true });
    await user.click(screen.getByRole('button', { name: 'lancer' }));
    await waitFor(() => { expect(posted(calls, `${base}/account-discovery-jobs/job-1/run`)).toHaveLength(1); });
    await user.click(screen.getByRole('button', { name: '+ nouvelle recherche' }));
    const form = screen.getByRole('form', { name: 'nouvelle recherche' });
    await user.type(within(form).getByLabelText('nom'), 'Web');
    const create = within(form).getByRole('button', { name: 'créer ↵' });
    expect(create).toBeDisabled();
    await user.click(within(form).getByLabelText('toutes les ressources Linux et Unix'));
    await user.click(create);
    await waitFor(() => { expect(posted(calls, `${base}/account-discovery-jobs`)).toHaveLength(1); });
    expect(posted(calls, `${base}/account-discovery-jobs`)[0]?.body).toEqual({
      name: 'Web', all_assets: true, node_ids: [], asset_ids: [], status: 'active', interval_minutes: 0,
    });
  });

  it('hides the accounts tab without the accounts permissions', async () => {
    server(['assets:read'], true, [
      on('GET', new RegExp(`^${base}/discovery-sources`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/discovery-items`), () => ({ status: 200, body: { items: [] } })),
    ]);
    renderApp('/admin/discovery');
    expect(await screen.findByText('Aucune source.')).toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: 'Comptes' })).toBeNull();
  });
});
