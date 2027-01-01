// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const asset = {
  id: '0193a9b0-0000-7000-8000-00000000b001',
  org_id: ORG.id,
  name: 'prd-web-01',
  address: '10.0.0.11',
  platform: 'linux',
  node_id: '0193a9b0-0000-7000-8000-00000000c001',
  description: '',
  status: 'active',
  protocols: [{ name: 'ssh', port: 22 }],
  tags: [],
  created_at: '2026-11-17T10:00:00Z',
  updated_at: '2026-11-17T10:00:00Z',
};
const nodes = [
  { id: '0193a9b0-0000-7000-8000-00000000c001', org_id: ORG.id, name: 'production', created_at: '', updated_at: '' },
  { id: '0193a9b0-0000-7000-8000-00000000c002', org_id: ORG.id, parent_id: '0193a9b0-0000-7000-8000-00000000c001', name: 'web', created_at: '', updated_at: '' },
  { id: '0193a9b0-0000-7000-8000-00000000c003', org_id: ORG.id, name: 'recette', created_at: '', updated_at: '' },
];
const account = (id: string, username: string, has_secret: boolean) => ({
  id,
  org_id: ORG.id,
  asset_id: asset.id,
  username,
  credential_type: 'password',
  privileged: false,
  service_account: false,
  description: '',
  has_secret,
  status: 'active',
  created_at: '2026-11-17T10:00:00Z',
  updated_at: '2026-11-17T10:00:00Z',
});
const inUse = (code: string) => ({ status: 409, body: { type: 'about:blank', title: 'Conflict', status: 409, code } });
const all = ['assets:read', 'assets:write', 'assets:disable', 'accounts:read', 'accounts:write', 'secrets:write'];

function server(extra: Parameters<typeof fakeServer>[0], permissions = all) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', '/platforms', () => ({
      status: 200,
      body: {
        items: [
          { id: 'linux', display_name: 'Linux', category: 'host', protocols: [{ name: 'ssh', port: 22 }, { name: 'sftp', port: 22 }], default_protocols: ['ssh'] },
          { id: 'windows', display_name: 'Windows', category: 'host', protocols: [{ name: 'rdp', port: 3389 }, { name: 'ssh', port: 22 }], default_protocols: ['rdp'] },
          { id: 'postgresql', display_name: 'PostgreSQL', category: 'database', protocols: [{ name: 'postgresql', port: 5432 }], default_protocols: ['postgresql'] },
        ],
      },
    })),
    on('GET', `${base}/nodes?limit=500`, () => ({ status: 200, body: { items: nodes } })),
    on('GET', `${base}/inventory/summary`, () => ({
      status: 200,
      body: { nodes: 3, assets_active: 1, assets_disabled: 0, assets_without_account: 0, accounts_active: 1, accounts_privileged: 0, accounts_without_secret: 0 },
    })),
    on('GET', /^\/orgs\/[^/]+\/assets\?/, () => ({ status: 200, body: { items: [asset] } })),
    ...extra,
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

/** A WebSocket to a fake gateway, for rotations. */
class RotationSocket {
  static all: RotationSocket[] = [];
  sent: string[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  constructor(readonly url: string) {
    RotationSocket.all.push(this);
    setTimeout(() => this.onopen?.(), 0);
  }
  send(d: string) {
    this.sent.push(d);
  }
  close() {
    this.onclose?.();
  }
  control(m: object) {
    this.onmessage?.({ data: JSON.stringify(m) });
  }
}

describe('asset page', () => {
  it('rotates a password through the gateway and resolves an uncertain rotation', async () => {
    vi.stubGlobal('WebSocket', RotationSocket);
    RotationSocket.all = [];
    const root = '0193a9b0-0000-7000-8000-00000000d001';
    const rotation = (id: string, status: string, reason?: string) => ({
      id, account_id: root, requested_by: ORG.id, status, created_at: '2026-11-20T10:00:00Z', ...(reason ? { reason } : {}),
    });
    let rotations = [rotation('0193a9b0-0000-7000-8000-00000000e001', 'uncertain', 'verify_unreachable')];
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [account(root, 'root', true)] } })),
      on('GET', `${base}/accounts/${root}/rotations`, () => ({ status: 200, body: { items: rotations } })),
      on('POST', `${base}/accounts/${root}/rotations/0193a9b0-0000-7000-8000-00000000e001/resolve`, () => {
        rotations = [rotation('0193a9b0-0000-7000-8000-00000000e001', 'failed', 'resolved_old')];
        return { status: 200, body: rotations[0] };
      }),
      on('POST', `${base}/accounts/${root}/rotations`, () => {
        rotations = [rotation('0193a9b0-0000-7000-8000-00000000e002', 'pending'), ...rotations];
        return { status: 201, body: { rotation: rotations[0], ticket: 'tk-rotate', expires_at: '2026-11-20T10:00:30Z' } };
      }),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    const row = (await screen.findByText('root')).closest('tr') as HTMLElement;
    await user.click(within(row).getByRole('button', { name: 'rotation' }));
    const panel = screen.getByRole('region', { name: 'rotation du mot de passe de root' });
    // An uncertain rotation is resolved before another one starts.
    expect(await within(panel).findByText('incertaine')).toBeInTheDocument();
    expect(within(panel).getByRole('button', { name: 'faire tourner maintenant' })).toBeDisabled();
    await user.click(within(panel).getByRole('button', { name: 'la cible a l’ancien' }));
    await waitFor(() => {
      expect(calls.filter((c) => c.path.endsWith('/resolve')).map((c) => c.body)).toEqual([{ password: 'old' }]);
    });
    const start = within(panel).getByRole('button', { name: 'faire tourner maintenant' });
    await waitFor(() => {
      expect(start).toBeEnabled();
    });
    await user.click(start);
    await waitFor(() => {
      expect(RotationSocket.all[0]?.sent).toEqual([JSON.stringify({ type: 'start', ticket: 'tk-rotate' })]);
    });
    const ws = RotationSocket.all[0] as RotationSocket;
    act(() => {
      ws.control({ type: 'ready', mode: 'rotate' });
    });
    expect(within(panel).getByRole('status')).toHaveTextContent('changement sur la cible');
    act(() => {
      ws.control({ type: 'rotation', outcome: 'succeeded' });
    });
    expect(within(panel).getByRole('status')).toHaveTextContent('Mot de passe changé sur la cible');
    vi.unstubAllGlobals();
  });

  it('rotates an SSH key through the gateway', async () => {
    vi.stubGlobal('WebSocket', RotationSocket);
    RotationSocket.all = [];
    const deploy = '0193a9b0-0000-7000-8000-00000000d002';
    let rotations: object[] = [];
    server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({
        status: 200,
        body: { items: [{ ...account(deploy, 'deploy', true), credential_type: 'ssh_key' }] },
      })),
      on('GET', `${base}/accounts/${deploy}/rotations`, () => ({ status: 200, body: { items: rotations } })),
      on('POST', `${base}/accounts/${deploy}/rotations`, () => {
        rotations = [{ id: '0193a9b0-0000-7000-8000-00000000e003', account_id: deploy, requested_by: ORG.id, status: 'pending', created_at: '2026-11-21T10:00:00Z' }];
        return { status: 201, body: { rotation: rotations[0], ticket: 'tk-key', expires_at: '2026-11-21T10:00:30Z' } };
      }),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    const row = (await screen.findByText('deploy')).closest('tr') as HTMLElement;
    await user.click(within(row).getByRole('button', { name: 'rotation' }));
    const panel = screen.getByRole('region', { name: 'rotation de la clé SSH de deploy' });
    expect(within(panel).getByText(/authorized_keys/)).toBeInTheDocument();
    await user.click(within(panel).getByRole('button', { name: 'faire tourner maintenant' }));
    await waitFor(() => {
      expect(RotationSocket.all[0]?.sent).toEqual([JSON.stringify({ type: 'start', ticket: 'tk-key' })]);
    });
    act(() => {
      (RotationSocket.all[0] as RotationSocket).control({ type: 'rotation', outcome: 'succeeded' });
    });
    expect(within(panel).getByRole('status')).toHaveTextContent('Clé changée sur la cible');
    vi.unstubAllGlobals();
  });


  it('pushes a password through a privileged account when Secrets Autopilot is entitled', async () => {
    vi.stubGlobal('WebSocket', RotationSocket);
    RotationSocket.all = [];
    const ops = '0193a9b0-0000-7000-8000-00000000d003';
    const app = '0193a9b0-0000-7000-8000-00000000d004';
    let entitled = false;
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({
        status: 200,
        body: { items: [{ ...account(ops, 'ops', true), privileged: true }, account(app, 'app', false)] },
      })),
      on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'secrets-autopilot', entitled, configured: false }] } })),
      on('GET', `${base}/accounts/${app}/rotations`, () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/accounts/${app}/rotations`, () => ({
        status: 201,
        body: {
          rotation: { id: '0193a9b0-0000-7000-8000-00000000e004', account_id: app, requested_by: ORG.id, status: 'pending', created_at: '2026-11-21T10:00:00Z' },
          ticket: 'tk-push',
          expires_at: '2026-11-21T10:00:30Z',
        },
      })),
    ]);
    const user = userEvent.setup();
    const view = renderApp(`/admin/assets/${asset.id}`);
    // Without the entitlement, an account without a secret has nothing to rotate.
    let row = (await screen.findByText('app')).closest('tr') as HTMLElement;
    expect(within(row).queryByRole('button', { name: 'pousser' })).toBeNull();
    view.unmount();
    entitled = true;
    renderApp(`/admin/assets/${asset.id}`);
    row = (await screen.findByText('app')).closest('tr') as HTMLElement;
    await user.click(await within(row).findByRole('button', { name: 'pousser' }));
    const panel = screen.getByRole('region', { name: 'rotation du mot de passe de app' });
    // No secret of its own: only the privileged account is offered.
    expect(within(panel).getAllByRole('option').map((o) => o.textContent)).toEqual(['ops']);
    expect(within(panel).getByText(/compte privilégié choisi/)).toBeInTheDocument();
    await user.click(within(panel).getByRole('checkbox', { name: /créer le compte/ }));
    await user.click(within(panel).getByRole('button', { name: 'faire tourner maintenant' }));
    await waitFor(() => {
      expect(RotationSocket.all[0]?.sent).toEqual([JSON.stringify({ type: 'start', ticket: 'tk-push' })]);
    });
    expect(calls.filter((c) => c.method === 'POST').map((c) => c.body)).toEqual([{ via_account_id: ops, create_account: true }]);
    vi.unstubAllGlobals();
  });

  it('edits an asset and sends only what changed', async () => {
    let current = { ...asset };
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: current })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
      on('PATCH', `${base}/assets/${asset.id}`, (c) => {
        current = { ...current, ...(c.body as object), updated_at: '2026-11-18T08:00:00Z' };
        return { status: 200, body: current };
      }),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    await user.click(await screen.findByRole('button', { name: 'modifier' }));
    const form = screen.getByRole('form', { name: 'modifier l’asset' });
    const name = within(form).getByLabelText('nom');
    await user.clear(name);
    await user.type(name, 'prd-web-02');
    const port = within(form).getByLabelText('port ssh');
    await user.clear(port);
    await user.type(port, '2222');
    await user.click(within(form).getByLabelText('sftp'));
    await user.selectOptions(within(form).getByLabelText('dossier'), 'aucun dossier');
    await user.click(within(form).getByRole('button', { name: /enregistrer/ }));
    expect(await screen.findByRole('heading', { name: 'prd-web-02' })).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'PATCH').map((c) => c.body)).toEqual([
      {
        name: 'prd-web-02',
        node_id: '00000000-0000-0000-0000-000000000000',
        protocols: [
          { name: 'ssh', port: 2222 },
          { name: 'sftp', port: 22 },
        ],
      },
    ]);

    // A platform that accepts none of the protocols starts from its defaults.
    await user.click(screen.getByRole('button', { name: 'modifier' }));
    const again = screen.getByRole('form', { name: 'modifier l’asset' });
    await user.selectOptions(within(again).getByLabelText('plateforme'), 'PostgreSQL');
    expect(within(again).getByLabelText('postgresql')).toBeChecked();
    expect(within(again).getByLabelText('port postgresql')).toHaveValue(5432);
    await user.click(within(again).getByLabelText('postgresql'));
    expect(within(again).getByText('Choisissez au moins un protocole.')).toBeInTheDocument();
    expect(within(again).getByRole('button', { name: /enregistrer/ })).toBeDisabled();
    await user.click(within(again).getByRole('button', { name: 'annuler' }));
    expect(calls.filter((c) => c.method === 'PATCH')).toHaveLength(1);
  });

  const preview = {
    sessions: 12, open_sessions: 0, recordings: 10, recording_bytes: 2048, commands: 230, file_transfers: 4,
    rules_changed: 1, rules_deleted: 2, jump_zones: [] as string[], may_erase_history: false,
  };
  const waiting = { id: 'dr-1', requested_by_username: 'bob', requested_at: '2026-12-31T08:00:00Z', history: 'keep', mine: false };
  const request = {
    id: 'dr-1', asset_id: asset.id, asset_name: asset.name, asset_status: 'disabled', requested_by: 'u-bob', requested_by_username: 'bob', reason: 'remplacé',
    history: 'keep', status: 'pending', created_at: '2026-12-31T08:00:00Z', self_approved: false, may_decide: true, may_erase_history: false,
  };
  /** The asset page, with a deletion asked for when pending is set. */
  const deleting = (o: { pending?: object; request?: object; preview?: object; permissions?: string[] } = {}) => {
    let pending: object | undefined = o.pending;
    return server(
      [
        on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: { ...asset, ...(pending ? { pending_deletion: pending } : {}) } })),
        on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
        on('GET', `${base}/assets/${asset.id}/deletion`, () => ({ status: 200, body: { ...preview, ...o.preview } })),
        on('GET', /\/asset-deletion-requests\?/, () => ({ status: 200, body: { items: pending ? [{ ...request, ...o.request }] : [] } })),
        on('POST', `${base}/assets/${asset.id}/deletion-requests`, () => {
          pending = { ...waiting, mine: true };
          return { status: 201, body: request };
        }),
        on('POST', /\/asset-deletion-requests\/dr-1\//, () => {
          pending = undefined;
          return { status: 200, body: request };
        }),
      ],
      o.permissions ?? ['assets:read'],
    );
  };
  const posts = (calls: ReturnType<typeof server>) => calls.filter((c) => c.method === 'POST').map((c) => [c.path.replace(base, ''), c.body]);

  it('lets whoever sees the asset ask for its deletion, with a reason, then withdraw it', async () => {
    const calls = deleting();
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    const ask = await screen.findByRole('button', { name: 'demander la suppression' });
    expect(screen.queryByRole('button', { name: 'désactiver' })).not.toBeInTheDocument();
    await user.click(ask);
    const dialog = screen.getByRole('dialog', { name: 'Demander la suppression de prd-web-01' });
    expect(within(dialog).getByLabelText('garder l’historique')).toBeChecked();
    expect(within(dialog).getByRole('button', { name: 'envoyer la demande' })).toBeDisabled();
    await user.type(within(dialog).getByLabelText('pourquoi ?'), 'remplacé');
    await user.click(within(dialog).getByLabelText('effacer l’historique'));
    expect(within(dialog).getByText(/^Effacement définitif/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'envoyer la demande' }));
    expect(await screen.findByText(/^Vous avez demandé la suppression/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'demander la suppression' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'retirer la demande' }));
    expect(await screen.findByRole('button', { name: 'demander la suppression' })).toBeInTheDocument();
    expect(posts(calls)).toEqual([
      [`/assets/${asset.id}/deletion-requests`, { reason: 'remplacé', history: 'erase' }],
      ['/asset-deletion-requests/dr-1/cancel', undefined],
    ]);
  });

  it('tells the others that the deletion is asked for, and lets them ask nothing more', async () => {
    deleting({ pending: waiting });
    renderApp(`/admin/assets/${asset.id}`);
    expect(await screen.findByText(/^Suppression demandée par bob le .* En attente d’approbation\.$/)).toBeInTheDocument();
    for (const name of ['demander la suppression', 'examiner', 'retirer la demande']) expect(screen.queryByRole('button', { name })).not.toBeInTheDocument();
  });

  it('shows an approver what goes before they approve', async () => {
    const calls = deleting({ pending: waiting, permissions: ['assets:read', 'assets:delete'] });
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    await user.click(await screen.findByRole('button', { name: 'examiner' }));
    const dialog = screen.getByRole('dialog', { name: 'Supprimer prd-web-01' });
    expect(await within(dialog).findByText('10 (2.0 Kio)')).toBeInTheDocument();
    expect(within(dialog).getByText('remplacé')).toBeInTheDocument();
    expect(posts(calls)).toEqual([]);
    await user.click(within(dialog).getByRole('button', { name: 'approuver et supprimer' }));
    expect(await screen.findByRole('heading', { name: 'Assets' })).toBeInTheDocument();
    expect(posts(calls)).toEqual([['/asset-deletion-requests/dr-1/approve', {}]]);
  });

  it('lets an approver approve as soon as they have disabled the asset', async () => {
    let status = 'active';
    server(
      [
        on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: { ...asset, status, pending_deletion: waiting } })),
        on('PATCH', `${base}/assets/${asset.id}`, () => {
          status = 'disabled';
          return { status: 200, body: { ...asset, status } };
        }),
        on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
        on('GET', `${base}/assets/${asset.id}/deletion`, () => ({ status: 200, body: preview })),
        on('GET', /\/asset-deletion-requests\?/, () => ({ status: 200, body: { items: [{ ...request, asset_status: status }] } })),
      ],
      ['assets:read', 'assets:write', 'assets:disable', 'assets:delete'],
    );
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    await screen.findByRole('button', { name: 'examiner' });
    await user.click(screen.getByRole('button', { name: 'désactiver' }));
    await screen.findByRole('button', { name: 'réactiver' });
    await user.click(screen.getByRole('button', { name: 'examiner' }));
    const dialog = screen.getByRole('dialog', { name: 'Supprimer prd-web-01' });
    await waitFor(() => { expect(within(dialog).getByRole('button', { name: 'approuver et supprimer' })).toBeEnabled(); });
  });

  it('refuses with a comment, and says what stands in the way of an approval', async () => {
    const calls = deleting({
      pending: waiting,
      request: { asset_status: 'active', history: 'erase' },
      preview: { open_sessions: 2, jump_zones: ['dmz'] },
      permissions: ['assets:read', 'assets:delete'],
    });
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    await user.click(await screen.findByRole('button', { name: 'examiner' }));
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'examiner' }));
    const dialog = screen.getByRole('dialog');
    expect(await within(dialog).findByText('Sessions ouvertes : 2. Coupez-les d’abord.')).toBeInTheDocument();
    expect(within(dialog).getByText(/^Machine de rebond de : dmz/)).toBeInTheDocument();
    expect(within(dialog).getByText(/il faut le désactiver d’abord/)).toBeInTheDocument();
    expect(within(dialog).getByText(/^Effacer l’historique demande un droit/)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'approuver, supprimer et effacer' })).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: 'refuser' })).toBeDisabled();
    await user.type(within(dialog).getByLabelText('commentaire'), 'encore utilisé');
    await user.click(within(dialog).getByRole('button', { name: 'refuser' }));
    expect(await screen.findByRole('button', { name: 'demander la suppression' })).toBeInTheDocument();
    expect(posts(calls)).toEqual([['/asset-deletion-requests/dr-1/deny', { comment: 'encore utilisé' }]]);
  });

  it('shows what the gateways trusted and forgets it after a confirmation', async () => {
    const fp = 'SHA256:' + Array.from({ length: 32 }, () => 'ab').join(':');
    let current: Record<string, unknown> = {
      ...asset,
      platform: 'windows',
      protocols: [{ name: 'rdp', port: 3389 }, { name: 'ssh', port: 22 }],
      ssh_host_key_fingerprint: 'SHA256:q9Xk3lH0abcdefghijklmnopqrstuvwxyz0123456789',
      rdp_certificate_fingerprint: fp,
    };
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: current })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
      on('PATCH', `${base}/assets/${asset.id}`, () => {
        current = { ...current, rdp_certificate_fingerprint: undefined };
        return { status: 200, body: current };
      }),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    expect(await screen.findByText(fp)).toBeInTheDocument();
    expect(screen.getByText(/^SHA256:q9Xk3lH0/)).toBeInTheDocument();
    const forget = screen.getAllByRole('button', { name: 'oublier' });
    expect(forget).toHaveLength(2);
    await user.click(forget[1] as HTMLElement);
    expect(calls.filter((c) => c.method === 'PATCH')).toHaveLength(0);
    await user.click(screen.getByRole('button', { name: 'oublier le certificat ?' }));
    await waitFor(() => {
      expect(screen.queryByText(fp)).not.toBeInTheDocument();
    });
    expect(calls.filter((c) => c.method === 'PATCH').map((c) => c.body)).toEqual([{ forget_rdp_certificate: true }]);
    expect(screen.getByText('pas encore vu : la première connexion le retiendra')).toBeInTheDocument();
  });

  it('chooses how the RDP certificate is checked', async () => {
    let current: Record<string, unknown> = { ...asset, platform: 'windows', protocols: [{ name: 'rdp', port: 3389 }] };
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: current })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
      on('PATCH', `${base}/assets/${asset.id}`, (c) => {
        current = { ...current, ...(c.body as object) };
        return { status: 200, body: current };
      }),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    expect(await screen.findByText('première connexion')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'modifier la vérification RDP' }));
    await user.selectOptions(screen.getByRole('combobox', { name: 'vérification RDP' }), 'authority');
    await user.type(screen.getByLabelText('nom du certificat (vide : l’adresse)'), 'win-01.acme.test');
    await user.click(screen.getByRole('button', { name: 'enregistrer' }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PATCH').map((c) => c.body)).toEqual([
        { rdp_certificate_check: 'authority', rdp_certificate_ca: '', rdp_certificate_name: 'win-01.acme.test' },
      ]);
    });
  });

  it('edits and deletes accounts', async () => {
    const root = '0193a9b0-0000-7000-8000-00000000d001';
    const spare = '0193a9b0-0000-7000-8000-00000000d002';
    let items = [account(root, 'root', true), account(spare, 'spare', false)];
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items } })),
      on('PATCH', `${base}/accounts/${root}`, (c) => {
        items = items.map((a) => (a.id === root ? { ...a, ...(c.body as object) } : a));
        return { status: 200, body: items[0] };
      }),
      on('DELETE', `${base}/accounts/${spare}`, () => {
        items = items.filter((a) => a.id !== spare);
        return { status: 204 };
      }),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    const row = (await screen.findByText('root')).closest('tr') as HTMLElement;
    expect(within(row).getByRole('link', { name: 'se connecter' })).toHaveAttribute('href', '/connect/root%40prd-web-01');
    await user.click(within(row).getByRole('button', { name: 'modifier' }));
    const form = screen.getByRole('form', { name: 'modifier root' });
    // A stored secret locks the type.
    expect(within(form).getByLabelText('type')).toBeDisabled();
    await user.click(within(form).getByLabelText('compte à privilèges'));
    await user.type(within(form).getByLabelText('description'), 'admin');
    await user.click(within(form).getByRole('button', { name: /enregistrer/ }));
    await waitFor(() => {
      expect(screen.queryByRole('form', { name: 'modifier root' })).not.toBeInTheDocument();
    });
    expect(calls.filter((c) => c.method === 'PATCH').map((c) => c.body)).toEqual([{ privileged: true, description: 'admin' }]);
    expect(await within(row).findByText('oui')).toBeInTheDocument();

    const spareRow = screen.getByText('spare').closest('tr') as HTMLElement;
    await user.click(within(spareRow).getByRole('button', { name: 'supprimer' }));
    await user.click(within(spareRow).getByRole('button', { name: 'supprimer spare ?' }));
    await waitFor(() => {
      expect(screen.queryByText('spare')).not.toBeInTheDocument();
    });
  });

  it('creates an account with its password in one go, and retries only the secret when the vault fails', async () => {
    const made = '0193a9b0-0000-7000-8000-00000000d009';
    let items: ReturnType<typeof account>[] = [];
    let vault = 0;
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items } })),
      on('POST', `${base}/assets/${asset.id}/accounts`, () => {
        items = [account(made, 'deploy', false)];
        return { status: 201, body: items[0] };
      }),
      on('PUT', `${base}/accounts/${made}/secret`, () => {
        vault += 1;
        if (vault === 1) return { status: 503, body: { type: 'about:blank', title: 'Secret store unavailable', status: 503, code: 'SECRETS_UNAVAILABLE' } };
        items = [account(made, 'deploy', true)];
        return { status: 204 };
      }),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    await user.click(await screen.findByRole('button', { name: '+ nouveau compte' }));
    const form = screen.getByRole('form', { name: 'nouveau compte' });
    await user.type(within(form).getByLabelText('compte'), 'deploy');
    await user.type(within(form).getByLabelText('mot de passe'), 'Une-Phrase-Longue');
    await user.click(within(form).getByRole('button', { name: /créer/ }));
    expect(await within(form).findByText(/Le compte est créé, mais son secret/)).toBeInTheDocument();
    expect(within(form).getByLabelText('compte')).toBeDisabled();
    await user.click(within(form).getByRole('button', { name: /envoyer au coffre/ }));
    await waitFor(() => {
      expect(screen.queryByRole('form', { name: 'nouveau compte' })).not.toBeInTheDocument();
    });
    expect(calls.filter((c) => c.method === 'POST').map((c) => c.body)).toEqual([{ username: 'deploy', credential_type: 'password', privileged: false }]);
    expect(calls.filter((c) => c.method === 'PUT').map((c) => c.body)).toEqual([{ password: 'Une-Phrase-Longue' }, { password: 'Une-Phrase-Longue' }]);
  });

  it('creates a service account, privileged, and marks it in the list (ADR-0153)', async () => {
    const made = '0193a9b0-0000-7000-8000-00000000d00a';
    let items: ReturnType<typeof account>[] = [];
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items } })),
      on('POST', `${base}/assets/${asset.id}/accounts`, () => {
        items = [{ ...account(made, 'bastionos', true), privileged: true, service_account: true }];
        return { status: 201, body: items[0] };
      }),
      on('PUT', `${base}/accounts/${made}/secret`, () => ({ status: 204 })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    await user.click(await screen.findByRole('button', { name: '+ nouveau compte' }));
    const form = screen.getByRole('form', { name: 'nouveau compte' });
    await user.type(within(form).getByLabelText('compte'), 'bastionos');
    await user.type(within(form).getByLabelText('mot de passe'), 'Une-Phrase-Longue');
    await user.click(within(form).getByLabelText(/compte de service/));
    expect(within(form).getByLabelText('compte à privilèges')).toBeChecked();
    expect(within(form).getByLabelText('compte à privilèges')).toBeDisabled();
    await user.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(screen.queryByRole('form', { name: 'nouveau compte' })).not.toBeInTheDocument();
    });
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ username: 'bastionos', credential_type: 'password', privileged: true, service_account: true });
    expect(await screen.findByText('service')).toBeInTheDocument();
  });

  it('creates a token account with its token and the cluster authority', async () => {
    const made = '0193a9b0-0000-7000-8000-00000000d00a';
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/assets/${asset.id}/accounts`, () => ({ status: 201, body: { ...account(made, 'deployer', false), credential_type: 'token' } })),
      on('PUT', `${base}/accounts/${made}/secret`, () => ({ status: 204 })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    await user.click(await screen.findByRole('button', { name: '+ nouveau compte' }));
    const form = screen.getByRole('form', { name: 'nouveau compte' });
    await user.type(within(form).getByLabelText('compte'), 'deployer');
    await user.selectOptions(within(form).getByLabelText('type'), 'token');
    expect(within(form).queryByLabelText('mot de passe')).not.toBeInTheDocument();
    await user.type(within(form).getByLabelText('jeton'), ' fake-cluster-token ');
    await user.type(within(form).getByLabelText('autorité du serveur'), '-----BEGIN CERTIFICATE-----');
    await user.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PUT')).toHaveLength(1);
    });
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ username: 'deployer', credential_type: 'token', privileged: false });
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ token: 'fake-cluster-token', ca_certificate: '-----BEGIN CERTIFICATE-----\n' });
  });

  it('creates an SSH certificate account without a secret (ADR-0120)', async () => {
    const made = '0193a9b0-0000-7000-8000-00000000d00b';
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/assets/${asset.id}/accounts`, () => ({ status: 201, body: { ...account(made, 'root', false), credential_type: 'certificate' } })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    await user.click(await screen.findByRole('button', { name: '+ nouveau compte' }));
    const form = screen.getByRole('form', { name: 'nouveau compte' });
    await user.type(within(form).getByLabelText('compte'), 'root');
    await user.selectOptions(within(form).getByLabelText('type'), 'certificate');
    expect(within(form).getByText(/certificat valable 5 minutes/)).toBeInTheDocument();
    // No X.509 subject on an SSH server.
    expect(within(form).queryByText(/serialNumber=/)).not.toBeInTheDocument();
    expect(within(form).getByLabelText('mot de passe')).toHaveAttribute('placeholder', 'mot de passe facultatif (si le serveur en demande aussi un)');
    await user.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(screen.queryByRole('form', { name: 'nouveau compte' })).not.toBeInTheDocument();
    });
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ username: 'root', credential_type: 'certificate', privileged: false });
    expect(calls.filter((c) => c.method === 'PUT')).toHaveLength(0);
  });

  it('sets up the SSH authority and shows the server command (ADR-0120)', async () => {
    const ca = { public_key: 'ssh-ed25519 AAAAC3Nza bastionos-org-x', sha256: 'SHA256:abc', setup_script: "#!/bin/sh\nkey='ssh-ed25519 AAAAC3Nza'\n" };
    let set = false;
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({
        status: 200,
        body: { items: [{ ...account('0193a9b0-0000-7000-8000-00000000d00c', 'root', false), credential_type: 'certificate' }] },
      })),
      on('GET', `${base}/ssh-ca`, () => (set ? { status: 200, body: ca } : { status: 404, body: { code: 'NOT_FOUND', title: 'Not found' } })),
      on('POST', `${base}/ssh-ca`, () => {
        set = true;
        return { status: 200, body: { ...ca, created: true } };
      }),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    await user.click(await screen.findByRole('button', { name: 'créer l’autorité SSH' }));
    expect(await screen.findByText('SHA256:abc')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'POST' && c.path.endsWith('/ssh-ca'))).toHaveLength(1);
    expect(screen.getByLabelText('Par le réseau').textContent).toBe(`curl -fsSL ${window.location.origin}/api/v1/ssh-ca/${ORG.id}/setup.sh | sudo sh`);
    expect(screen.getByLabelText('Sans réseau : à coller dans un terminal du serveur').textContent).toContain("sudo sh <<'BASTIONOS_SSH_CA'");
  });

  it('creates a database certificate account without a secret', async () => {
    const made = '0193a9b0-0000-7000-8000-00000000d00b';
    const pg = { ...asset, name: 'pg-prod', platform: 'postgresql', protocols: [{ name: 'postgresql', port: 5432 }] };
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: pg })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/assets/${asset.id}/accounts`, () => ({ status: 201, body: { ...account(made, 'app', false), credential_type: 'certificate' } })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    await user.click(await screen.findByRole('button', { name: '+ nouveau compte' }));
    const form = screen.getByRole('form', { name: 'nouveau compte' });
    await user.type(within(form).getByLabelText('compte'), 'app');
    await user.selectOptions(within(form).getByLabelText('type'), 'certificate');
    expect(within(form).getByText(/certificat émis par OpenBao/)).toBeInTheDocument();
    // The subject the server must require names the organization (PT-07).
    expect(within(form).getByText(`/O=BastionOS/CN=app/serialNumber=${ORG.id}`)).toBeInTheDocument();
    expect(within(form).getByLabelText('mot de passe')).toHaveAttribute('placeholder', 'mot de passe facultatif (obligatoire pour Redis)');
    await user.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(screen.queryByRole('form', { name: 'nouveau compte' })).not.toBeInTheDocument();
    });
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ username: 'app', credential_type: 'certificate', privileged: false });
    expect(calls.filter((c) => c.method === 'PUT')).toHaveLength(0);
  });

  it('sets up the database authority and shows what to set on the server (ADR-0091)', async () => {
    const pg = { ...asset, name: 'pg-prod', platform: 'postgresql', protocols: [{ name: 'postgresql', port: 5432 }] };
    const ca = { certificate: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n', sha256: 'ab12', not_after: '2036-11-22T10:00:00Z' };
    let set = false;
    const calls = server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: pg })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({
        status: 200,
        body: { items: [{ ...account('0193a9b0-0000-7000-8000-00000000d00c', 'app_cert', false), credential_type: 'certificate' }] },
      })),
      on('GET', `${base}/assets/${asset.id}/client-ca`, () =>
        set ? { status: 200, body: ca } : { status: 404, body: { type: 'about:blank', title: 'Not found', status: 404, code: 'NOT_FOUND' } },
      ),
      on('POST', `${base}/assets/${asset.id}/client-ca`, () => {
        set = true;
        return { status: 200, body: { ...ca, created: true } };
      }),
      on('DELETE', `${base}/assets/${asset.id}/client-ca`, () => {
        set = false;
        return { status: 204 };
      }),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    const panel = await screen.findByRole('region', { name: 'mTLS : certificats clients' });
    expect(await within(panel).findByText(/Pas encore d’autorité/)).toBeInTheDocument();
    await user.click(within(panel).getByRole('button', { name: 'configurer le mTLS' }));
    expect(await within(panel).findByText('ab12')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'POST')).toHaveLength(1);
    // The server requires the account's subject, organization included.
    const setup = within(panel).getByLabelText('PostgreSQL 14 et plus');
    expect(setup.textContent).toContain("ssl_ca_file = 'bastionos-pg-prod-ca.pem'");
    expect(setup.textContent).toContain('hostssl all "app_cert" all cert clientname=DN map=bastionos');
    expect(setup.textContent).toContain(`bastionos "serialNumber=${ORG.id},CN=app_cert,O=BastionOS" "app_cert"`);
    expect(within(panel).queryByLabelText('MySQL et MariaDB')).not.toBeInTheDocument();
    expect(within(panel).getByRole('button', { name: 'télécharger l’autorité' })).toBeInTheDocument();
    await user.click(within(panel).getByRole('button', { name: 'supprimer l’autorité' }));
    await user.click(within(panel).getByRole('button', { name: /^confirmer : comptes certificat refusés/ }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'DELETE')).toHaveLength(1);
    });
    expect(await within(panel).findByRole('button', { name: 'configurer le mTLS' })).toBeInTheDocument();
  });

  it('shows no mTLS panel for an asset without a database protocol', async () => {
    server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
    ]);
    renderApp(`/admin/assets/${asset.id}`);
    expect(await screen.findByRole('button', { name: '+ nouveau compte' })).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'mTLS : certificats clients' })).not.toBeInTheDocument();
  });

  it('locks the account type while it is being created, and unlocks it when creation fails', async () => {
    server([
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [] } })),
      on('POST', `${base}/assets/${asset.id}/accounts`, () => ({ status: 409, delay: 50, body: { type: 'about:blank', title: 'Conflict', status: 409, code: 'CONFLICT' } })),
    ]);
    const user = userEvent.setup();
    renderApp(`/admin/assets/${asset.id}`);
    await user.click(await screen.findByRole('button', { name: '+ nouveau compte' }));
    const form = screen.getByRole('form', { name: 'nouveau compte' });
    await user.type(within(form).getByLabelText('compte'), 'deploy');
    await user.click(within(form).getByRole('button', { name: /créer/ }));
    expect(within(form).getByLabelText('type')).toBeDisabled();
    await waitFor(() => {
      expect(within(form).getByLabelText('type')).toBeEnabled();
    });
    expect(within(form).queryByText(/Le compte est créé/)).not.toBeInTheDocument();
  });

  it('creates an asset with its first account and password', async () => {
    const made = '0193a9b0-0000-7000-8000-00000000d009';
    const calls = server([
      on('POST', `${base}/assets`, () => ({ status: 201, body: asset })),
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [account(made, 'deploy', true)] } })),
      on('POST', `${base}/assets/${asset.id}/accounts`, () => ({ status: 201, body: account(made, 'deploy', false) })),
      on('PUT', `${base}/accounts/${made}/secret`, () => ({ status: 204 })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/assets');
    await user.click(await screen.findByRole('button', { name: 'nouvel asset' }));
    const form = screen.getByRole('form', { name: 'nouvel asset' });
    await user.type(within(form).getByLabelText('nom'), 'prd-web-01');
    await user.type(within(form).getByLabelText('adresse'), '10.0.0.11');
    expect(within(form).queryByLabelText('mot de passe')).not.toBeInTheDocument();
    await user.type(within(form).getByLabelText('compte'), 'deploy');
    await user.type(within(form).getByLabelText('mot de passe'), 'Une-Phrase-Longue');
    await user.click(within(form).getByRole('button', { name: /créer/ }));
    expect(await screen.findByText('deploy')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'POST').map((c) => c.path)).toEqual([`${base}/assets`, `${base}/assets/${asset.id}/accounts`]);
    expect(calls.find((c) => c.method === 'POST' && c.path.endsWith('/accounts'))?.body).toEqual({ username: 'deploy', credential_type: 'password', privileged: false });
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ password: 'Une-Phrase-Longue' });
  });

  it('stores the first secret again on retry, and says which template pushes did not queue', async () => {
    const made = '0193a9b0-0000-7000-8000-00000000d009';
    let puts = 0;
    const calls = server([
      on('POST', `${base}/assets`, () => ({ status: 201, body: asset })),
      on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
      on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [account(made, 'deploy', true)] } })),
      on('POST', `${base}/assets/${asset.id}/accounts`, () => ({ status: 201, body: account(made, 'deploy', false) })),
      on('PUT', `${base}/accounts/${made}/secret`, () => {
        puts++;
        return puts === 1 ? { status: 503, body: { type: 'about:blank', title: 'Unavailable', status: 503, code: 'VAULT_UNAVAILABLE' } } : { status: 204 };
      }),
      on('GET', `${base}/account-templates`, () => ({
        status: 200,
        body: { items: [{ id: 't-app', org_id: ORG.id, name: 'app', username: 'app', credential_type: 'password', privileged: false, description: '', has_secret: false, status: 'active', accounts: 0, following: 0, secret_strategy: 'per_asset', password_rules: { length: 0, symbols: true, exclude: '' }, push_via: '', created_at: asset.created_at, updated_at: asset.created_at }] },
      })),
      on('POST', `${base}/account-templates/t-app/apply`, () => ({
        status: 200,
        body: { items: [{ asset_id: asset.id, account_id: 'c-app', outcome: 'created', push: { status: 'no_privileged_account' } }] },
      })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/assets');
    await user.click(await screen.findByRole('button', { name: 'nouvel asset' }));
    const form = screen.getByRole('form', { name: 'nouvel asset' });
    await user.type(within(form).getByLabelText('nom'), 'prd-web-01');
    await user.type(within(form).getByLabelText('adresse'), '10.0.0.11');
    await user.type(within(form).getByLabelText('compte'), 'deploy');
    await user.type(within(form).getByLabelText('mot de passe'), 'Une-Phrase-Longue');
    await user.click(await within(form).findByRole('checkbox', { name: 'app' }));
    await user.click(within(form).getByRole('button', { name: /créer/ }));
    await user.click(await within(form).findByRole('button', { name: /reprendre/ }));
    // The account is not made twice; its secret is stored this time.
    await waitFor(() => {
      expect(puts).toBe(2);
    });
    expect(calls.filter((c) => c.method === 'POST' && c.path.endsWith('/accounts'))).toHaveLength(1);
    expect(await within(form).findByText(/1 compte\(s\) sans secret : aucun compte privilégié avec secret/)).toBeInTheDocument();
    await user.click(within(form).getByRole('button', { name: /fermer/ }));
    expect(await screen.findByText('deploy')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'POST' && c.path.endsWith('/apply'))).toHaveLength(1);
  });

  it('offers no delete without the permission on secrets', async () => {
    server(
      [
        on('GET', `${base}/assets/${asset.id}`, () => ({ status: 200, body: asset })),
        on('GET', `${base}/assets/${asset.id}/accounts?limit=500`, () => ({ status: 200, body: { items: [account('0193a9b0-0000-7000-8000-00000000d001', 'root', false)] } })),
      ],
      ['assets:read', 'assets:write', 'accounts:read', 'accounts:write'],
    );
    renderApp(`/admin/assets/${asset.id}`);
    const row = (await screen.findByText('root')).closest('tr') as HTMLElement;
    expect(within(row).getByRole('button', { name: 'modifier' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'supprimer' })).not.toBeInTheDocument();
  });
});

describe('nodes', () => {
  it('creates, moves and deletes nodes from the asset list', async () => {
    const calls = server([
      on('POST', `${base}/nodes`, () => ({ status: 201, body: { ...nodes[2], id: '0193a9b0-0000-7000-8000-00000000c009', name: 'bases' } })),
      on('PATCH', `${base}/nodes/${nodes[1]?.id ?? ''}`, () => ({ status: 200, body: nodes[1] })),
      on('DELETE', `${base}/nodes/${nodes[0]?.id ?? ''}`, () => inUse('NODE_NOT_EMPTY')),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/assets');
    const tree = await screen.findByRole('navigation', { name: 'dossiers' });
    const act = async (name: string, item: string) => {
      await user.click(await within(tree).findByRole('button', { name: `actions du dossier ${name}` }));
      await user.click(screen.getByRole('menuitem', { name: item }));
    };
    await act('production', 'nouveau sous-dossier');
    await user.type(within(tree).getByRole('textbox', { name: 'nom du dossier' }), 'bases{Enter}');
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'POST').map((c) => c.body)).toEqual([{ name: 'bases', parent_id: nodes[0]?.id }]);
    });

    // production/web moves to the top; it cannot go below itself.
    await act('web', 'déplacer dans…');
    const pick = screen.getByRole('group', { name: 'déplacer dans…' });
    expect(within(pick).queryByRole('button', { name: 'production / web' })).not.toBeInTheDocument();
    await user.click(within(pick).getByRole('button', { name: '(racine)' }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PATCH').map((c) => c.body)).toEqual([{ parent_id: '00000000-0000-0000-0000-000000000000' }]);
    });

    // An empty name changes nothing; a folder that is not empty stays.
    await act('web', 'renommer');
    await user.clear(within(tree).getByRole('textbox', { name: 'nom du dossier' }));
    await user.keyboard('{Enter}');
    expect(calls.filter((c) => c.method === 'PATCH')).toHaveLength(1);
    await act('production', 'supprimer');
    expect(await within(tree).findByText(/Ce dossier contient encore/)).toBeInTheDocument();
  });
});
