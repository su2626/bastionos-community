// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { choose } from '../test/combo';
import { renderApp } from '../test/render';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';

const base = `/orgs/${ORG.id}`;
const me = sessionInfo().user;
const bob = { id: 'u-bob', username: 'bob', display_name: 'Bob Leroy', status: 'active', created_at: '', updated_at: '' };

const holders = (key: boolean) => [
  { user_id: me.id, username: 'alice', has_key: key, ...(key ? { key_created_at: '2026-11-19T18:00:00Z' } : {}) },
  { user_id: 'u-bob', username: 'bob', has_key: true, key_created_at: '2026-11-19T18:00:00Z' },
  { user_id: 'u-carol', username: 'carol', has_key: false },
];

interface Opts {
  permissions: string[];
  frozen?: boolean;
  holder?: boolean;
  hasKey?: boolean;
  /** The OpenBao part of the status; none when the caller may not see it. */
  openbao?: { configured: boolean; seal_allowed: boolean; reachable?: boolean; sealed?: boolean; partly_sealed?: boolean; self_unsealing?: boolean; progress?: number; threshold?: number };
  /** Whether the control plane holds the right to seal. */
  sealPermitted?: boolean;
  noQuorum?: boolean;
  /** What the freeze did to OpenBao. */
  sealResult?: { openbao: string; openbao_error?: string };
}

const settings = {
  gateway_loss_limit_seconds: 900,
  openbao_seal_allowed: false,
  openbao_configured: true,
  openbao_seal_permitted: false,
  updated_at: '2026-11-20T08:00:00Z',
  updated_by_username: 'alice',
};

function server({ permissions, frozen = false, holder = false, hasKey = true, openbao, sealResult, sealPermitted, noQuorum = false }: Opts) {
  // The freeze and the unseal keys change what the status answers next.
  let isFrozen = frozen;
  let bao = openbao;
  const fullFreeze = { id: 'f-full', scope: 'installation', reason: 'compromission suspectée', created_at: '2026-11-19T20:00:00Z', created_by_username: 'bob' };
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    on('GET', '/panic', () => ({
      status: 200,
      body: {
        ...(isFrozen ? { frozen: true, frozen_at: fullFreeze.created_at, freeze: fullFreeze } : { frozen: false }),
        key_holder: holder,
        ...(bao ? { openbao: bao } : {}),
      },
    })),
    on('POST', '/panic/openbao/unseal', (c) => {
      if ((c.body as { key: string }).key === 'wrong') {
        return { status: 400, body: { type: 'about:blank', title: 'OpenBao refused the key', status: 400, code: 'INVALID_KEY' } };
      }
      const progress = (bao?.progress ?? 0) + 1;
      const sealed = progress < (bao?.threshold ?? 0);
      bao = { ...bao, configured: true, seal_allowed: true, reachable: true, sealed, progress: sealed ? progress : 0 };
      return { status: 200, body: bao };
    }),
    on('GET', '/installation/settings', () => ({ status: 200, body: { ...settings, openbao_seal_permitted: sealPermitted ?? openbao?.seal_allowed ?? false } })),
    on('PUT', '/installation/settings', (c) => {
      const next = { ...(c.body as Record<string, unknown>) };
      delete next.code;
      return { status: 200, body: { ...settings, gateway_loss_limit_seconds: undefined, ...next, updated_at: '2026-11-20T09:00:00Z' } };
    }),
    on('GET', '/panic/quorum', () => ({
      status: 200,
      body: noQuorum ? { configured: false, generation: 0, holders: [], armed: false } : {
        configured: true,
        generation: 1,
        threshold: 2,
        holders: holders(hasKey),
        configured_at: '2026-11-19T17:00:00Z',
        armed: true,
        ...(frozen ? { lift: { purpose: 'lift', presented: [{ user_id: 'u-bob', username: 'bob', at: '2026-11-19T20:05:00Z' }], threshold: 2, expires_at: '2026-11-19T20:20:00Z', done: false } } : {}),
      },
    })),
    on('GET', '/panic/freezes', () => ({ status: 200, body: { items: frozen ? [fullFreeze] : [] } })),
    on('GET', `${base}/freezes`, () => ({
      status: 200,
      body: {
        items: [
          { id: 'f-1', scope: 'asset', asset_id: 'a-1', asset_name: 'web-01', reason: 'fuite de clé', created_at: '2026-11-19T19:00:00Z', created_by_username: 'alice' },
          { id: 'f-0', scope: 'user', user_id: 'u-bob', username: 'bob', reason: 'test', created_at: '2026-11-18T19:00:00Z', created_by_username: 'alice', lifted_at: '2026-11-18T20:00:00Z', lifted_by_username: 'alice', lift_method: 'administrator', lift_reason: 'fin du test' },
        ],
      },
    })),
    on('GET', /^\/orgs\/[^/]+\/assets\?/, (c) => ({
      status: 200,
      body: { items: c.path.includes('q=pg') ? [{ id: 'a-pg', name: 'pg-prod-01', address: '10.0.1.5' }] : [{ id: 'a-1', name: 'web-01', address: '10.0.0.11' }] },
    })),
    on('GET', /^\/orgs\/[^/]+\/members\?/, () => ({ status: 200, body: { items: [me, bob] } })),
    on('POST', `${base}/freezes`, (c) => ({ status: 201, body: { id: 'f-2', ...(c.body as object), created_at: '2026-11-19T21:00:00Z' } })),
    on('POST', `${base}/freezes/f-1/lift`, () => ({ status: 200, body: { id: 'f-1', scope: 'asset', reason: 'fuite de clé', created_at: '' } })),
    on('POST', '/panic/freeze', () => {
      isFrozen = true;
      if (sealResult?.openbao === 'sealed' && bao) bao = { ...bao, sealed: true, progress: 0 };
      return { status: 201, body: { ...fullFreeze, connections_terminated: 3, sessions_revoked: 5, ...sealResult } };
    }),
    on('POST', '/panic/quorum/key', () => ({ status: 201, body: { key: 'BPK1-ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRST' } })),
    on('POST', '/panic/presentations', () => ({
      status: 200,
      body: { purpose: 'lift', presented: [{ user_id: 'u-bob', username: 'bob', at: '' }, { user_id: me.id, username: 'alice', at: '' }], threshold: 2, done: true },
    })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
  vi.restoreAllMocks();
});

describe('panic mode', () => {
  it('freezes a member with a reason and lists the active and lifted freezes', async () => {
    const calls = server({ permissions: ['panic:freeze', 'panic:lift', 'members:read', 'assets:read'] });
    const user = userEvent.setup();
    renderApp('/panic?tab=targeted');
    const table = await screen.findByRole('table', { name: 'Gels ciblés' });
    expect(await within(table).findByText('web-01')).toBeInTheDocument();
    expect(within(table).getByText('levé par alice le', { exact: false })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Nouveau gel ciblé' }));
    const form = screen.getByRole('form', { name: 'Nouveau gel ciblé' });
    const freeze = within(form).getByRole('button', { name: 'Geler' });
    expect(freeze).toBeDisabled();
    await choose(user, within(form).getByRole('combobox', { name: 'membre' }), 'bob', /bob/);
    await user.type(within(form).getByRole('textbox', { name: 'motif' }), 'poste volé');
    await user.click(freeze);
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/freezes`)?.body).toEqual({ scope: 'user', user_id: 'u-bob', reason: 'poste volé' });
    });
  });

  it('keeps a searched asset as the target once picked', async () => {
    const calls = server({ permissions: ['panic:freeze', 'assets:read'] });
    const user = userEvent.setup();
    renderApp('/panic?tab=targeted');
    await user.click(await screen.findByRole('button', { name: 'Nouveau gel ciblé' }));
    const form = screen.getByRole('form', { name: 'Nouveau gel ciblé' });
    const field = within(form).getByRole('combobox', { name: 'asset' });
    await choose(user, field, 'pg', /pg-prod-01/);
    await waitFor(() => { expect(field).toHaveValue('pg-prod-01 · 10.0.1.5'); });
    await user.type(within(form).getByRole('textbox', { name: 'motif' }), 'clé exposée');
    await user.click(within(form).getByRole('button', { name: 'Geler' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/freezes`)?.body).toEqual({ scope: 'asset', asset_id: 'a-pg', reason: 'clé exposée' });
    });
  });

  it('lifts a targeted freeze only with a reason and a code', async () => {
    const calls = server({ permissions: ['panic:lift'] });
    const user = userEvent.setup();
    renderApp('/panic?tab=targeted');
    const table = await screen.findByRole('table', { name: 'Gels ciblés' });
    await user.click(await within(table).findByRole('button', { name: 'Lever' }));
    const form = screen.getByRole('form', { name: 'Lever le gel' });
    await user.type(within(form).getByRole('textbox', { name: 'motif' }), 'clé changée');
    const lift = within(form).getByRole('button', { name: /Lever/ });
    expect(lift).toBeDisabled();
    await user.type(within(form).getByRole('textbox', { name: 'code MFA' }), '123 456');
    await user.click(lift);
    await waitFor(() => {
      expect(calls.find((c) => c.path === `${base}/freezes/f-1/lift`)?.body).toEqual({ reason: 'clé changée', code: '123456' });
    });
  });

  it('shows what can be frozen and why not OpenBao, and freezes BastionOS after a confirmation', async () => {
    const calls = server({
      permissions: ['installation:panic:freeze', 'installation:panic:read'],
      openbao: { configured: true, seal_allowed: false, reachable: true, sealed: false, progress: 0, threshold: 3 },
    });
    const user = userEvent.setup();
    renderApp('/panic');
    const form = await screen.findByRole('form', { name: 'Gel complet' });
    // Sealing is off in the installation settings: in sight, greyed, with the reason and the way there.
    const seal = within(form).getByRole('radio', { name: 'BastionOS et OpenBao' });
    expect(seal).toBeDisabled();
    expect(seal).toHaveAccessibleDescription('Désactivé dans les paramètres de l’installation.');
    expect(within(form).getByRole('link', { name: 'Voir le réglage' })).toHaveAttribute('href', '/settings?s=installation');
    expect(within(form).getByRole('radio', { name: 'BastionOS' })).toBeChecked();
    await user.type(within(form).getByRole('textbox', { name: 'motif' }), 'rançongiciel');
    await user.click(within(form).getByRole('button', { name: 'Geler l’installation' }));
    expect(calls.some((c) => c.path === '/panic/freeze')).toBe(false);
    await user.click(within(form).getByRole('button', { name: 'Confirmer le gel complet' }));
    await waitFor(() => {
      expect(calls.find((c) => c.path === '/panic/freeze')?.body).toEqual({ reason: 'rançongiciel', openbao: 'keep' });
    });
  });

  it('says how to open the bundled OpenBao again, without asking for a key', async () => {
    server({
      permissions: ['installation:panic:freeze', 'installation:panic:read'],
      frozen: true,
      openbao: { configured: true, seal_allowed: true, reachable: true, sealed: true, self_unsealing: true, progress: 0, threshold: 1 },
    });
    renderApp('/panic');
    const box = await screen.findByRole('region', { name: 'OpenBao est scellé' });
    expect(within(box).getByText('sudo bastionos unseal')).toBeInTheDocument();
    expect(within(box).getByText(/^Levez d’abord le gel/)).toBeInTheDocument();
    expect(screen.queryByLabelText('clé de descellement d’OpenBao')).not.toBeInTheDocument();
  });

  it('never says OpenBao sealed while a node may be open', async () => {
    server({
      permissions: ['installation:panic:freeze', 'installation:panic:read'],
      frozen: true,
      openbao: { configured: true, seal_allowed: true, reachable: true, sealed: false, partly_sealed: true, progress: 0, threshold: 2 },
    });
    renderApp('/panic');
    expect(await screen.findByText('scellé en partie')).toBeInTheDocument();
    expect(screen.getByRole('form', { name: 'OpenBao n’est scellé qu’en partie' })).toBeInTheDocument();
    expect(screen.queryByText('scellé')).not.toBeInTheDocument();
  });

  it('says when BastionOS may not seal OpenBao', async () => {
    server({
      permissions: ['installation:panic:freeze', 'installation:panic:read'],
      openbao: { configured: true, seal_allowed: true, reachable: true, sealed: false },
      sealPermitted: false,
    });
    renderApp('/panic');
    expect(await screen.findByText('BastionOS n’a pas le droit de sceller cet OpenBao.')).toBeInTheDocument();
    expect(screen.getByRole('radio', { name: 'BastionOS et OpenBao' })).toBeDisabled();
  });

  it('warns that nobody could lift a full freeze, and leads to the holders and to a targeted freeze', async () => {
    server({ permissions: ['panic:freeze', 'installation:panic:freeze', 'installation:panic:read'], noQuorum: true });
    const user = userEvent.setup();
    renderApp('/panic');
    expect(await screen.findByText(/Aucun détenteur de clé : la console ne pourrait pas lever un gel complet/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Voir les détenteurs' })).toHaveAttribute('href', '/panic?tab=quorum');
    await user.click(screen.getByRole('link', { name: 'Nouveau gel ciblé' }));
    expect(await screen.findByRole('form', { name: 'Nouveau gel ciblé' })).toBeInTheDocument();
  });

  it('freezes BastionOS and OpenBao, then unseals OpenBao key by key', async () => {
    const calls = server({
      permissions: ['installation:panic:freeze', 'installation:panic:read'],
      openbao: { configured: true, seal_allowed: true, reachable: true, sealed: false, progress: 0, threshold: 2 },
      sealResult: { openbao: 'sealed' },
    });
    const user = userEvent.setup();
    renderApp('/panic');
    const form = await screen.findByRole('form', { name: 'Gel complet' });
    await user.type(within(form).getByRole('textbox', { name: 'motif' }), 'rançongiciel');
    await user.type(within(form).getByRole('textbox', { name: 'code MFA' }), '123456');
    await user.click(within(form).getByRole('radio', { name: 'BastionOS et OpenBao' }));
    await user.click(within(form).getByRole('button', { name: 'Geler l’installation' }));
    await user.click(within(form).getByRole('button', { name: 'Confirmer le gel complet' }));
    await waitFor(() => {
      expect(calls.find((c) => c.path === '/panic/freeze')?.body).toEqual({ reason: 'rançongiciel', code: '123456', openbao: 'seal' });
    });

    const unseal = await screen.findByRole('form', { name: 'OpenBao est scellé' });
    expect(within(unseal).getByText('0 clé(s) reçue(s) sur 2')).toBeInTheDocument();
    const key = within(unseal).getByLabelText('clé de descellement d’OpenBao');
    const send = within(unseal).getByRole('button', { name: /Envoyer la clé/ });
    await user.type(key, 'wrong');
    await user.click(send);
    expect(await within(unseal).findByRole('alert')).toBeInTheDocument();
    await user.type(key, ' k1 ');
    await user.click(send);
    expect(await within(unseal).findByText('1 clé(s) reçue(s) sur 2')).toBeInTheDocument();
    expect(key).toHaveValue('');
    await user.type(key, 'k2');
    await user.click(send);
    expect(await screen.findByText('OpenBao est descellé.')).toBeInTheDocument();
    expect(screen.queryByRole('form', { name: 'OpenBao est scellé' })).not.toBeInTheDocument();
    expect(calls.filter((c) => c.path === '/panic/openbao/unseal').map((c) => c.body)).toEqual([{ key: 'wrong' }, { key: 'k1' }, { key: 'k2' }]);
  });

  it('follows the seal status after an unseal key: another holder, or a new seal', async () => {
    const opts = {
      permissions: ['installation:panic:read'],
      frozen: true,
      openbao: { configured: true, seal_allowed: true, reachable: true, sealed: true, progress: 0, threshold: 3 },
    };
    server(opts);
    const user = userEvent.setup();
    const { client } = renderApp('/panic');
    const unseal = await screen.findByRole('form', { name: 'OpenBao est scellé' });
    await user.type(within(unseal).getByLabelText('clé de descellement d’OpenBao'), 'k1');
    await user.click(within(unseal).getByRole('button', { name: /Envoyer la clé/ }));
    expect(await within(unseal).findByText('1 clé(s) reçue(s) sur 3')).toBeInTheDocument();
    // Another holder sends the second key: the next status wins over the answer.
    server({ ...opts, openbao: { ...opts.openbao, progress: 2 } });
    await client.invalidateQueries({ queryKey: ['panic', 'status'] });
    expect(await within(unseal).findByText('2 clé(s) reçue(s) sur 3')).toBeInTheDocument();
  });

  it('says when BastionOS is frozen but OpenBao could not be sealed', async () => {
    server({
      permissions: ['installation:panic:freeze', 'installation:panic:read'],
      openbao: { configured: true, seal_allowed: true, reachable: true, sealed: false, progress: 0, threshold: 2 },
      sealResult: { openbao: 'seal_failed', openbao_error: 'HTTP 403: Forbidden' },
    });
    const user = userEvent.setup();
    renderApp('/panic');
    const form = await screen.findByRole('form', { name: 'Gel complet' });
    await user.type(within(form).getByRole('textbox', { name: 'motif' }), 'rançongiciel');
    await user.click(within(form).getByRole('radio', { name: 'BastionOS et OpenBao' }));
    await user.click(within(form).getByRole('button', { name: 'Geler l’installation' }));
    await user.click(within(form).getByRole('button', { name: 'Confirmer le gel complet' }));
    expect(await screen.findByText('BastionOS est gelé, mais OpenBao n’a pas pu être scellé (HTTP 403: Forbidden).')).toBeInTheDocument();
    expect(screen.queryByRole('form', { name: 'OpenBao est scellé' })).not.toBeInTheDocument();
  });

  it('changes the installation settings with a code, for those who configure panic mode', async () => {
    const calls = server({ permissions: ['installation:panic:read', 'installation:panic:configure'] });
    const user = userEvent.setup();
    renderApp('/settings?s=installation');
    const form = await screen.findByRole('form', { name: 'installation' });
    expect(within(form).getByRole('radio', { name: 'Couper après' })).toBeChecked();
    const value = within(form).getByRole('spinbutton', { name: 'durée' });
    expect(value).toHaveValue(15);
    expect(within(form).getByRole('combobox', { name: 'unité' })).toHaveValue('min');
    const save = within(form).getByRole('button', { name: 'enregistrer' });
    expect(save).toBeDisabled();

    // Below 30 seconds is refused before it is sent.
    await user.selectOptions(within(form).getByRole('combobox', { name: 'unité' }), 's');
    expect(within(form).getByText('Entre 30 secondes et 24 heures.')).toBeInTheDocument();
    await user.clear(value);
    await user.type(value, '45');
    await user.click(within(form).getByRole('checkbox', { name: 'Autoriser le scellement d’OpenBao pendant un gel complet' }));
    // The control plane's token lacks sys/seal: said before the day it matters.
    expect(within(form).getByText(/controlplane openbao policy --allow-seal/)).toBeInTheDocument();
    expect(save).toBeDisabled();
    await user.type(within(form).getByRole('textbox', { name: 'code MFA' }), '123 456');
    await user.click(save);
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PUT' && c.path === '/installation/settings')?.body).toEqual({
        gateway_loss_limit_seconds: 45,
        openbao_seal_allowed: true,
        code: '123456',
      });
    });
    expect(await screen.findByText('Réglages enregistrés.')).toBeInTheDocument();
  });

  it('shows the installation settings read-only, and to nobody without the right', async () => {
    server({ permissions: ['installation:panic:read'] });
    renderApp('/settings?s=installation');
    const form = await screen.findByRole('form', { name: 'installation' });
    expect(within(form).getByRole('radio', { name: 'Jamais de coupure' })).toBeDisabled();
    expect(within(form).queryByRole('button', { name: 'enregistrer' })).not.toBeInTheDocument();
    expect(within(form).getByText(/Lecture seule/)).toBeInTheDocument();
  });

  it('hides the installation settings from a user who may not see panic mode', async () => {
    server({ permissions: [] });
    renderApp('/settings?s=installation');
    expect(await screen.findByRole('navigation', { name: 'sections' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'installation' })).not.toBeInTheDocument();
    expect(screen.queryByRole('form', { name: 'installation' })).not.toBeInTheDocument();
  });

  it('shows the freeze to everyone and lets a holder present their key', async () => {
    const calls = server({ permissions: [], frozen: true, holder: true });
    const user = userEvent.setup();
    renderApp('/panic');
    expect(await screen.findByText('■ Installation gelée (mode panique) : la console est en lecture seule.')).toBeInTheDocument();
    expect(await screen.findByText(/1 clé\(s\) présentée\(s\) sur 2/)).toBeInTheDocument();
    const form = screen.getByRole('form', { name: 'Présenter ma clé pour lever le gel complet' });
    await user.type(within(form).getByLabelText('clé de levée'), ' BPK1-AAAA ');
    await user.type(within(form).getByRole('textbox', { name: 'motif' }), 'menace écartée');
    await user.type(within(form).getByRole('textbox', { name: 'code MFA' }), '654321');
    await user.click(within(form).getByRole('button', { name: /Présenter/ }));
    await waitFor(() => {
      expect(calls.find((c) => c.path === '/panic/presentations')?.body).toEqual({ purpose: 'lift', key: 'BPK1-AAAA', code: '654321', reason: 'menace écartée' });
    });
    expect(await screen.findByText('Seuil atteint : le gel complet est levé.')).toBeInTheDocument();
  });

  it('reminds a holder to generate their key and shows it once', async () => {
    server({ permissions: [], holder: true, hasKey: false });
    const user = userEvent.setup();
    renderApp('/');
    await user.click(await screen.findByRole('link', { name: 'Générer ma clé →' }));
    const form = await screen.findByRole('form', { name: 'Ma clé de levée' });
    await user.type(within(form).getByRole('textbox', { name: 'code MFA' }), '111222');
    await user.click(within(form).getByRole('button', { name: /Générer ma clé/ }));
    expect(await screen.findByText('BPK1-ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRST')).toBeInTheDocument();
    expect(screen.getByText(/ne sera plus jamais affichée/)).toBeInTheDocument();
  });
});
