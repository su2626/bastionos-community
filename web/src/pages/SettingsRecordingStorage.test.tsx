// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { validBucket, validEndpoint } from '../lib/recordingStorage';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const path = '/installation/recording-storage';
const own = {
  enabled: true, kind: 'installation', can_delete: true, elsewhere: 0, elsewhere_bytes: 0, former_copies: 0,
  move: { state: 'idle', moved: 0, failed: 0 },
};
const s3 = { endpoint: 'https://s3.corp.example', region: 'eu', bucket: 'recordings', prefix: '', path_style: true, ca_pem: '', access_key: 'AK1' };
const chosen = { ...own, kind: 's3', s3, updated_at: '2026-12-31T08:00:00Z', updated_by: 'alice' };

const READ = ['installation:organizations:read', 'installation:system:read'];
const WRITE = [...READ, 'installation:system:write'];

function server(permissions: string[], extra: Parameters<typeof fakeServer>[0]) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions } })),
    ...extra,
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('Storage of recordings', () => {
  it('chooses a bucket, tried first, and says why it refused', async () => {
    let refuse = true;
    const calls = server(WRITE, [
      on('GET', path, () => ({ status: 200, body: own })),
      on('POST', `${path}/test`, () => ({ status: 200, body: { ok: true, can_delete: true } })),
      on('PUT', path, (c: Call) => {
        if (refuse) {
          refuse = false;
          return { status: 409, body: { status: 409, code: 'STORAGE_REFUSED', title: 'refused', detail: 'AccessDenied: no' } };
        }
        const bucket = { ...(c.body as { s3: Record<string, unknown> }).s3 };
        delete bucket.secret_key;
        return { status: 200, body: { ...chosen, s3: bucket } };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/settings?s=recordings');
    await user.click(await screen.findByLabelText('Bucket S3'));
    const save = screen.getByRole('button', { name: 'enregistrer' });
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText('Adresse du service (vide pour AWS)'), 'http://s3.corp.example');
    expect(screen.getByText('Une adresse https:// sans chemin.')).toBeInTheDocument();
    await user.clear(screen.getByLabelText('Adresse du service (vide pour AWS)'));
    await user.type(screen.getByLabelText('Adresse du service (vide pour AWS)'), 'https://s3.corp.example/');
    await user.type(screen.getByLabelText('Bucket'), 'recordings');
    await user.type(screen.getByLabelText('Clé d’accès'), 'AK1');
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText('Clé secrète'), 's3cret');
    await user.click(screen.getByRole('button', { name: 'tester' }));
    expect(await screen.findByText('Le bucket accepte l’écriture, la lecture et la suppression.')).toBeInTheDocument();

    await user.click(save);
    expect(await screen.findByText('Le bucket a refusé : AccessDenied: no')).toBeInTheDocument();
    await user.click(save);
    expect(await screen.findByText(/Modifié le .* par alice/)).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'PUT').at(-1)?.body).toEqual({
      kind: 's3', s3: { ...s3, region: '', secret_key: 's3cret' },
    });
    // The secret is kept; nothing is left to save.
    expect(screen.getByLabelText('Clé secrète')).toHaveValue('');
    expect(screen.getByLabelText('Clé secrète')).toHaveAttribute('placeholder', 'enregistrée, laisser vide pour la garder');
    expect(screen.queryByRole('button', { name: 'enregistrer' })).not.toBeInTheDocument();
  });

  it('asks for the secret again when the service changes', async () => {
    server(WRITE, [on('GET', path, () => ({ status: 200, body: chosen }))]);
    const user = userEvent.setup();
    renderApp('/settings?s=recordings');
    await user.type(await screen.findByLabelText('Dossier (facultatif)'), 'prod');
    expect(screen.getByRole('button', { name: 'enregistrer' })).toBeEnabled();
    await user.type(screen.getByLabelText('Adresse du service (vide pour AWS)'), '.evil');
    expect(screen.getByText(/ressaisissez la clé secrète/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'enregistrer' })).toBeDisabled();
  });

  it('moves the recordings of another storage, and stops', async () => {
    let state = { ...chosen, elsewhere: 3, elsewhere_bytes: 2048 };
    const calls = server(WRITE, [
      on('GET', path, () => ({ status: 200, body: state })),
      on('POST', `${path}/move`, () => {
        state = { ...state, elsewhere: 2, move: { state: 'running', moved: 1, failed: 0 } };
        return { status: 200, body: state };
      }),
      on('DELETE', `${path}/move`, () => {
        state = { ...state, move: { state: 'stopped', moved: 1, failed: 0 } };
        return { status: 200, body: state };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/settings?s=recordings');
    await user.click(await screen.findByRole('button', { name: 'déplacer ici' }));
    expect(await screen.findByText('Déplacement en cours : 1 déplacés, 2 restants.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'arrêter' }));
    expect(await screen.findByRole('button', { name: 'déplacer ici' })).toBeInTheDocument();
    await waitFor(() => { expect(calls.some((c) => c.method === 'DELETE')).toBe(true); });
  });

  it('is read-only without the right to change it', async () => {
    server(READ, [on('GET', path, () => ({ status: 200, body: { ...chosen, elsewhere: 3, can_delete: false } }))]);
    renderApp('/settings?s=recordings');
    expect(await screen.findByLabelText('Bucket')).toBeDisabled();
    expect(screen.getByText(/refuse la suppression/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'tester' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'déplacer ici' })).not.toBeInTheDocument();
  });

  it('checks addresses and names as the server does', () => {
    expect(['', 'https://s3.example.com', 'https://s3.example.com:9000'].every(validEndpoint)).toBe(true);
    expect(['http://s3.example.com', 'https://a@s3.example.com', 'https://s3.example.com/b', 'https://s3.example.com?x', 's3.example.com'].some(validEndpoint)).toBe(false);
    expect(validBucket('my-bucket.1')).toBe(true);
    expect(['ab', 'My-bucket', '-bucket', 'bucket_'].some(validBucket)).toBe(false);
  });
});
