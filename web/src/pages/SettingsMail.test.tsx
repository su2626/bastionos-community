// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const off = {
  enabled: false, host: '', port: 587, security: 'starttls', username: '', has_password: false,
  from_address: '', from_name: 'BastionOS', language: 'fr',
};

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

describe('Mail settings', () => {
  it('turns the relay on with a password, then sends a test e-mail', async () => {
    const calls = server(['installation:organizations:read', 'installation:system:read', 'installation:system:write'], [
      on('GET', '/installation/smtp', () => ({ status: 200, body: off })),
      on('PUT', '/installation/smtp', (c: Call) => {
        const { password, ...rest } = c.body as Record<string, unknown>;
        return { status: 200, body: { ...off, ...rest, has_password: password !== undefined, updated_at: '2026-12-21T16:00:00Z', updated_by: 'alice' } };
      }),
      on('POST', '/installation/smtp/test', () => ({ status: 200, body: { sent: false, error: '535 authentication failed' } })),
    ]);
    const user = userEvent.setup();
    renderApp('/settings?s=mail');
    expect(await screen.findByText('Serveur d’envoi des e-mails (SMTP)')).toBeInTheDocument();
    const save = screen.getByRole('button', { name: 'enregistrer' });

    // On, a host and a sender are needed.
    await user.click(screen.getByLabelText('Envoyer les e-mails'));
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText('Serveur'), 'smtp.corp.example');
    await user.type(screen.getByLabelText('Adresse d’expédition'), 'bastion@');
    expect(screen.getByText('Adresse e-mail invalide.')).toBeInTheDocument();
    await user.type(screen.getByLabelText('Adresse d’expédition'), 'corp.example');
    // A user needs a password.
    await user.type(screen.getByLabelText('Utilisateur (facultatif)'), 'relay');
    expect(screen.getByText('Un utilisateur demande un mot de passe.')).toBeInTheDocument();
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText('Mot de passe'), 's3cret');
    // TLS from the start takes its usual port.
    await user.selectOptions(screen.getByLabelText('Chiffrement'), 'tls');
    expect(screen.getByLabelText('Port')).toHaveValue('465');
    await user.click(save);
    expect(await screen.findByText(/Modifié le .* par alice/)).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({
      enabled: true, host: 'smtp.corp.example', port: 465, security: 'tls', username: 'relay', password: 's3cret',
      from_address: 'bastion@corp.example', from_name: 'BastionOS', language: 'fr',
    });
    expect(screen.getByLabelText('Mot de passe')).toHaveAttribute('placeholder', 'enregistré, laisser vide pour le garder');

    await user.type(screen.getByLabelText('Envoyer un e-mail de test à'), 'ops@corp.example');
    await user.click(screen.getByRole('button', { name: 'envoyer' }));
    expect(await screen.findByText('Le serveur a refusé : 535 authentication failed')).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ to: 'ops@corp.example' });
  });

  it('asks for the password again when the relay or its user changes', async () => {
    const stored = { ...off, enabled: true, host: 'smtp.corp.example', username: 'relay', has_password: true, from_address: 'b@corp.example' };
    const calls = server(['installation:organizations:read', 'installation:system:read', 'installation:system:write'], [
      on('GET', '/installation/smtp', () => ({ status: 200, body: stored })),
      on('PUT', '/installation/smtp', () => ({ status: 200, body: { ...stored, host: 'smtp2.corp.example' } })),
    ]);
    const user = userEvent.setup();
    renderApp('/settings?s=mail');
    const host = await screen.findByLabelText('Serveur');
    const save = screen.getByRole('button', { name: 'enregistrer' });
    const again = 'Le serveur, le port, le chiffrement ou l’utilisateur change : ressaisissez le mot de passe.';
    expect(save).toBeEnabled();
    for (const [label, typed] of [['Serveur', '2'], ['Port', '0'], ['Utilisateur (facultatif)', '2']] as const) {
      await user.type(screen.getByLabelText(label), typed);
      expect(screen.getByText(again)).toBeInTheDocument();
      expect(save).toBeDisabled();
      await user.type(screen.getByLabelText(label), '{Backspace}');
      expect(screen.queryByText(again)).not.toBeInTheDocument();
      expect(save).toBeEnabled();
    }
    await user.clear(host);
    await user.type(host, 'smtp2.corp.example');
    expect(screen.getByLabelText('Mot de passe')).toHaveAttribute('placeholder', '');
    await user.type(screen.getByLabelText('Mot de passe'), 's3cret');
    await user.click(save);
    await screen.findByText('Réglage enregistré.');
    expect(calls.find((c) => c.method === 'PUT')?.body).toMatchObject({ host: 'smtp2.corp.example', password: 's3cret' });
  });

  it('is read only without the right to change the system settings, and hidden without the right to see them', async () => {
    server(['installation:organizations:read', 'installation:system:read'], [
      on('GET', '/installation/smtp', () => ({
        status: 200,
        body: { ...off, enabled: true, host: 'smtp.corp.example', from_address: 'b@corp.example', failing_since: '2026-12-21T15:00:00Z', last_error: 'dial tcp: connection refused' },
      })),
    ]);
    renderApp('/settings?s=mail');
    expect(await screen.findByText(/Envois en échec depuis le .* : dial tcp: connection refused/)).toBeInTheDocument();
    expect(screen.getByLabelText('Serveur')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'enregistrer' })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Envoyer un e-mail de test à')).not.toBeInTheDocument();
  });
});
