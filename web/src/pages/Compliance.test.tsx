// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-21T02:00:00.000Z';
const due = '2026-12-05T02:00:00.000Z';

function campaign(over: Record<string, unknown> = {}) {
  return {
    id: 'c-1',
    org_id: ORG.id,
    name: 'Revue T4',
    description: '',
    kinds: ['group', 'role'],
    group_ids: [],
    policy_ids: [],
    reviewer_ids: ['u-carol'],
    on_expiry: 'keep',
    repeat_days: 0,
    status: 'open',
    owner: { id: 'u-dave', name: 'dave' },
    created_at: at,
    due_at: due,
    counts: { total: 3, pending: 2, kept: 1, revoked: 0, manual: 0, refused: 0, expired: 0 },
    ...over,
  };
}

const item = (id: string, user: string, target: string, over: Record<string, unknown> = {}) => ({
  id,
  campaign_id: 'c-1',
  kind: 'group',
  user: { id: `u-${user}`, username: user, display_name: user, status: 'active' },
  target: { id: `g-${target}`, name: target, source: 'manual' },
  since: at,
  decision: '',
  comment: '',
  outcome: '',
  ...over,
});

function server(perms: string[], entitled: boolean, extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'compliance-center', entitled, configured: true }] } })),
    ...extra,
    on('GET', new RegExp(`^${base}/(nodes|assets|members|groups|zones)`), () => ({ status: 200, body: { items: [] } })),
  ]);
}

const posted = (calls: Call[], path: string) => calls.filter((c) => c.method === 'POST' && c.path === path);

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('compliance', () => {
  it('shows an exporter only the videos, to download or delete', async () => {
    const id = '0193a9b0-0000-7000-8000-0000000f0001';
    const digest = 'ab'.repeat(32);
    const video = {
      id,
      org_id: ORG.id,
      connection_id: '0193a9b0-0000-7000-8000-0000000c0000',
      channel: 1,
      requested_by: { id: '0193a9b0-0000-7000-8000-000000000101', name: 'alice' },
      session: { username: 'bob', account: 'root', asset: 'prd-web-01', protocol: 'ssh', started_at: '2026-11-18T01:00:00Z' },
      idle_limit_seconds: 3,
      time_zone: 'Europe/Zurich',
      status: 'ready',
      created_at: '2026-12-16T10:00:00Z',
      ready_at: '2026-12-16T10:01:00Z',
      expires_at: '2026-12-23T10:01:00Z',
      kind: 'terminal',
      duration_ms: 125_000,
      sha256: digest,
      size_bytes: 3_200_000,
    };
    const calls = server(['sessions:read', 'recordings:read', 'recordings:export'], true, [
      on('GET', new RegExp(`^${base}/recording-exports\\?`), () => ({
        status: 200,
        body: { items: [video, { ...video, id: id.replace(/1$/, '2'), status: 'failed', error: 'TOO_LONG', sha256: undefined }] },
      })),
      on('DELETE', `${base}/recording-exports/${id}`, () => ({ status: 204 })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/compliance');
    expect(await screen.findByRole('heading', { name: 'Vidéos' })).toBeInTheDocument();
    expect(screen.queryByRole('tab')).not.toBeInTheDocument();
    expect(await screen.findByRole('link', { name: 'télécharger' })).toHaveAttribute('href', `/api/v1${base}/recording-exports/${id}/content`);
    expect(screen.getByText('2 min')).toBeInTheDocument();
    expect(screen.getByText(/vidéo trop longue \(TOO_LONG\)/)).toBeInTheDocument();
    const row = screen.getByRole('link', { name: 'télécharger' }).closest('tr') as HTMLElement;
    await user.click(within(row).getByRole('button', { name: 'supprimer' }));
    await user.click(within(row).getByRole('button', { name: 'supprimer la vidéo ?' }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'DELETE' && c.path.endsWith(`/recording-exports/${id}`))).toBe(true);
    });
    // Nothing of the campaigns, packs or reports is asked (the menu counts the caller's own reviews only).
    expect(calls.some((c) => /recertification-campaigns|evidence|compliance-report/.test(c.path))).toBe(false);
  });
  it('launches a campaign with reviewers found by search', async () => {
    const calls = server(['compliance:manage', 'compliance:read'], true, [
      on('GET', new RegExp(`^${base}/recertification-campaigns\\?`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/members\\?`), () => ({
        status: 200,
        body: { items: [{ id: 'u-carol', username: 'carol', display_name: 'carol', status: 'active' }] },
      })),
      on('POST', `${base}/recertification-campaigns`, () => ({ status: 202, body: campaign({ status: 'collecting' }) })),
      on('GET', `${base}/recertification-campaigns/c-1`, () => ({ status: 200, body: campaign() })),
      on('GET', new RegExp(`^${base}/recertification-items`), () => ({ status: 200, body: { items: [] } })),
    ]);
    const u = userEvent.setup();
    renderApp('/admin/compliance');
    expect(await screen.findByText('Aucune campagne.')).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: '+ nouvelle campagne' }));
    const form = screen.getByRole('form', { name: 'nouvelle campagne' });
    await u.type(within(form).getByLabelText('nom'), 'Revue T4');
    const launch = within(form).getByRole('button', { name: 'lancer la campagne' });
    // No reviewer yet: nothing is sent.
    expect(launch).toBeDisabled();
    expect(within(form).getByRole('alert')).toHaveTextContent('Nommez au moins un relecteur.');
    await u.type(within(form).getByRole('combobox', { name: 'relecteurs' }), 'car');
    await u.click(await within(form).findByRole('option', { name: 'carol' }));
    expect(within(form).getByRole('button', { name: 'retirer carol' })).toBeInTheDocument();
    await u.click(within(form).getByLabelText('règles d’accès'));
    await u.click(launch);
    await waitFor(() => {
      expect(posted(calls, `${base}/recertification-campaigns`)).toHaveLength(1);
    });
    const body = posted(calls, `${base}/recertification-campaigns`)[0]?.body as Record<string, unknown>;
    expect(body).toMatchObject({ name: 'Revue T4', kinds: ['role', 'group'], reviewer_ids: ['u-carol'], on_expiry: 'keep', repeat_days: 0, policy_ids: [] });
    // It opens on the campaign's page.
    expect(await screen.findByRole('heading', { name: 'Revue T4' })).toBeInTheDocument();
  });

  it('reads campaigns and packs without compliance:manage, and downloads a pack', async () => {
    server(['compliance:read'], true, [
      on('GET', new RegExp(`^${base}/recertification-campaigns\\?`), () => ({ status: 200, body: { items: [campaign()] } })),
      on('GET', new RegExp(`^${base}/evidence-packs\\?`), () => ({
        status: 200,
        body: {
          items: [
            {
              id: 'p-1',
              org_id: ORG.id,
              trigger: 'schedule',
              requested_by: { id: 'u-dave', name: 'dave' },
              status: 'ready',
              created_at: at,
              ready_at: at,
              sha256: 'a'.repeat(64),
              size_bytes: 2048,
            },
            { id: 'p-2', org_id: ORG.id, trigger: 'manual', requested_by: { id: 'u-dave', name: 'dave' }, status: 'failed', error: 'TOO_LARGE', created_at: at, size_bytes: 0 },
          ],
        },
      })),
      on('GET', `${base}/evidence-schedule`, () => ({
        status: 200,
        body: { interval_days: 30, owner: { id: 'u-dave', name: 'dave' }, next_at: due, updated_at: at },
      })),
    ]);
    const u = userEvent.setup();
    renderApp('/admin/compliance');
    const row = (await screen.findByRole('button', { name: 'Revue T4' })).closest('tr') as HTMLElement;
    expect(within(row).getByText('1 / 3 décidés')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ nouvelle campagne' })).not.toBeInTheDocument();
    await u.click(screen.getByRole('tab', { name: 'Dossiers de preuves' }));
    const link = await screen.findByRole('link', { name: 'télécharger' });
    expect(link).toHaveAttribute('href', `/api/v1${base}/evidence-packs/p-1/content`);
    expect(screen.getByText(/dossier de plus de 4 Mio \(TOO_LARGE\)/)).toBeInTheDocument();
    expect(screen.getByText(/Un dossier tous les 30 jours, au nom de dave/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'faire un dossier maintenant' })).not.toBeInTheDocument();
  });

  it('lets a reviewer keep and revoke in bulk, 200 at a time', async () => {
    const many = Array.from({ length: 250 }, (_, i) => item(`i-${String(i)}`, `user${String(i).padStart(3, '0')}`, 'ops'));
    const calls = server(['organization:read'], true, [
      on('GET', `${base}/recertification-reviews`, () => ({ status: 200, body: { items: [{ campaign: campaign(), pending: 250 }] } })),
      on('GET', `${base}/recertification-campaigns/c-1`, () => ({ status: 200, body: campaign() })),
      on('GET', new RegExp(`^${base}/recertification-items\\?.*cursor=p2`), () => ({ status: 200, body: { items: many.slice(100) } })),
      on('GET', new RegExp(`^${base}/recertification-items\\?`), () => ({ status: 200, body: { items: many.slice(0, 100), next_cursor: 'p2' } })),
      on('POST', `${base}/recertification-items/decide`, (c) => {
        const ids = (c.body as { item_ids: string[] }).item_ids;
        return { status: 200, body: { results: ids.map((id, n) => (n === 0 ? { item_id: id, code: 'CORE_UNREACHABLE' } : { item_id: id, outcome: 'revoked' })) } };
      }),
    ]);
    const u = userEvent.setup();
    renderApp('/access-reviews');
    await u.click(await screen.findByRole('link', { name: 'Revue T4' }));
    expect(screen.getAllByRole('link', { name: /revues/i }).length).toBeGreaterThan(0);
    expect(await screen.findByText(/Vos propres accès ne vous sont pas montrés/)).toBeInTheDocument();
    await screen.findByText('user000');
    await u.click(screen.getByRole('button', { name: 'afficher plus' }));
    await screen.findByText('user249');
    await u.click(screen.getByRole('checkbox', { name: 'tout sélectionner' }));
    expect(screen.getByText('250 sélectionné(s)')).toBeInTheDocument();
    await u.type(screen.getByRole('textbox', { name: 'commentaire (facultatif)' }), 'départ');
    // Revoking asks for a second click.
    await u.click(screen.getByRole('button', { name: 'retirer' }));
    expect(posted(calls, `${base}/recertification-items/decide`)).toHaveLength(0);
    await u.click(screen.getByRole('button', { name: 'confirmer le retrait de 250 accès' }));
    await waitFor(() => {
      expect(posted(calls, `${base}/recertification-items/decide`)).toHaveLength(2);
    });
    const sent = posted(calls, `${base}/recertification-items/decide`).map((c) => c.body as { item_ids: string[]; decision: string; comment: string });
    expect(sent.map((b) => b.item_ids.length)).toEqual([200, 50]);
    expect(sent[0]).toMatchObject({ decision: 'revoke', comment: 'départ' });
    const status = await screen.findByRole('status');
    expect(status).toHaveTextContent('248 décision(s) enregistrée(s)');
    expect(status).toHaveTextContent('BastionOS injoignable, nouvel essai au prochain passage (CORE_UNREACHABLE) × 2');
  });

  it('makes a monthly report, sends it and sets the monthly report', async () => {
    const report = (over: Record<string, unknown> = {}) => ({
      id: 'r-1',
      org_id: ORG.id,
      trigger: 'schedule',
      requested_by: { id: 'u-dave', name: 'dave' },
      month: '2026-10',
      language: 'fr',
      status: 'ready',
      created_at: at,
      ready_at: at,
      sha256: 'b'.repeat(64),
      size_bytes: 70000,
      delivery: 'sent',
      sent_at: at,
      highlights: { unused_accesses: 12, off_hours_sessions: 4, members_without_mfa: 2 },
      ...over,
    });
    const settings = {
      monthly: false,
      language: 'fr',
      time_zone: 'Europe/Paris',
      work_days: [1, 2, 3, 4, 5],
      work_start: '07:00',
      work_end: '20:00',
      unused_days: 90,
      recipients: ['rssi@example.com'],
      attach_pdf: true,
      owner: { id: 'u-dave', name: 'dave' },
      updated_at: at,
      mail_configured: true,
    };
    const calls = server(['compliance:manage', 'compliance:read'], true, [
      on('GET', new RegExp(`^${base}/recertification-campaigns\\?`), () => ({ status: 200, body: { items: [] } })),
      on('GET', new RegExp(`^${base}/compliance-reports\\?`), () => ({ status: 200, body: { items: [report()] } })),
      on('GET', `${base}/compliance-report-settings`, () => ({ status: 200, body: settings })),
      on('POST', `${base}/compliance-reports`, () => ({ status: 202, body: report({ id: 'r-2', status: 'running', delivery: 'pending' }) })),
      on('PUT', `${base}/compliance-report-settings`, () => ({ status: 200, body: { ...settings, monthly: true, next_at: due } })),
    ]);
    const u = userEvent.setup();
    renderApp('/admin/compliance');
    await u.click(await screen.findByRole('tab', { name: 'Rapports mensuels' }));
    const link = await screen.findByRole('link', { name: 'télécharger' });
    expect(link).toHaveAttribute('href', `/api/v1${base}/compliance-reports/r-1/content`);
    expect(screen.getByText('12 accès inutilisés · 4 sessions hors horaires · 2 sans MFA')).toBeInTheDocument();
    expect(screen.getByText('envoyé')).toBeInTheDocument();

    await u.click(screen.getByRole('checkbox', { name: 'envoyer aux destinataires' }));
    await u.click(screen.getByRole('button', { name: 'Générer le rapport' }));
    await waitFor(() => { expect(posted(calls, `${base}/compliance-reports`)).toHaveLength(1); });
    expect(posted(calls, `${base}/compliance-reports`)[0]?.body).toMatchObject({ send: true });

    await u.click(screen.getByRole('checkbox', { name: /Générer et envoyer chaque mois/ }));
    await u.click(screen.getByRole('checkbox', { name: 'sam' }));
    await u.click(screen.getByRole('button', { name: 'enregistrer' }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PUT')).toHaveLength(1);
    });
    expect(calls.find((c) => c.method === 'PUT')?.body).toMatchObject({
      monthly: true,
      work_days: [1, 2, 3, 4, 5, 6],
      recipients: ['rssi@example.com'],
      time_zone: 'Europe/Paris',
    });
  });

  it('says the module is missing when the installation does not reach it', async () => {
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
      on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: ['compliance:read'] } })),
      on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'compliance-center', entitled: false, configured: false }] } })),
    ]);
    renderApp('/admin/compliance');
    expect(await screen.findByText(/module premium \(Compliance Center\)/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /conformité/i })).not.toBeInTheDocument();
  });
});

it('lets a manager stop the schedule once the license has ended, and nothing more', async () => {
  localStorage.setItem('bastionos.lang', 'fr');
  const calls = server(['compliance:manage', 'compliance:read'], false, [
    on('GET', new RegExp(`^${base}/recertification-campaigns\\?`), () => ({ status: 200, body: { items: [] } })),
    on('GET', new RegExp(`^${base}/evidence-packs\\?`), () => ({ status: 200, body: { items: [] } })),
    on('GET', `${base}/evidence-schedule`, () => ({ status: 200, body: { interval_days: 30, owner: { id: 'u-dave', name: 'dave' }, next_at: due, updated_at: at } })),
    on('DELETE', `${base}/evidence-schedule`, () => ({ status: 204 })),
  ]);
  const u = userEvent.setup();
  renderApp('/admin/compliance');
  expect(await screen.findByText(/La licence n’inclut plus Compliance Center/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: '+ nouvelle campagne' })).not.toBeInTheDocument();
  await u.click(screen.getByRole('tab', { name: 'Dossiers de preuves' }));
  await screen.findByText(/Un dossier tous les 30 jours/);
  expect(screen.queryByRole('button', { name: 'faire un dossier maintenant' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'modifier' })).not.toBeInTheDocument();
  await u.click(screen.getByRole('button', { name: 'arrêter' }));
  await u.click(screen.getByRole('button', { name: 'confirmer l’arrêt' }));
  await waitFor(() => {
    expect(calls.some((c) => c.method === 'DELETE' && c.path === `${base}/evidence-schedule`)).toBe(true);
  });
});
