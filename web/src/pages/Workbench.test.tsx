// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;

/** A WebSocket to a fake database gateway: it records what the page sends. */
class FakeSocket {
  static all: FakeSocket[] = [];
  static readonly OPEN = 1;
  readonly url: string;
  readyState = 0;
  sent: string[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  constructor(url: string) {
    this.url = url;
    FakeSocket.all.push(this);
    setTimeout(() => {
      this.readyState = 1;
      this.onopen?.();
    }, 0);
  }
  send(data: string) {
    this.sent.push(data);
  }
  close() {
    this.readyState = 3;
  }
  reply(m: object) {
    this.onmessage?.({ data: JSON.stringify(m) });
  }
  messages(): { type: string; id?: number; sql?: string; [k: string]: unknown }[] {
    return this.sent.map((d) => JSON.parse(d) as { type: string });
  }
}

function server(extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: [] } })),
    ...extra,
  ]);
}

const ticket = () =>
  on('POST', `${base}/terminal-tickets`, () => ({
    status: 201,
    body: {
      ticket: 'tk-sql',
      account_id: 'c-ro',
      asset_name: 'pg-prod',
      account_username: 'app_ro',
      mode: 'sql',
      protocol: 'postgresql',
      expires_at: '2026-11-20T09:00:30Z',
    },
  }));

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
  FakeSocket.all = [];
  vi.stubGlobal('WebSocket', FakeSocket);
});

afterEach(() => {
  localStorage.clear();
  vi.unstubAllGlobals();
});

async function opened(path = '/sql?asset=pg-prod&account=app_ro') {
  const calls = server([ticket()]);
  renderApp(path);
  await waitFor(() => { expect(FakeSocket.all[0]?.sent.length).toBe(1); });
  const ws = FakeSocket.all[0];
  if (!ws) throw new Error('no socket');
  return { ws, calls };
}

describe('sql workbench', () => {
  it('opens a session with a ticket of the workbench, as the console user', async () => {
    const { ws, calls } = await opened('/sql?asset=pg-prod&account=app_ro&database=sales');
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ account: 'app_ro', asset: 'pg-prod', mode: 'sql' });
    expect(ws.url).toMatch(/\/sql\/ws$/);
    expect(ws.messages()[0]).toEqual({ type: 'open', ticket: 'tk-sql', protocol: 'postgresql', user: 'alice#app_ro@pg-prod', database: 'sales' });
    act(() => { ws.reply({ type: 'ready', protocol: 'postgresql' }); });
    expect(await screen.findByText('Ouvert (PostgreSQL)')).toBeInTheDocument();
    expect(screen.getByTestId('watermark')).toBeInTheDocument();
  });

  it('runs a query, shows its rows within the limits, and keeps it in the page history', async () => {
    const { ws } = await opened();
    act(() => { ws.reply({ type: 'ready', protocol: 'postgresql' }); });
    const user = userEvent.setup();
    const editor = await screen.findByRole('textbox', { name: 'Requête SQL' });
    await user.type(editor, 'SELECT id, note FROM t');
    await user.keyboard('{Control>}{Enter}{/Control}');
    expect(ws.messages()[1]).toEqual({ type: 'query', id: 1, sql: 'SELECT id, note FROM t' });
    expect(screen.getByText('Exécution…')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Exécuter' })).toBeDisabled();
    act(() => {
      ws.reply({
        type: 'result',
        id: 1,
        elapsed_ms: 12,
        omitted: 3,
        results: [{ columns: ['id', 'note'], rows: [['1', null], ['2', 'ok']], row_count: 1500, truncated: true, clipped: true, tag: 'SELECT 1500' }],
      });
    });
    expect(await screen.findByText('2 lignes affichées sur 1500')).toBeInTheDocument();
    expect(screen.getByText('SELECT 1500')).toBeInTheDocument();
    expect(screen.getByText('NULL')).toHaveClass('wb-null');
    expect(screen.getByText('valeurs longues coupées')).toBeInTheDocument();
    expect(screen.getByText(/12 ms · 3 résultats de plus non affichés/)).toBeInTheDocument();
    // The history gives the query back to the editor.
    await user.clear(editor);
    await user.click(screen.getByRole('button', { name: 'SELECT id, note FROM t' }));
    expect(editor).toHaveValue('SELECT id, note FROM t');
  });

  it('exports all the rows of the last query as CSV, through the gateway', async () => {
    const names: string[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { names.push(this.download); });
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: vi.fn(() => 'blob:x'), revokeObjectURL: vi.fn() }));
    const { ws } = await opened('/sql?asset=pg-prod&account=app_ro&database=sales');
    act(() => { ws.reply({ type: 'ready', protocol: 'postgresql' }); });
    const user = userEvent.setup();
    await user.type(await screen.findByRole('textbox', { name: 'Requête SQL' }), 'SELECT * FROM big');
    await user.keyboard('{Control>}{Enter}{/Control}');
    expect(screen.queryByRole('button', { name: 'Exporter en CSV' })).not.toBeInTheDocument();
    act(() => { ws.reply({ type: 'result', id: 1, elapsed_ms: 3, results: [{ columns: ['id'], rows: [['1']], row_count: 5000, truncated: true }] }); });
    await user.click(await screen.findByRole('button', { name: 'Exporter en CSV' }));
    expect(ws.messages().at(-1)).toEqual({ type: 'export', id: 2, format: 'csv', sql: 'SELECT * FROM big', database: 'sales' });
    expect(screen.getByText('Export de la requête en cours…')).toBeInTheDocument();
    act(() => {
      ws.reply({ type: 'export_data', id: 2, data: btoa('id\r\n1\r\n') });
      ws.reply({ type: 'exported', id: 2, name: 'sales-query.csv', bytes: 7, sha256: 'cd'.repeat(32) });
    });
    expect(await screen.findByText(/Téléchargé : sales-query\.csv/)).toBeInTheDocument();
    expect(names).toEqual(['sales-query.csv']);
    // Without the action, the gateway says no.
    await user.click(screen.getByRole('button', { name: 'Exporter en CSV' }));
    act(() => { ws.reply({ type: 'error', id: 3, code: 'EXPORT_DENIED', message: 'denied' }); });
    expect(await screen.findByText(/Votre accès ne comprend pas l’export/)).toBeInTheDocument();
    click.mockRestore();
  });

  it('shows the errors of the server, cancels a running query, and says when the session ends', async () => {
    const { ws } = await opened();
    act(() => { ws.reply({ type: 'ready', protocol: 'postgresql' }); });
    const user = userEvent.setup();
    await user.type(await screen.findByRole('textbox', { name: 'Requête SQL' }), 'DROP TABLE t');
    await user.click(screen.getByRole('button', { name: 'Exécuter' }));
    act(() => { ws.reply({ type: 'error', id: 1, code: 'SQL_ERROR', message: 'BastionOS refused this statement.' }); });
    expect(await screen.findByRole('alert')).toHaveTextContent('BastionOS refused this statement.');

    await user.click(screen.getByRole('button', { name: 'Exécuter' }));
    await user.click(screen.getByRole('button', { name: 'Annuler la requête' }));
    expect(ws.messages()[3]).toEqual({ type: 'cancel', id: 2 });
    act(() => { ws.reply({ type: 'error', id: 2, code: 'CANCELLED', message: 'The query was cancelled.' }); });
    expect(await screen.findByText('Requête annulée.')).toBeInTheDocument();

    act(() => { ws.reply({ type: 'closed', reason: 'session_ended' }); });
    expect(await screen.findByText(/Session terminée/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Exécuter' })).toBeDisabled();
    // Reopening asks for another ticket.
    await user.click(screen.getByRole('button', { name: 'Rouvrir' }));
    await waitFor(() => { expect(FakeSocket.all).toHaveLength(2); });
  });

  it('asks for the service name of an Oracle database', async () => {
    await opened('/sql?asset=ora-01&account=hr&protocol=oracle');
    expect(screen.getByRole('textbox', { name: 'Base' })).toHaveAttribute('placeholder', 'nom du service, ex. FREEPDB1');
  });

  it('says why the session did not open', async () => {
    const { ws } = await opened();
    act(() => { ws.reply({ type: 'error', code: 'REFUSED', message: 'Access to this database is refused.' }); });
    expect(await screen.findByText('La passerelle a refusé la session : Access to this database is refused.')).toBeInTheDocument();
  });

  it('says when access is refused before any session', async () => {
    server([on('POST', `${base}/terminal-tickets`, () => ({ status: 409, body: { code: 'NOT_SQL', title: 'Not SQL', status: 409 } }))]);
    renderApp('/sql?asset=cache&account=default');
    expect(await screen.findByText(/ne s’ouvre pas dans l’atelier/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Rouvrir' })).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(0);
  });
});

describe('sql workbench, graphical mode', () => {
  /** The queries sent so far, without the open message. */
  const queries = (ws: FakeSocket) => ws.messages().filter((m) => m.type === 'query');
  const last = (ws: FakeSocket) => {
    const q = queries(ws).at(-1);
    if (!q) throw new Error('no query');
    return q;
  };
  const answer = (ws: FakeSocket, columns: string[], rows: (string | null)[][]) => {
    act(() => { ws.reply({ type: 'result', id: last(ws).id, elapsed_ms: 1, results: [{ columns, rows, row_count: rows.length }] }); });
  };

  it('browses schemas, tables, rows and structure through the session, one query at a time', async () => {
    const { ws } = await opened('/sql?asset=pg-prod&account=app_ro&mode=gui');
    act(() => { ws.reply({ type: 'ready', protocol: 'postgresql' }); });
    await waitFor(() => { expect(queries(ws)).toHaveLength(1); });
    // Each query is marked as the console's, and waits for the one before.
    expect(last(ws).sql).toMatch(/FROM pg_catalog\.pg_namespace .* \/\* BastionOS: browse \*\/$/);
    answer(ws, ['nspname'], [['public'], ["it's"]]);
    await waitFor(() => { expect(queries(ws)).toHaveLength(2); });
    expect(last(ws).sql).toMatch(/current_database\(\)/);
    answer(ws, ['current_database'], [['sales']]);
    expect(await screen.findByText('sales')).toBeInTheDocument();

    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: "▸ it's" }));
    await waitFor(() => { expect(queries(ws)).toHaveLength(3); });
    // A name from the catalog is quoted, never pasted as is.
    expect(last(ws).sql).toContain("n.nspname = E'it''s'");
    answer(ws, ['relname', 'kind'], []);
    expect(await screen.findByText('aucune table ni vue')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: '▸ public' }));
    await waitFor(() => { expect(queries(ws)).toHaveLength(4); });
    answer(ws, ['relname', 'kind'], [['orders', 'table'], ['big', 'view']]);
    await user.click(await screen.findByRole('button', { name: 'table orders' }));
    await waitFor(() => { expect(queries(ws)).toHaveLength(5); });
    expect(last(ws).sql).toBe('SELECT * FROM "public"."orders" LIMIT 100 OFFSET 0 /* BastionOS: browse */');
    answer(ws, ['id', 'label'], [['1', 'a'], ['2', null]]);
    expect(await screen.findByText('lignes 1 à 2')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'suivantes' })).toBeDisabled();

    // Sorted by a column, then the other way.
    await user.click(screen.getByRole('button', { name: /^label/ }));
    await waitFor(() => { expect(queries(ws)).toHaveLength(6); });
    expect(last(ws).sql).toBe('SELECT * FROM "public"."orders" ORDER BY "label" LIMIT 100 OFFSET 0 /* BastionOS: browse */');
    answer(ws, ['id', 'label'], [['1', 'a']]);
    await user.click(await screen.findByRole('button', { name: /^label ▲/ }));
    await waitFor(() => { expect(queries(ws)).toHaveLength(7); });
    expect(last(ws).sql).toContain('ORDER BY "label" DESC');
    answer(ws, ['id', 'label'], [['1', 'a']]);

    await user.click(screen.getByRole('tab', { name: 'structure' }));
    await waitFor(() => { expect(queries(ws)).toHaveLength(8); });
    expect(last(ws).sql).toContain('pg_catalog.format_type');
    answer(ws, ['attname', 'type', 'null', 'default'], [['id', 'integer', 'NO', "nextval('s')"], ['label', 'text', 'YES', null]]);
    await waitFor(() => { expect(queries(ws)).toHaveLength(9); });
    expect(last(ws).sql).toContain('pg_get_indexdef');
    answer(ws, ['name', 'def', 'unique'], [['orders_pkey', 'CREATE UNIQUE INDEX orders_pkey ON public.orders USING btree (id)', 'unique']]);
    const cols = await screen.findByRole('table', { name: 'colonnes' });
    expect(cols).toHaveTextContent('integer');
    expect(await screen.findByText('orders_pkey')).toBeInTheDocument();

    // To the editor, with a query to start from; the mode is remembered.
    await user.click(screen.getByRole('button', { name: 'ouvrir dans l’éditeur' }));
    expect(screen.getByRole('textbox', { name: 'Requête SQL' })).toHaveValue('SELECT * FROM "public"."orders" LIMIT 100;');
    expect(localStorage.getItem('bastion.wb.mode.app_ro@pg-prod')).toBe('cli');
  });

  it('shows a refused catalog query, and the gateway refusing it is the gateway’s rules', async () => {
    const { ws } = await opened('/sql?asset=pg-prod&account=app_ro&mode=gui');
    act(() => { ws.reply({ type: 'ready', protocol: 'postgresql' }); });
    await waitFor(() => { expect(queries(ws)).toHaveLength(1); });
    act(() => { ws.reply({ type: 'error', id: last(ws).id, code: 'REFUSED', message: 'Refused by BastionOS: policy no-catalog' }); });
    expect(await screen.findByText('Refused by BastionOS: policy no-catalog')).toBeInTheDocument();
  });

  it('exports a schema as CSV: lists its tables, then downloads what the gateway streams', async () => {
    const made: Blob[] = [];
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: vi.fn((b: Blob) => { made.push(b); return 'blob:x'; }), revokeObjectURL: vi.fn() }));
    const names: string[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { names.push(this.download); });
    const { ws } = await opened('/sql?asset=pg-prod&account=app_ro&mode=gui');
    act(() => { ws.reply({ type: 'ready', protocol: 'postgresql' }); });
    await waitFor(() => { expect(queries(ws)).toHaveLength(1); });
    answer(ws, ['nspname'], [['public']]);
    await waitFor(() => { expect(queries(ws)).toHaveLength(2); });
    answer(ws, ['current_database'], [['sales']]);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('radio', { name: 'CSV' }));
    await user.click(screen.getByRole('button', { name: 'exporter le schéma public' }));
    await waitFor(() => { expect(queries(ws)).toHaveLength(3); });
    answer(ws, ['relname', 'kind'], [['orders', 'table'], ['big', 'view']]);
    // Only the tables go, and through the session: the gateway decides.
    await waitFor(() => { expect(ws.messages().filter((m) => m.type === 'export')).toHaveLength(1); });
    const e = ws.messages().find((m) => m.type === 'export');
    expect(e).toMatchObject({ format: 'csv', objects: [{ schema: 'public', table: 'orders' }] });
    expect(await screen.findByRole('button', { name: 'Annuler l’export' })).toBeInTheDocument();
    act(() => {
      ws.reply({ type: 'export_data', id: e?.id, data: btoa('id,label\r\n') });
      ws.reply({ type: 'export_data', id: e?.id, data: btoa('1,a\r\n') });
      ws.reply({ type: 'exported', id: e?.id, name: 'sales-public.orders.csv', bytes: 15, sha256: 'ab'.repeat(32) });
    });
    expect(await screen.findByText(/Téléchargé : sales-public\.orders\.csv/)).toBeInTheDocument();
    expect(made).toHaveLength(1);
    expect(names).toEqual(['sales-public.orders.csv']);
    expect(await made[0]?.text()).toBe('id,label\r\n1,a\r\n');
    click.mockRestore();
  });

  it('says when the access does not include exports', async () => {
    const { ws } = await opened('/sql?asset=pg-prod&account=app_ro&mode=gui');
    act(() => { ws.reply({ type: 'ready', protocol: 'postgresql' }); });
    await waitFor(() => { expect(queries(ws)).toHaveLength(1); });
    answer(ws, ['nspname'], [['public']]);
    await waitFor(() => { expect(queries(ws)).toHaveLength(2); });
    answer(ws, ['current_database'], [['sales']]);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'exporter le schéma public' }));
    await waitFor(() => { expect(queries(ws)).toHaveLength(3); });
    answer(ws, ['relname', 'kind'], [['orders', 'table']]);
    await waitFor(() => { expect(ws.messages().filter((m) => m.type === 'export')).toHaveLength(1); });
    const e = ws.messages().find((m) => m.type === 'export');
    expect(e?.format).toBe('sql');
    act(() => { ws.reply({ type: 'error', id: e?.id, code: 'EXPORT_DENIED', message: 'denied' }); });
    expect(await screen.findByText(/Votre accès ne comprend pas l’export/)).toBeInTheDocument();
  });

  it('refuses to export a schema whose list of tables is cut, rather than miss tables', async () => {
    const { ws } = await opened('/sql?asset=pg-prod&account=app_ro&mode=gui');
    act(() => { ws.reply({ type: 'ready', protocol: 'postgresql' }); });
    await waitFor(() => { expect(queries(ws)).toHaveLength(1); });
    answer(ws, ['nspname'], [['public']]);
    await waitFor(() => { expect(queries(ws)).toHaveLength(2); });
    answer(ws, ['current_database'], [['sales']]);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'exporter le schéma public' }));
    await waitFor(() => { expect(queries(ws)).toHaveLength(3); });
    act(() => {
      ws.reply({ type: 'result', id: last(ws).id, elapsed_ms: 1, results: [{ columns: ['relname', 'kind'], rows: Array.from({ length: 1000 }, (_, i) => [`t${String(i)}`, 'table']), row_count: 1200, truncated: true }] });
    });
    expect(await screen.findByText(/Plus de 999 tables/)).toBeInTheDocument();
    expect(ws.messages().filter((m) => m.type === 'export')).toHaveLength(0);
  });

  it('offers no export for Oracle', async () => {
    const { ws } = await opened('/sql?asset=ora&account=app&protocol=oracle&mode=gui');
    act(() => { ws.reply({ type: 'ready', protocol: 'oracle' }); });
    await waitFor(() => { expect(queries(ws)).toHaveLength(1); });
    expect(screen.queryByRole('radiogroup', { name: 'format d’export' })).not.toBeInTheDocument();
  });

  it('opens in the mode last chosen for the account', async () => {
    localStorage.setItem('bastion.wb.mode.app_ro@pg-prod', 'gui');
    const { ws } = await opened();
    act(() => { ws.reply({ type: 'ready', protocol: 'postgresql' }); });
    expect(await screen.findByRole('navigation', { name: 'arborescence de la base' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'graphique' })).toHaveAttribute('aria-selected', 'true');
  });
});
