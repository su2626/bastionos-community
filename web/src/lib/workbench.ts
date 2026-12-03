// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// The SQL workbench (ADR-0073). The console asks the control plane for a
// single-use ticket of mode sql, then opens a WebSocket on /sql/ws, served
// by the database gateway behind the same origin. The gateway opens, with
// the ticket, a session of its own database server: command policies,
// statement records and terminations apply as to any database client.

/** The protocols the workbench opens. */
export const SQL_PROTOCOLS = ['postgresql', 'mysql', 'sqlserver', 'oracle'] as const;
export type SQLProtocol = (typeof SQL_PROTOCOLS)[number];

export function isSQLProtocol(p: string | null | undefined): p is SQLProtocol {
  return (SQL_PROTOCOLS as readonly string[]).includes(p ?? '');
}

/** URL of the gateway's WebSocket, on the page's own origin. */
export function workbenchURL(loc: Pick<Location, 'protocol' | 'host'> = window.location): string {
  return `${loc.protocol === 'https:' ? 'wss' : 'ws'}://${loc.host}/sql/ws`;
}

/** The user name a database client gives the gateway: user#account@asset. */
export function clientUser(user: string, account: string, asset: string): string {
  return `${user}#${account}@${asset}`;
}

/** One result of a query: the rows of a statement, or what it did. */
export interface Result {
  columns: string[];
  /** null is SQL's NULL. */
  rows: (string | null)[][];
  /** Rows the statement returned, shown or not. */
  row_count: number;
  truncated?: boolean;
  clipped?: boolean;
  tag?: string;
  /** The columns a masking policy masked (ADR-0108). */
  masked?: number[];
}

/** A message of the gateway. */
export type Message =
  | { type: 'ready'; protocol: string }
  | { type: 'result'; id: number; results: Result[]; elapsed_ms?: number; omitted?: number }
  | { type: 'error'; id?: number; code: string; message?: string; elapsed_ms?: number }
  | { type: 'closed'; reason: string }
  | { type: 'export_data'; id: number; data: string }
  | { type: 'exported'; id: number; name: string; bytes: number; sha256: string; elapsed_ms?: number };

/** What an export asks for (ADR-0093): tables, as SQL or CSV. */
/** Tables to export, or the rows of one query (as CSV only). */
export type ExportRequest =
  | {
      format: 'sql' | 'csv';
      /** The session's database, for the record and the file's name. */
      database?: string;
      objects: { schema: string; table: string }[];
    }
  | { format: 'csv'; database?: string; sql: string };

export function parseMessage(data: string): Message | null {
  try {
    const m = JSON.parse(data) as {
      type?: unknown;
      code?: unknown;
      results?: unknown;
      reason?: unknown;
      id?: unknown;
      data?: unknown;
      name?: unknown;
      sha256?: unknown;
    };
    switch (m.type) {
      case 'ready':
        return m as Message;
      case 'result':
        return Array.isArray(m.results) ? (m as Message) : null;
      case 'error':
        return typeof m.code === 'string' ? (m as Message) : null;
      case 'closed':
        return typeof m.reason === 'string' ? (m as Message) : null;
      case 'export_data':
        return typeof m.id === 'number' && typeof m.data === 'string' ? (m as Message) : null;
      case 'exported':
        return typeof m.id === 'number' && typeof m.name === 'string' && typeof m.sha256 === 'string' ? (m as Message) : null;
    }
  } catch {
    // Not a message of the workbench.
  }
  return null;
}

/**
 * The statement to run: the selection when there is one, the whole text
 * otherwise.
 */
export function statementAt(text: string, start: number, end: number): string {
  const selected = start !== end ? text.slice(Math.min(start, end), Math.max(start, end)) : '';
  return (selected.trim() !== '' ? selected : text).trim();
}

/** The history kept for the page's life: newest first, no duplicates, at most max. */
export function remember(history: readonly string[], sql: string, max = 50): string[] {
  return [sql, ...history.filter((h) => h !== sql)].slice(0, max);
}

/** A result as tab-separated text, for the clipboard; NULL stays empty. */
export function asTSV(r: Result): string {
  const cell = (v: string | null) => (v ?? '').replace(/[\t\r\n]+/g, ' ');
  return [r.columns.map(cell), ...r.rows.map((row) => row.map(cell))].map((l) => l.join('\t')).join('\n');
}
