// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError } from './http';
import { createTicket } from './terminal';
import { clientUser, parseMessage, workbenchURL, type ExportRequest, type Result } from './workbench';

/** What the session is doing. */
export type SessionState =
  | { kind: 'connecting' }
  | { kind: 'open'; protocol: string }
  | { kind: 'closed'; reason: string }
  | { kind: 'refused'; code: string; message?: string | undefined };

/** What a query gave. */
export type Answer =
  | { kind: 'done'; results: Result[]; elapsed: number; omitted: number }
  | { kind: 'failed'; code: string; message: string; elapsed: number };

/** What an export gave (ADR-0093): the file, or why there is none. */
export type ExportAnswer =
  | { kind: 'exported'; file: Blob; name: string; bytes: number; sha256: string }
  | { kind: 'failed'; code: string; message: string };

interface Pending {
  resolve: (a: Answer) => void;
}

interface PendingExport {
  resolve: (a: ExportAnswer) => void;
  chunks: BlobPart[];
}

/** A queued request: a query, or an export. */
type Queued = { id: number; sql: string } | { id: number; export: ExportRequest };

/** The bytes of base64 text. */
function decode(data: string): Uint8Array<ArrayBuffer> {
  const bin = atob(data);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * One workbench session (ADR-0073) for account@asset: the gateway runs one
 * query at a time, so run queues them, in order, and resolves each with
 * its answer. A query still waiting when the session ends fails with
 * CLOSED. attempt opens a new session when it changes. Exports queue
 * with the queries; their file comes in pieces, kept until the end.
 */
export function useWorkbench(org: string, asset: string, account: string, database: string, attempt: number, username: string) {
  const [state, setState] = useState<SessionState>({ kind: 'connecting' });
  const wsRef = useRef<WebSocket | null>(null);
  const nextRef = useRef(1);
  const pendingRef = useRef(new Map<number, Pending>());
  const exportsRef = useRef(new Map<number, PendingExport>());
  // The query the gateway is running, and those waiting behind it.
  const runningRef = useRef<number | null>(null);
  const queueRef = useRef<Queued[]>([]);

  const failAll = useCallback((code: string) => {
    const pending = pendingRef.current;
    for (const p of pending.values()) p.resolve({ kind: 'failed', code, message: '', elapsed: 0 });
    pending.clear();
    for (const p of exportsRef.current.values()) p.resolve({ kind: 'failed', code, message: '' });
    exportsRef.current.clear();
    queueRef.current = [];
    runningRef.current = null;
  }, []);

  const pump = useCallback(() => {
    const ws = wsRef.current;
    if (runningRef.current !== null || ws?.readyState !== WebSocket.OPEN) return;
    const next = queueRef.current.shift();
    if (!next) return;
    runningRef.current = next.id;
    ws.send(JSON.stringify('sql' in next ? { type: 'query', id: next.id, sql: next.sql } : { type: 'export', id: next.id, ...next.export }));
  }, []);

  useEffect(() => {
    if (!org || !asset || !account) return;
    let closed = false;
    let ended = false;
    let ws: WebSocket | null = null;
    const report = (s: SessionState) => {
      if (!closed) setState(s);
    };
    const settle = (id: number | undefined, a: Answer) => {
      if (id === undefined) return;
      const e = exportsRef.current.get(id);
      if (e) {
        exportsRef.current.delete(id);
        if (a.kind === 'failed') e.resolve({ kind: 'failed', code: a.code, message: a.message });
      }
      const p = pendingRef.current.get(id);
      pendingRef.current.delete(id);
      if (runningRef.current === id) runningRef.current = null;
      p?.resolve(a);
      pump();
    };
    report({ kind: 'connecting' });
    createTicket(org, account, asset, 'sql').then(
      (ticket) => {
        if (closed) return;
        ws = new WebSocket(workbenchURL());
        wsRef.current = ws;
        ws.onopen = () => {
          ws?.send(
            JSON.stringify({
              type: 'open',
              ticket: ticket.ticket,
              protocol: ticket.protocol,
              user: clientUser(username, ticket.account_username, ticket.asset_name),
              database: database.trim(),
            }),
          );
        };
        ws.onmessage = (ev: MessageEvent<unknown>) => {
          if (typeof ev.data !== 'string' || closed) return;
          const m = parseMessage(ev.data);
          if (!m) return;
          switch (m.type) {
            case 'ready':
              report({ kind: 'open', protocol: m.protocol });
              pump();
              break;
            case 'closed':
              ended = true;
              report({ kind: 'closed', reason: m.reason });
              failAll('CLOSED');
              break;
            case 'result':
              settle(m.id, { kind: 'done', results: m.results, elapsed: m.elapsed_ms ?? 0, omitted: m.omitted ?? 0 });
              break;
            case 'export_data':
              exportsRef.current.get(m.id)?.chunks.push(decode(m.data));
              break;
            case 'exported': {
              const e = exportsRef.current.get(m.id);
              exportsRef.current.delete(m.id);
              e?.resolve({ kind: 'exported', file: new Blob(e.chunks), name: m.name, bytes: m.bytes, sha256: m.sha256 });
              if (runningRef.current === m.id) runningRef.current = null;
              pump();
              break;
            }
            case 'error':
              if (m.id === undefined || m.id === 0) {
                // The session did not open.
                ended = true;
                report({ kind: 'refused', code: m.code, message: m.message });
                failAll('CLOSED');
                break;
              }
              settle(m.id, { kind: 'failed', code: m.code, message: m.message ?? '', elapsed: m.elapsed_ms ?? 0 });
              break;
          }
        };
        ws.onclose = () => {
          if (wsRef.current === ws) wsRef.current = null;
          if (!ended) {
            ended = true;
            report({ kind: 'closed', reason: 'connection_lost' });
            failAll('CLOSED');
          }
        };
      },
      (err: unknown) => {
        report({ kind: 'refused', code: err instanceof ApiError ? err.code : 'UNAVAILABLE' });
        failAll('CLOSED');
      },
    );
    return () => {
      closed = true;
      if (ws) {
        ws.onclose = null;
        ws.onmessage = null;
        ws.close();
      }
      wsRef.current = null;
      failAll('CLOSED');
    };
  }, [org, asset, account, database, attempt, username, pump, failAll]);

  /** Runs sql once the queries before it are answered. */
  const run = useCallback(
    (sql: string): { id: number; answer: Promise<Answer> } => {
      const id = nextRef.current++;
      const answer = new Promise<Answer>((resolve) => {
        pendingRef.current.set(id, { resolve });
      });
      queueRef.current.push({ id, sql });
      pump();
      return { id, answer };
    },
    [pump],
  );

  /** Exports tables (ADR-0093) once the requests before it are answered. */
  const exportTables = useCallback(
    (req: ExportRequest): { id: number; answer: Promise<ExportAnswer> } => {
      const id = nextRef.current++;
      const answer = new Promise<ExportAnswer>((resolve) => {
        exportsRef.current.set(id, { resolve, chunks: [] });
      });
      queueRef.current.push({ id, export: req });
      pump();
      return { id, answer };
    },
    [pump],
  );

  /** Cancels the query id: at the server when it runs, from the queue when it waits. */
  const cancel = useCallback((id: number) => {
    if (runningRef.current === id) {
      wsRef.current?.send(JSON.stringify({ type: 'cancel', id }));
      return;
    }
    const before = queueRef.current.length;
    queueRef.current = queueRef.current.filter((q) => q.id !== id);
    if (queueRef.current.length !== before) {
      pendingRef.current.get(id)?.resolve({ kind: 'failed', code: 'CANCELLED', message: '', elapsed: 0 });
      pendingRef.current.delete(id);
      exportsRef.current.get(id)?.resolve({ kind: 'failed', code: 'CANCELLED', message: '' });
      exportsRef.current.delete(id);
    }
  }, []);

  return { state, run, exportTables, cancel };
}
