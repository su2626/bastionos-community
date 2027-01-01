// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef, useState } from 'react';
import type { TermState } from '../components/WebTerminal';
import { FileChannel } from './files';
import { ApiError } from './http';
import { createTicket, parseControl, terminalURL } from './terminal';

/** An open session on the files of account@asset. */
export interface FileSession {
  channel: FileChannel;
  home: string;
  /** What the access policies allow on this asset. */
  may: { download: boolean; upload: boolean };
}

/**
 * A session on the files of target through the SSH gateway, with its own
 * ticket; none while target is null. Changing target or attempt ends it
 * and opens another. onReady is called once files can be asked for.
 */
export function useFileSession(
  org: string,
  target: { account: string; asset: string } | null,
  attempt: number,
  onReady: (s: FileSession) => void,
  onState: (s: TermState) => void,
): { session: FileSession | null; state: TermState } {
  const account = target?.account ?? '';
  const asset = target?.asset ?? '';
  const of = JSON.stringify([org, account, asset, attempt]);
  const [now, setNow] = useState<{ of: string; session: FileSession | null; state: TermState } | null>(null);
  const told = useRef({ onReady, onState });
  useEffect(() => {
    told.current = { onReady, onState };
  });

  useEffect(() => {
    if (asset === '') return;
    let closed = false;
    let session: FileSession | null = null;
    const report = (state: TermState) => {
      if (closed) return;
      setNow({ of, session, state });
      told.current.onState(state);
    };
    told.current.onState({ kind: 'connecting' });
    let ws: WebSocket | null = null;
    let ch: FileChannel | null = null;
    let ended = false;
    createTicket(org, account, asset, 'sftp').then(
      (ticket) => {
        if (closed) return;
        const sock = new WebSocket(terminalURL());
        ws = sock;
        sock.binaryType = 'arraybuffer';
        sock.onopen = () => {
          sock.send(JSON.stringify({ type: 'start', ticket: ticket.ticket }));
        };
        sock.onmessage = (ev: MessageEvent<ArrayBuffer | string>) => {
          if (typeof ev.data !== 'string') {
            ch?.binary(ev.data);
            return;
          }
          if (ch?.text(ev.data)) return;
          const m = parseControl(ev.data);
          if (!m) return;
          if (m.type === 'ready') {
            ch = new FileChannel(
              (s) => { sock.send(s); },
              (b) => { sock.send(b); },
              () => sock.bufferedAmount,
              m.link,
            );
            session = { channel: ch, home: m.home || '/', may: { download: m.actions?.includes('download') ?? false, upload: m.actions?.includes('upload') ?? false } };
            report({
              kind: 'open',
              target: `${m.account ?? ticket.account_username}@${m.asset ?? ticket.asset_name}`,
              connection: m.connection,
              recorded: false,
              since: Date.now(),
            });
            told.current.onReady(session);
          } else if (m.type === 'exit') {
            ended = true;
            ch?.close();
            report({ kind: 'ended', reason: m.reason ?? 'target_closed' });
          } else {
            ended = true;
            ch?.close();
            report({ kind: 'refused', code: m.code });
          }
        };
        sock.onclose = () => {
          ch?.close();
          if (!ended) {
            ended = true;
            report({ kind: 'refused', code: 'CONNECTION_LOST' });
          }
        };
      },
      (err: unknown) => {
        report({ kind: 'refused', code: err instanceof ApiError ? err.code : 'UNAVAILABLE' });
      },
    );
    return () => {
      closed = true;
      ch?.close();
      if (ws) {
        ws.onclose = null;
        ws.onmessage = null;
        ws.close();
      }
    };
  }, [of, org, account, asset]);

  return now?.of === of ? now : { session: null, state: { kind: 'connecting' } };
}
