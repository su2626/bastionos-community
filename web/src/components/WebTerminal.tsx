// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Terminal, type IMarker } from '@xterm/headless';
import { Watermark } from './Watermark';
import { useEffect, useRef, useState, type ClipboardEvent, type KeyboardEvent, type SyntheticEvent, type WheelEvent } from 'react';
import { ApiError } from '../lib/http';
import { useT } from '../lib/i18n';
import { snapshot, themeVars, type Ghost, type ScreenRows } from '../lib/screen';
import { history, lineAt, suggest, typedLine } from '../lib/suggest';
import { createTicket, fit, keyBytes, parseControl, pasteBytes, terminalURL, type KeyPress } from '../lib/terminal';
import type { TerminalThemeInfo } from '../lib/themes';

/** How long suggestions wait, at most, for the screen to show a line edited. */
const HOLD_MS = 1000;

/**
 * What was typed, for a broadcast (ADR-0148): the bytes for a terminal in
 * the given modes, so that an arrow or a paste is encoded as each terminal
 * that receives it expects.
 */
export type Typed = (appCursor: boolean, bracketedPaste: boolean) => string | null;

/** What the terminal is doing, shown above it. */
export type TermState =
  | { kind: 'connecting' }
  | { kind: 'open'; target: string; connection?: string | undefined; recorded?: boolean | undefined; since: number }
  | { kind: 'ended'; reason: string; status?: number }
  | { kind: 'refused'; code: string };



/**
 * A terminal on account@asset through the SSH gateway. The terminal is
 * emulated by @xterm/headless and drawn as text by React (lib/screen.ts):
 * the console's Content-Security-Policy refuses the styles xterm.js's DOM
 * renderer injects. Keys are encoded here, as xterm does; the session runs
 * until the shell exits, the socket closes or the connection is ended.
 */
export function WebTerminal({
  org,
  account,
  asset,
  theme,
  suggestions = false,
  attempt,
  telnet = false,
  focusOnReady = true,
  broadcast = '',
  onTyped,
  onFeed,
  onState,
}: {
  org: string;
  account: string;
  asset: string;
  /** A shell on a target reached by Telnet (ADR-0074). */
  telnet?: boolean;
  theme: TerminalThemeInfo;
  /** Suggests the rest of the command line while typing (lib/suggest.ts). */
  suggestions?: boolean;
  /** Changing it opens a new connection. */
  attempt: number;
  /** Takes the keys once connected; false for a session in a pane or tab not in front. */
  focusOnReady?: boolean;
  /** The broadcast the terminal is in (ADR-0148), '' for none: told to the gateway, which marks the lines. */
  broadcast?: string;
  /** Called with what the user typed here, for a broadcast from this terminal. */
  onTyped?: ((typed: Typed) => void) | undefined;
  /** Gives the function that types in this terminal what another one broadcast, null once it is gone. */
  onFeed?: ((feed: ((typed: Typed) => void) | null) => void) | undefined;
  onState: (s: TermState) => void;
}) {
  const t = useT();
  const [rows, setRows] = useState<ScreenRows>([]);
  const [focused, setFocused] = useState(false);
  const screenRef = useRef<HTMLDivElement>(null);
  const probeRef = useRef<HTMLSpanElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const termRef = useRef<Terminal | null>(null);
  const sendRef = useRef<(data: string) => void>(() => undefined);
  const enterRef = useRef<() => void>(() => undefined);
  const stateRef = useRef(onState);
  const focusRef = useRef(focusOnReady);
  const typedRef = useRef(onTyped);
  const castRef = useRef(broadcast);
  // Sends a control message once the shell is open; a no-op before.
  const controlRef = useRef<(m: object) => void>(() => undefined);
  useEffect(() => {
    stateRef.current = onState;
    focusRef.current = focusOnReady;
    typedRef.current = onTyped;
  });
  useEffect(() => {
    castRef.current = broadcast;
    controlRef.current({ type: 'broadcast', group: broadcast });
  }, [broadcast]);
  const cursorShown = useRef(true);
  const frame = useRef(0);
  const drawRef = useRef<() => void>(() => undefined);
  const suggestRef = useRef(suggestions);
  // The line being typed: what the screen will show once the gateway
  // echoes the keys sent (null when unknown), and the rest suggested.
  const line = useRef<{ typed: string | null; rest: string }>({ typed: null, rest: '' });
  // After a key other than a character (Backspace, an arrow, Tab to the
  // shell…), the line is unknown until the screen shows it: nothing is
  // suggested until the screen changed from base and ends with the
  // characters typed since (tail), or for HOLD_MS after the last key.
  const hold = useRef<{ base: string | null; tail: string; at: number } | null>(null);
  // Escape hid the suggestions until the next line.
  const dismissed = useRef(false);
  const holdTimer = useRef(0);
  useEffect(() => () => { window.clearTimeout(holdTimer.current); }, []);
  useEffect(() => {
    suggestRef.current = suggestions;
    drawRef.current();
  }, [suggestions]);

  useEffect(() => {
    let closed = false;
    const report = (s: TermState) => {
      if (!closed) stateRef.current(s);
    };
    const size = fit(screenRef.current, probeRef.current);
    const term = new Terminal({ cols: size.cols, rows: size.rows, scrollback: 1000, allowProposedApi: true });
    termRef.current = term;
    cursorShown.current = true;
    // DECTCEM: full-screen programs hide the cursor.
    const tcem = (show: boolean) => (params: (number | number[])[]) => {
      if (params.includes(25)) cursorShown.current = show;
      return false; // xterm handles the rest of the sequence
    };
    line.current = { typed: null, rest: '' };
    hold.current = null;
    dismissed.current = false;
    /** The suggestion to draw at the cursor, from the screen and the keys not echoed yet. */
    const ghost = (t: Terminal, cursor: { x: number; y: number }): Ghost | undefined => {
      const l = line.current;
      let shown = suggestRef.current ? typedLine(t) : null;
      const h = hold.current;
      if (h) {
        const caught = shown !== null && shown !== h.base && shown.endsWith(h.tail);
        if (caught || Date.now() - h.at >= HOLD_MS) hold.current = null;
        else shown = null;
      }
      if (shown === null) {
        line.current = { typed: null, rest: '' };
        return undefined;
      }
      // Keys sent and not echoed yet stay ahead of the screen; a long gap
      // is a line typed without echo (a password), not a slow gateway.
      const ahead = l.typed !== null && l.typed.length > shown.length && l.typed.length - shown.length <= 32 && l.typed.startsWith(shown);
      const typed = ahead && l.typed !== null ? l.typed : shown;
      const rest = dismissed.current ? '' : suggest(typed);
      line.current = { typed, rest };
      if (!rest) return undefined;
      return { x: cursor.x + typed.length - shown.length, y: cursor.y, text: rest };
    };
    // A line run is kept for later suggestions as the screen shows it once
    // the shell took Enter (the cursor left the line): what was typed
    // without echo, such as a password, is not on the screen.
    let pending: { marker: IMarker; tries: number } | null = null;
    const confirm = () => {
      if (!pending) return;
      const { marker } = pending;
      if (!marker.isDisposed) {
        const buf = term.buffer.active;
        let end = marker.line;
        while (buf.getLine(end + 1)?.isWrapped) end++;
        if (buf.type === 'normal' && buf.baseY + buf.cursorY <= end && ++pending.tries < 8) return;
        const run = buf.type === 'normal' && buf.baseY + buf.cursorY > end ? lineAt(term, marker.line) : null;
        if (run) history.remember(run);
      }
      marker.dispose();
      pending = null;
    };
    enterRef.current = () => {
      pending?.marker.dispose();
      pending = null;
      const buf = term.buffer.active;
      if (!suggestRef.current || buf.type !== 'normal') return;
      const marker = term.registerMarker(0);
      if (marker) pending = { marker, tries: 0 };
    };
    const showCursor = term.parser.registerCsiHandler({ prefix: '?', final: 'h' }, tcem(true));
    const hideCursor = term.parser.registerCsiHandler({ prefix: '?', final: 'l' }, tcem(false));
    const draw = () => {
      if (frame.current) return;
      frame.current = requestAnimationFrame(() => {
        frame.current = 0;
        if (termRef.current !== term) return;
        const buf = term.buffer.active;
        const y = buf.baseY + buf.cursorY - buf.viewportY;
        const cursor = cursorShown.current && y >= 0 && y < term.rows ? { x: buf.cursorX, y } : undefined;
        // No suggestion is kept that is not drawn: Tab is then the shell's.
        if (!cursor) line.current = { typed: null, rest: '' };
        setRows(snapshot(term, cursor, cursor && ghost(term, cursor)));
      });
    };
    drawRef.current = draw;
    draw();
    report({ kind: 'connecting' });

    let ws: WebSocket | null = null;
    let opened = false;
    let sent = { cols: term.cols, rows: term.rows };
    let ended = false;
    const encoder = new TextEncoder();
    const send = (data: string) => {
      if (opened && ws?.readyState === WebSocket.OPEN) ws.send(encoder.encode(data));
    };
    sendRef.current = send;
    controlRef.current = (m: object) => {
      if (opened && ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify(m));
    };
    // Answers of the terminal to the programs' queries (cursor position…).
    const replies = term.onData(send);
    const resized = term.onResize(({ cols, rows }) => {
      if (opened && ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'resize', cols, rows }));
      draw();
    });

    createTicket(org, account, asset, telnet ? 'telnet' : 'ssh').then(
      (ticket) => {
        if (closed) return;
        ws = new WebSocket(terminalURL());
        ws.binaryType = 'arraybuffer';
        ws.onopen = () => {
          sent = { cols: term.cols, rows: term.rows };
          ws?.send(JSON.stringify({ type: 'start', ticket: ticket.ticket, cols: term.cols, rows: term.rows }));
        };
        ws.onmessage = (ev: MessageEvent<ArrayBuffer | string>) => {
          if (typeof ev.data !== 'string') {
            term.write(new Uint8Array(ev.data), () => {
              confirm();
              draw();
            });
            return;
          }
          const m = parseControl(ev.data);
          if (!m) return;
          if (m.type === 'ready') {
            opened = true;
            // A resize while the shell was opening was not sent.
            if (term.cols !== sent.cols || term.rows !== sent.rows) {
              ws?.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
            }
            // Joined a broadcast while the shell was opening.
            if (castRef.current) ws?.send(JSON.stringify({ type: 'broadcast', group: castRef.current }));
            report({
              kind: 'open',
              target: `${m.account ?? ticket.account_username}@${m.asset ?? ticket.asset_name}`,
              connection: m.connection,
              recorded: m.recorded,
              since: Date.now(),
            });
            if (focusRef.current) inputRef.current?.focus();
          } else if (m.type === 'exit') {
            ended = true;
            report({ kind: 'ended', reason: m.reason ?? 'target_closed', ...(m.status !== undefined ? { status: m.status } : {}) });
          } else {
            ended = true;
            report({ kind: 'refused', code: m.code });
          }
        };
        ws.onclose = () => {
          opened = false;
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

    // Follow the size of the screen element.
    let observer: ResizeObserver | undefined;
    if (typeof ResizeObserver !== 'undefined' && screenRef.current) {
      let timer = 0;
      observer = new ResizeObserver(() => {
        window.clearTimeout(timer);
        timer = window.setTimeout(() => {
          // Hidden (a tab behind, a pane emptied): the remote side keeps its size.
          if (!screenRef.current?.clientWidth || !screenRef.current.clientHeight) return;
          const s = fit(screenRef.current, probeRef.current);
          if (s.cols !== term.cols || s.rows !== term.rows) term.resize(s.cols, s.rows);
        }, 100);
      });
      observer.observe(screenRef.current);
    }

    return () => {
      closed = true;
      observer?.disconnect();
      pending?.marker.dispose();
      enterRef.current = () => undefined;
      drawRef.current = () => undefined;
      replies.dispose();
      resized.dispose();
      showCursor.dispose();
      hideCursor.dispose();
      if (frame.current) cancelAnimationFrame(frame.current);
      frame.current = 0;
      sendRef.current = () => undefined;
      controlRef.current = () => undefined;
      if (ws) {
        ws.onclose = null;
        ws.onmessage = null;
        ws.close();
      }
      termRef.current = null;
      term.dispose();
    };
  }, [org, account, asset, attempt, telnet]);

  /** Characters typed: a suggestion they begin stays, shortened. */
  const typedChars = (text: string) => {
    const l = line.current;
    const h = hold.current;
    if (h) {
      hold.current = { ...h, tail: h.tail + text, at: Date.now() };
      return;
    }
    if (l.typed === null) return;
    line.current = { typed: l.typed + text, rest: l.rest.startsWith(text) ? l.rest.slice(text.length) : '' };
  };
  /** Any other key: the screen is to be read again once the gateway answers. */
  const otherKey = () => {
    const term = termRef.current;
    line.current = { typed: null, rest: '' };
    hold.current = { base: term ? typedLine(term) : null, tail: '', at: Date.now() };
    window.clearTimeout(holdTimer.current);
    holdTimer.current = window.setTimeout(() => { drawRef.current(); }, HOLD_MS);
  };
  const newLine = (run: boolean) => {
    if (run) enterRef.current();
    otherKey();
    dismissed.current = false;
  };
  const onKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    const term = termRef.current;
    if (!term || e.nativeEvent.isComposing) return;
    const rest = line.current.rest;
    const plain = !e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey;
    if (rest && plain && (e.key === 'Tab' || e.key === 'ArrowRight' || e.key === 'End')) {
      // Accepted: typed as if by hand, so the gateway sees ordinary keys.
      e.preventDefault();
      term.scrollToBottom();
      typedChars(rest);
      sendRef.current(rest);
      typedRef.current?.(() => rest);
      drawRef.current();
      return;
    }
    if (rest && plain && e.key === 'Escape') {
      e.preventDefault();
      dismissed.current = true;
      line.current = { ...line.current, rest: '' };
      drawRef.current();
      return;
    }
    // Ctrl+C with text selected copies it, as in most terminals.
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c' && window.getSelection()?.toString()) return;
    if (e.ctrlKey && e.shiftKey && ['c', 'v'].includes(e.key.toLowerCase())) return; // the browser's copy and paste
    if (e.ctrlKey && e.key.toLowerCase() === 'v') return; // paste event
    const bytes = keyBytes(e, term.modes.applicationCursorKeysMode);
    if (bytes === null) return;
    e.preventDefault();
    term.scrollToBottom();
    // Enter, Ctrl+C, Ctrl+D and Ctrl+U begin a new line.
    if (['\r', '\x03', '\x04', '\x15'].includes(bytes)) newLine(bytes === '\r');
    else otherKey();
    sendRef.current(bytes);
    if (typedRef.current) {
      const k: KeyPress = { key: e.key, ctrlKey: e.ctrlKey, altKey: e.altKey, shiftKey: e.shiftKey, metaKey: e.metaKey };
      typedRef.current((appCursor) => keyBytes(k, appCursor));
    }
    drawRef.current();
  };
  const onInput = (e: SyntheticEvent<HTMLTextAreaElement, InputEvent>) => {
    const el = e.currentTarget;
    if (e.nativeEvent.isComposing) return;
    const text = el.value;
    el.value = '';
    if (text) {
      termRef.current?.scrollToBottom();
      if (text.includes('\n')) newLine(true);
      else typedChars(text);
      const out = text.replace(/\n/g, '\r');
      sendRef.current(out);
      typedRef.current?.(() => out);
      drawRef.current();
    }
  };
  const onCompositionEnd = (e: { currentTarget: HTMLTextAreaElement }) => {
    const text = e.currentTarget.value;
    e.currentTarget.value = '';
    if (text) {
      typedChars(text);
      sendRef.current(text);
      typedRef.current?.(() => text);
      drawRef.current();
    }
  };
  const onPaste = (e: ClipboardEvent<HTMLTextAreaElement>) => {
    e.preventDefault();
    const term = termRef.current;
    const text = e.clipboardData.getData('text/plain');
    if (term && text) {
      otherKey();
      sendRef.current(pasteBytes(text, term.modes.bracketedPasteMode));
      typedRef.current?.((_, bracketed) => pasteBytes(text, bracketed));
      drawRef.current();
    }
  };
  // What the source of a broadcast typed, typed here as if by hand: the
  // gateway checks it on this connection like any other key.
  const feedRef = useRef(onFeed);
  useEffect(() => {
    feedRef.current = onFeed;
  });
  useEffect(() => {
    feedRef.current?.((typed) => {
      const term = termRef.current;
      if (!term) return;
      const bytes = typed(term.modes.applicationCursorKeysMode, term.modes.bracketedPasteMode);
      if (!bytes) return;
      term.scrollToBottom();
      if (['\r', '\x03', '\x04', '\x15'].includes(bytes)) newLine(bytes === '\r');
      else otherKey();
      sendRef.current(bytes);
      drawRef.current();
    });
    return () => { feedRef.current?.(null); };
    // Once: newLine and otherKey only read refs.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const onWheel = (e: WheelEvent<HTMLDivElement>) => {
    const term = termRef.current;
    if (!term || term.buffer.active.type === 'alternate') return;
    term.scrollLines(Math.sign(e.deltaY) * 3);
    drawRef.current();
  };

  return (
    <div
      ref={screenRef}
      className={`webterm${focused ? ' focused' : ''}`}
      style={themeVars(theme)}
      onWheel={onWheel}
      onMouseUp={() => {
        // A click focuses the terminal; a selection stays for copying.
        if (!window.getSelection()?.toString()) inputRef.current?.focus();
      }}
    >
      <textarea
        ref={inputRef}
        className="webterm-input"
        aria-label={t('term.input', { target: `${account}@${asset}` })}
        autoCapitalize="off"
        autoComplete="off"
        autoCorrect="off"
        spellCheck={false}
        onKeyDown={onKeyDown}
        onInput={onInput}
        onCompositionEnd={onCompositionEnd}
        onPaste={onPaste}
        onFocus={() => { setFocused(true); }}
        onBlur={() => { setFocused(false); }}
      />
      <pre className="term" role="img" aria-label={t('term.screen', { target: `${account}@${asset}` })}>
        <span ref={probeRef} className="webterm-probe" aria-hidden="true">
          M
        </span>
        {rows.map((runs, y) => (
          // Rows and runs are positions on the screen: the index is their identity.
          <span key={y} className="term-row">
            {runs.map((r, x) => (
              <span key={x} className={r.className || undefined} style={r.style}>
                {r.text}
              </span>
            ))}
          </span>
        ))}
      </pre>
      <Watermark org={org} detail={`${account}@${asset}`} />
    </div>
  );
}
