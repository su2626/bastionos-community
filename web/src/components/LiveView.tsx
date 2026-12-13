// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Terminal } from '@xterm/headless';
import { Watermark, WatermarkTiles } from './Watermark';
import { useEffect, useRef, useState, type ClipboardEvent, type KeyboardEvent, type SyntheticEvent, type WheelEvent } from 'react';
import { useT } from '../lib/i18n';
import { liveDim, parseLiveControl } from '../lib/live';
import { snapshot, themeVars, type ScreenRows } from '../lib/screen';
import { keyBytes, pasteBytes, terminalURL } from '../lib/terminal';
import type { TerminalThemeInfo } from '../lib/themes';

/** What the live view is doing. */
export type LiveState =
  | { kind: 'connecting' }
  | { kind: 'watching'; channel: number; cols: number; rows: number; access?: Access }
  | { kind: 'ended'; reason: string }
  | { kind: 'refused'; code: string };

/** What an invitee may do: observe, or control (type); refused when the
 * owner granted control that the invitee's own access does not allow. */
export interface Access {
  mode: 'observe' | 'control';
  refused: boolean;
}

/**
 * A view of an open connection, through the gateway that holds it: an
 * administrator's, read-only (ADR-0036, kind watch), or an invitee's
 * (ADR-0037, kind join), who types only while they have control. The
 * screen is emulated at the size of the user's terminal and drawn as
 * text, as in WebTerminal.
 */
export function LiveView({
  ticket,
  kind = 'watch',
  theme,
  label,
  inputLabel,
  guest,
  onState,
}: {
  /** A single-use ticket; a new one opens a new view. */
  ticket: string;
  kind?: 'watch' | 'join';
  theme: TerminalThemeInfo;
  label: string;
  /** Name of the keyboard input of an invitee with control. */
  inputLabel?: string;
  /** A guest without a console session (ADR-0123): the watermark carries their name. */
  guest?: { name: string; watermark: boolean };
  onState: (s: LiveState) => void;
}) {
  const t = useT();
  const [rows, setRows] = useState<ScreenRows>([]);
  const [control, setControl] = useState(false);
  const [focused, setFocused] = useState(false);
  const termRef = useRef<Terminal | null>(null);
  const sendRef = useRef<(data: string) => void>(() => undefined);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const stateRef = useRef(onState);
  useEffect(() => {
    stateRef.current = onState;
  });
  const frame = useRef(0);

  useEffect(() => {
    let closed = false;
    let ended = false;
    const report = (s: LiveState) => {
      if (!closed) stateRef.current(s);
    };
    const term = new Terminal({ cols: 80, rows: 24, scrollback: 1000, allowProposedApi: true });
    termRef.current = term;
    let cursorShown = true;
    const tcem = (show: boolean) => (params: (number | number[])[]) => {
      if (params.includes(25)) cursorShown = show;
      return false;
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
        setRows(snapshot(term, cursorShown && y >= 0 && y < term.rows ? { x: buf.cursorX, y } : undefined));
      });
    };
    draw();
    report({ kind: 'connecting' });

    let channel = 0;
    let access: Access | undefined;
    let typing = false;
    const ws = new WebSocket(terminalURL());
    ws.binaryType = 'arraybuffer';
    const encoder = new TextEncoder();
    sendRef.current = (data: string) => {
      if (typing && ws.readyState === WebSocket.OPEN) ws.send(encoder.encode(data));
    };
    const allow = (a: Access | undefined) => {
      access = a;
      typing = a?.mode === 'control';
      if (!closed) setControl(typing);
    };
    ws.onopen = () => {
      ws.send(JSON.stringify({ type: kind, ticket }));
    };
    ws.onmessage = (ev: MessageEvent<ArrayBuffer | string>) => {
      if (typeof ev.data !== 'string') {
        term.write(new Uint8Array(ev.data), draw);
        return;
      }
      const m = parseLiveControl(ev.data);
      if (!m) return;
      switch (m.type) {
        case 'ready':
        case 'channel': {
          // A new channel: its backlog follows, on a clean screen.
          channel = m.channel ?? 0;
          if (m.type === 'ready' && kind === 'join') allow({ mode: m.access === 'control' ? 'control' : 'observe', refused: m.control_refused === true });
          term.reset();
          const cols = liveDim(m.cols, 80, 400);
          const rows = liveDim(m.rows, 24, 200);
          term.resize(cols, rows);
          draw();
          report({ kind: 'watching', channel, cols, rows, ...(access ? { access } : {}) });
          break;
        }
        case 'resize': {
          const cols = liveDim(m.cols, term.cols, 400);
          const rows = liveDim(m.rows, term.rows, 200);
          term.resize(cols, rows);
          draw();
          report({ kind: 'watching', channel, cols, rows, ...(access ? { access } : {}) });
          break;
        }
        case 'access':
          allow({ mode: m.access === 'control' ? 'control' : 'observe', refused: m.control_refused === true });
          report({ kind: 'watching', channel, cols: term.cols, rows: term.rows, ...(access ? { access } : {}) });
          break;
        case 'exit':
          allow(undefined);
          ended = true;
          report({ kind: 'ended', reason: m.reason ?? 'connection_ended' });
          break;
        case 'error':
          allow(undefined);
          ended = true;
          report({ kind: 'refused', code: m.code });
          break;
      }
    };
    ws.onclose = () => {
      allow(undefined);
      if (!ended) {
        ended = true;
        report({ kind: 'refused', code: 'CONNECTION_LOST' });
      }
    };

    return () => {
      closed = true;
      showCursor.dispose();
      hideCursor.dispose();
      if (frame.current) cancelAnimationFrame(frame.current);
      frame.current = 0;
      sendRef.current = () => undefined;
      ws.onclose = null;
      ws.onmessage = null;
      ws.close();
      termRef.current = null;
      term.dispose();
    };
  }, [ticket, kind]);

  const onWheel = (e: WheelEvent<HTMLDivElement>) => {
    const term = termRef.current;
    if (!term || term.buffer.active.type === 'alternate') return;
    term.scrollLines(Math.sign(e.deltaY) * 3);
    setRows(snapshot(term));
  };

  // Keys of an invitee with control, encoded as WebTerminal does.
  const onKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    const term = termRef.current;
    if (!term || e.nativeEvent.isComposing) return;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c' && window.getSelection()?.toString()) return;
    if (e.ctrlKey && e.shiftKey && ['c', 'v'].includes(e.key.toLowerCase())) return;
    if (e.ctrlKey && e.key.toLowerCase() === 'v') return;
    const bytes = keyBytes(e, term.modes.applicationCursorKeysMode);
    if (bytes === null) return;
    e.preventDefault();
    sendRef.current(bytes);
  };
  const onInput = (e: SyntheticEvent<HTMLTextAreaElement, InputEvent>) => {
    if (e.nativeEvent.isComposing) return;
    const text = e.currentTarget.value;
    e.currentTarget.value = '';
    if (text) sendRef.current(text.replace(/\n/g, '\r'));
  };
  const onCompositionEnd = (e: { currentTarget: HTMLTextAreaElement }) => {
    const text = e.currentTarget.value;
    e.currentTarget.value = '';
    if (text) sendRef.current(text);
  };
  const onPaste = (e: ClipboardEvent<HTMLTextAreaElement>) => {
    e.preventDefault();
    const term = termRef.current;
    const text = e.clipboardData.getData('text/plain');
    if (term && text) sendRef.current(pasteBytes(text, term.modes.bracketedPasteMode));
  };

  return (
    <div
      className={`player-screen live-screen${control ? ' live-control' : ''}${control && focused ? ' focused' : ''}`}
      style={themeVars(theme)}
      onWheel={onWheel}
      onMouseUp={() => {
        if (control && !window.getSelection()?.toString()) inputRef.current?.focus();
      }}
    >
      {control && (
        <textarea
          ref={inputRef}
          className="webterm-input"
          aria-label={inputLabel ?? label}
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
      )}
      <pre className="term" role="img" aria-label={label} aria-live="off">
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
      {guest ? <WatermarkTiles on={guest.watermark} viewer={guest.name} detail={label} /> : <Watermark detail={label} />}
      {!control && <span className="sr-only">{t('live.readOnly')}</span>}
    </div>
  );
}
