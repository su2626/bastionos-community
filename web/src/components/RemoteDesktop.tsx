// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef, useState } from 'react';
import { ApiError } from '../lib/http';
import { useT } from '../lib/i18n';
import { desktopSize, fitScale, instruction, type DesktopProtocol } from '../lib/desktop';
import { createTicket, parseControl, terminalURL } from '../lib/terminal';
import GuacamoleLib, { type Guacamole } from '../vendor/guacamole/guacamole-common';
import { Watermark } from './Watermark';

/** What the desktop is doing, shown above it. */
export type DesktopState =
  | { kind: 'connecting' }
  | { kind: 'open'; target: string; connection?: string | undefined; recorded?: boolean | undefined; actions: string[]; since: number }
  | { kind: 'ended'; reason: string }
  | { kind: 'refused'; code: string; message?: string | undefined };

/** guacd's status codes that say why the target refused. */
const DESKTOP_ERRORS: Record<number, string> = { 0x0301: 'DESKTOP_SIGN_IN', 0x0303: 'DESKTOP_DENIED' };

/**
 * A remote desktop on account@asset (ADR-0067), drawn by Apache
 * Guacamole's client on canvases: the gateway relays the Guacamole
 * instructions guacd sends and passes on the keys and the mouse, the size
 * of the view and, when the access allows it, the clipboard.
 */
export function RemoteDesktop({
  org,
  mode,
  account,
  asset,
  attempt,
  onState,
  onClipboard,
  clipboardRef,
  keysRef,
  focusOnReady = true,
}: {
  org: string;
  mode: DesktopProtocol;
  account: string;
  asset: string;
  /** Changing it opens a new connection. */
  attempt: number;
  onState: (s: DesktopState) => void;
  /** Text the desktop copied (with download). */
  onClipboard: (text: string) => void;
  /** Set to a function that sends text to the desktop's clipboard (with upload). */
  clipboardRef: React.RefObject<((text: string) => void) | null>;
  /** Set to a function that presses keys together (Ctrl+Alt+Del). */
  keysRef: React.RefObject<((keysyms: number[]) => void) | null>;
  /** Whether the desktop takes the keys once it connects; false in a tab of the terminal space that is not the active one. */
  focusOnReady?: boolean;
}) {
  const t = useT();
  const viewRef = useRef<HTMLDivElement>(null);
  const stateRef = useRef(onState);
  const clipRef = useRef(onClipboard);
  const focusRef = useRef(focusOnReady);
  useEffect(() => {
    stateRef.current = onState;
    clipRef.current = onClipboard;
    focusRef.current = focusOnReady;
  });
  const [focused, setFocused] = useState(false);
  // Releases the keys held on the desktop: when the focus leaves it, its
  // key releases no longer reach it.
  const releaseRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    let closed = false;
    let ended = false;
    let ws: WebSocket | null = null;
    let client: Guacamole.Client | null = null;
    let keyboard: Guacamole.Keyboard | null = null;
    let observer: ResizeObserver | undefined;
    const report = (s: DesktopState) => {
      if (!closed) stateRef.current(s);
    };
    report({ kind: 'connecting' });

    // The tunnel: our WebSocket, already started, carrying instructions in
    // binary messages.
    const tunnel = new GuacamoleLib.Tunnel();
    const parser = new GuacamoleLib.Parser();
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    parser.oninstruction = (opcode, args) => {
      tunnel.oninstruction?.(opcode, args);
    };
    tunnel.connect = () => {
      tunnel.setState(GuacamoleLib.Tunnel.State.OPEN);
    };
    tunnel.disconnect = () => {
      tunnel.setState(GuacamoleLib.Tunnel.State.CLOSED);
      ws?.close();
    };
    tunnel.sendMessage = (...elements: unknown[]) => {
      if (ws?.readyState !== WebSocket.OPEN || elements.length === 0) return;
      const [opcode, ...args] = elements;
      ws.send(encoder.encode(instruction(String(opcode), ...args)));
    };

    const fit = () => {
      const d = client?.getDisplay();
      if (!d || !view.clientWidth || !view.clientHeight) return;
      d.scale(fitScale(d.getWidth(), d.getHeight(), view.clientWidth, view.clientHeight));
    };

    const start = (actions: string[]) => {
      const c = new GuacamoleLib.Client(tunnel);
      client = c;
      const display = c.getDisplay();
      const el = display.getElement();
      el.classList.add('desk-display');
      view.appendChild(el);
      display.onresize = () => { fit(); };
      c.onerror = (status) => {
        ended = true;
        report({ kind: 'refused', code: DESKTOP_ERRORS[status.code] ?? 'DESKTOP_ERROR', message: status.message });
      };
      if (actions.includes('download')) {
        c.onclipboard = (stream, mimetype) => {
          if (!mimetype.startsWith('text/')) return;
          const reader = new GuacamoleLib.StringReader(stream);
          let text = '';
          reader.ontext = (s) => { text += s; };
          reader.onend = () => { clipRef.current(text); };
        };
      }
      clipboardRef.current = actions.includes('upload')
        ? (text: string) => {
            const w = new GuacamoleLib.StringWriter(c.createClipboardStream('text/plain'));
            w.sendText(text);
            w.sendEnd();
          }
        : null;
      keysRef.current = (keysyms: number[]) => {
        for (const k of keysyms) c.sendKeyEvent(1, k);
        for (const k of [...keysyms].reverse()) c.sendKeyEvent(0, k);
      };
      const mouse = new GuacamoleLib.Mouse(el);
      mouse.onEach(['mousedown', 'mousemove', 'mouseup'], (e) => { c.sendMouseState(e.state, true); });
      // Keys go to the desktop only while it has the focus.
      keyboard = new GuacamoleLib.Keyboard(view);
      // false: the key is the desktop's, not the browser's (Tab, Ctrl+F...).
      keyboard.onkeydown = (keysym) => {
        c.sendKeyEvent(1, keysym);
        return false;
      };
      keyboard.onkeyup = (keysym) => { c.sendKeyEvent(0, keysym); };
      const kb = keyboard;
      releaseRef.current = () => { kb.reset(); };
      window.addEventListener('blur', releaseRef.current);
      c.connect();
      // A desktop opened behind the active pane leaves it the keys.
      if (focusRef.current) view.focus();
      if (typeof ResizeObserver !== 'undefined') {
        let timer = 0;
        observer = new ResizeObserver(() => {
          fit();
          window.clearTimeout(timer);
          timer = window.setTimeout(() => {
            if (!view.clientWidth || !view.clientHeight) return;
            const s = desktopSize(view.clientWidth, view.clientHeight);
            c.sendSize(s.width, s.height);
          }, 400);
        });
        observer.observe(view);
      }
    };

    createTicket(org, account, asset, mode).then(
      (ticket) => {
        if (closed) return;
        ws = new WebSocket(terminalURL());
        ws.binaryType = 'arraybuffer';
        ws.onopen = () => {
          const s = desktopSize(view.clientWidth || 1280, view.clientHeight || 800);
          ws?.send(JSON.stringify({ type: 'start', ticket: ticket.ticket, ...s, dpi: Math.round(96 * (window.devicePixelRatio || 1)) }));
        };
        ws.onmessage = (ev: MessageEvent<ArrayBuffer | string>) => {
          if (typeof ev.data !== 'string') {
            parser.receive(decoder.decode(ev.data));
            return;
          }
          const m = parseControl(ev.data);
          if (!m) return;
          if (m.type === 'ready') {
            const actions = m.actions ?? [];
            report({
              kind: 'open',
              target: `${m.account ?? ticket.account_username}@${m.asset ?? ticket.asset_name}`,
              connection: m.connection,
              recorded: m.recorded,
              actions,
              since: Date.now(),
            });
            start(actions);
          } else if (m.type === 'exit') {
            // After an error of the desktop, already shown, it only closes.
            if (ended) return;
            ended = true;
            report({ kind: 'ended', reason: m.reason ?? 'target_closed' });
          } else {
            ended = true;
            report({ kind: 'refused', code: m.code, message: m.message });
          }
        };
        ws.onclose = () => {
          tunnel.setState(GuacamoleLib.Tunnel.State.CLOSED);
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
      observer?.disconnect();
      if (releaseRef.current) window.removeEventListener('blur', releaseRef.current);
      releaseRef.current = null;
      clipboardRef.current = null;
      keysRef.current = null;
      if (keyboard) {
        keyboard.onkeydown = null;
        keyboard.onkeyup = null;
        keyboard.reset();
      }
      if (ws) {
        ws.onclose = null;
        ws.onmessage = null;
        ws.close();
      }
      const el = client?.getDisplay().getElement();
      if (el?.parentNode === view) view.removeChild(el);
    };
  }, [org, mode, account, asset, attempt, clipboardRef, keysRef]);

  return (
    <div
      ref={viewRef}
      className={`desk-view${focused ? ' focused' : ''}`}
      tabIndex={0}
      role="application"
      aria-label={t('desk.view', { target: `${account}@${asset}` })}
      onFocus={() => { setFocused(true); }}
      onBlur={() => {
        setFocused(false);
        releaseRef.current?.();
      }}
      onMouseDown={(e) => { e.currentTarget.focus(); }}
    >
      <Watermark org={org} detail={`${account}@${asset}`} />
    </div>
  );
}

