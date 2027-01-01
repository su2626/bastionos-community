// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQueries } from '@tanstack/react-query';
import { downloadFile } from './download';
import { api } from './http';
import type { MyTargets } from './targets';
import { createNativeTicket } from './terminal';

/*
 * Remote desktops (ADR-0067): RDP and VNC through guacd, behind the SSH
 * gateway's WebSocket. The console asks for a ticket of mode rdp or vnc,
 * sends it in the start message with the size of its view, then speaks the
 * Guacamole protocol in binary messages, while text messages stay the web
 * terminal's control messages (ready, exit, error).
 */

/** Web interfaces (ADR-0125) are drawn the same way: the isolated browser's display. */
export const DESKTOP_PROTOCOLS = ['rdp', 'vnc', 'web'] as const;
export type DesktopProtocol = (typeof DESKTOP_PROTOCOLS)[number];
/** The remote desktops page lists RDP and VNC; web interfaces open from the workspace. */
const REMOTE_DESKTOPS = ['rdp', 'vnc'] as const;
export type DesktopAsset = MyTargets['assets'][number] & { protocol: DesktopProtocol };

export function isDesktopProtocol(s: string | null | undefined): s is DesktopProtocol {
  return s === 'rdp' || s === 'vnc' || s === 'web';
}

/** RDP, VNC or Web, as people write them. */
export function desktopName(p: DesktopProtocol): string {
  return p === 'web' ? 'Web' : p.toUpperCase();
}

/** The desktops the caller may open in org: assets offering rdp, then vnc. */
export function useDesktopTargets(org: string) {
  return useQueries({
    queries: REMOTE_DESKTOPS.map((protocol) => ({
      queryKey: ['targets', org, protocol],
      queryFn: ({ signal }: { signal: AbortSignal }) => api<MyTargets>('GET', `/orgs/${org}/my-targets?protocol=${protocol}`, undefined, signal),
      enabled: org !== '',
    })),
    combine: (results) => {
      const failed = results.find((r) => r.isError);
      const assets: DesktopAsset[] = [];
      let truncated = false;
      let complete = true;
      for (const [i, protocol] of REMOTE_DESKTOPS.entries()) {
        const list = results[i]?.data;
        if (list === undefined) {
          complete = false;
          break;
        }
        assets.push(...list.assets.map((a) => ({ ...a, protocol })));
        truncated ||= list.truncated;
      }
      return { isError: failed !== undefined, error: failed?.error ?? null, data: complete ? { assets, truncated } : undefined };
    },
  });
}

/** The Unicode code points of s, which Guacamole counts as its characters. */
function codePoints(s: string): number {
  return s.length - (s.match(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g)?.length ?? 0);
}

/** Encodes one Guacamole instruction: each element LENGTH.VALUE, LENGTH in characters. */
export function instruction(opcode: string, ...args: unknown[]): string {
  return (
    [opcode, ...args]
      .map((e) => {
        const v = String(e);
        return `${String(codePoints(v))}.${v}`;
      })
      .join(',') + ';'
  );
}

/** The scale that fits a desktop of width×height in a view, never above 1. */
export function fitScale(width: number, height: number, viewWidth: number, viewHeight: number): number {
  if (width <= 0 || height <= 0 || viewWidth <= 0 || viewHeight <= 0) return 1;
  return Math.min(1, viewWidth / width, viewHeight / height);
}

/** The size asked of the desktop for a view: whole pixels, within what the gateway accepts. */
export function desktopSize(viewWidth: number, viewHeight: number): { width: number; height: number } {
  const clamp = (n: number) => Math.min(8192, Math.max(64, Math.floor(n)));
  return { width: clamp(viewWidth), height: clamp(viewHeight) };
}

/** Keysyms of Ctrl+Alt+Del, pressed in this order and released in reverse. */
export const CTRL_ALT_DEL = [0xffe3, 0xffe9, 0xffff];

/*
 * Native RDP clients (ADR-0109): mstsc, Remmina or FreeRDP connect to the
 * SSH gateway's RDP listener, with a single-use ticket of five minutes as
 * the user name. The .rdp file carries the ticket, never the account's
 * secret, and asks for no credentials: the gateway has them.
 */

/** host:port as an RDP file writes it, IPv6 in brackets. */
export function rdpAddress(host: string, port: number): string {
  const h = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  return port === 3389 ? h : `${h}:${String(port)}`;
}

/** The .rdp file that opens ticket at host:port in a native client. */
export function rdpFile(ticket: string, host: string, port: number): string {
  return [
    `full address:s:${rdpAddress(host, port)}`,
    `username:s:${ticket}`,
    'prompt for credentials:i:0',
    'enablecredsspsupport:i:0',
    'authentication level:i:2',
    'negotiate security layer:i:1',
    // The clipboard and the exchange drive (ADR-0135): the gateway allows
    // them as the access's upload and download do, and uses only the
    // folder BastionOS of the first drive.
    'redirectclipboard:i:1',
    'redirectdrives:i:1',
    'drivestoredirect:s:*',
    'redirectprinters:i:0',
    'redirectsmartcards:i:0',
    'redirectcomports:i:0',
    'audiomode:i:2',
    // Full screen, at the screen's size: a file that names no size opens a
    // small window, and the gateway keeps the size of the start. Back in a
    // window, the picture is scaled to fit it.
    'screen mode id:i:2',
    'dynamic resolution:i:0',
    'smart sizing:i:1',
    '',
  ].join('\r\n');
}

/** A file name from an asset name: letters, digits, dot, dash and underscore. */
export function rdpFileName(asset: string): string {
  return `${asset.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+/, '') || 'desktop'}.rdp`;
}

/** A .rdp file downloaded for account@asset: its name and when its ticket ends. */
export interface RdpDownload {
  file: string;
  expiresAt: string;
}

/** Asks for a native ticket and hands the browser its .rdp file. */
export function useRdpFile(org: string) {
  return useMutation({
    mutationFn: async ({ asset, account, mode }: { asset: string; account: string; mode: 'rdp' | 'vnc' }): Promise<RdpDownload> => {
      const t = await createNativeTicket(org, account, asset, mode);
      const gw = t.rdp_gateway;
      const file = rdpFileName(asset);
      downloadFile(new Blob([rdpFile(t.ticket, gw?.host || window.location.hostname, gw?.port ?? 3389)], { type: 'application/x-rdp' }), file);
      return { file, expiresAt: t.expires_at };
    },
    // The ticket is a secret: not kept in the mutation cache.
    gcTime: 0,
  });
}
