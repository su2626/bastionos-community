// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// The demo's remote desktop: a still picture of a server's desktop, drawn
// on a canvas in the page and sent to the console's Guacamole client as
// the gateway would relay guacd's drawing (size, img, blob, end, sync).
// Nothing is reached: there is no desktop behind it.

import { instruction } from '../lib/desktop';

/** Text shrinks with a small view, as on a smaller screen. */
let scale = 1;
const px = (n: number) => Math.max(7, Math.round(n * scale));
const MONO = () => `${String(px(13))}px "IBM Plex Mono", ui-monospace, monospace`;
const SANS = () => `${String(px(13))}px "IBM Plex Sans", system-ui, sans-serif`;

/** A window: a title bar and a body of text lines. */
function win(g: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, title: string, lines: string[], body: string, fg: string) {
  g.fillStyle = 'rgb(0 0 0 / 35%)';
  g.fillRect(x + 6, y + 8, w, h);
  g.fillStyle = '#e8e8e8';
  const bar = px(30);
  g.fillRect(x, y, w, bar);
  g.fillStyle = '#222';
  g.font = SANS();
  g.fillText(title, x + 12, y + px(20));
  g.fillStyle = '#666';
  g.fillText('—   ☐   ✕', x + w - px(82), y + px(20));
  g.fillStyle = body;
  g.fillRect(x, y + bar, w, h - bar);
  g.fillStyle = fg;
  g.font = MONO();
  lines.forEach((l, i) => {
    const at = y + bar + px(22) + i * px(18);
    if (at < y + h - 8) g.fillText(l, x + 12, at);
  });
}

/** The desktop of a Windows server (rdp) or of a Mac (vnc), at the size the view asks for. */
function draw(mode: string, asset: string, account: string, width: number, height: number): string {
  const c = document.createElement('canvas');
  c.width = width;
  c.height = height;
  const g = c.getContext('2d');
  if (!g) return '';
  scale = Math.min(1, width / 1150);
  const time = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  if (mode === 'vnc') {
    const sky = g.createLinearGradient(0, 0, 0, height);
    sky.addColorStop(0, '#3a4a5c');
    sky.addColorStop(1, '#1d2530');
    g.fillStyle = sky;
    g.fillRect(0, 0, width, height);
    g.fillStyle = 'rgb(240 240 240 / 85%)';
    g.fillRect(0, 0, width, 24);
    g.fillStyle = '#222';
    g.font = SANS();
    g.fillText('Terminal   File   Edit   View   Window', 14, 17);
    g.fillText(time, width - 60, 17);
    win(g, Math.round(width * 0.12), Math.round(height * 0.14), Math.round(width * 0.62), Math.round(height * 0.6), `${account} — zsh — ${asset}`,
      [`${account}@${asset} ~ % sw_vers`, 'ProductName:    macOS', 'ProductVersion: 15.1', '', `${account}@${asset} ~ % uptime`,
        ` ${time}  up 12 days,  3:41, 2 users, load averages: 1.21 1.34 1.29`, '', `${account}@${asset} ~ % ▌`],
      '#1e1e1e', '#d8d8d8');
  } else {
    g.fillStyle = '#1f4e64';
    g.fillRect(0, 0, width, height);
    // The taskbar.
    g.fillStyle = '#101418';
    g.fillRect(0, height - 40, width, 40);
    g.fillStyle = '#c8ccd0';
    g.font = SANS();
    g.fillText(time, width - 64, height - 15);
    g.fillStyle = '#3d7ea6';
    g.fillRect(10, height - 32, 24, 24);
    g.fillStyle = '#2c3a44';
    g.fillRect(46, height - 32, 150, 24);
    g.fillStyle = '#c8ccd0';
    g.fillText('PowerShell', 58, height - 15);
    // Icons on the desktop.
    for (const [i, name] of ['This PC', 'Recycle Bin', 'Logs'].entries()) {
      g.fillStyle = 'rgb(255 255 255 / 18%)';
      g.fillRect(24, 24 + i * 86, 44, 40);
      g.fillStyle = '#e8eef2';
      g.fillText(name, 16, 82 + i * 86);
    }
    win(g, Math.round(width * 0.14), Math.round(height * 0.1), Math.round(width * 0.66), Math.round(height * 0.62), 'Administrator: Windows PowerShell',
      [`PS C:\\Users\\${account}> hostname`, asset.toUpperCase(), '',
        `PS C:\\Users\\${account}> Get-Service W3SVC, WinRM | Format-Table -Auto`, '',
        'Status  Name  DisplayName', '------  ----  -----------', 'Running W3SVC World Wide Web Publishing Service', 'Running WinRM Windows Remote Management (WS-Management)',
        '', `PS C:\\Users\\${account}> ▌`],
      '#012456', '#eeedf0');
  }
  return c.toDataURL('image/png').split(',')[1] ?? '';
}

/**
 * The instructions that draw the desktop: the size of the default layer,
 * the picture as a PNG stream in pieces, the end of the frame.
 */
export function desktopFrame(mode: string, asset: string, account: string, width: number, height: number): string[] {
  const w = Math.max(320, Math.min(1920, Math.floor(width)));
  const h = Math.max(240, Math.min(1200, Math.floor(height)));
  const png = draw(mode, asset, account, w, h);
  const out = [instruction('size', 0, w, h), instruction('img', 1, 14, 0, 'image/png', 0, 0)];
  for (let i = 0; i < png.length; i += 8192) out.push(instruction('blob', 1, png.slice(i, i + 8192)));
  out.push(instruction('end', 1), instruction('sync', Date.now()));
  return out;
}
