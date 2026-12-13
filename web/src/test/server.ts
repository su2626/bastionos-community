// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { Schemas } from '../lib/http';

export interface Call {
  method: string;
  path: string;
  body: unknown;
  headers: Record<string, string>;
}

/** An answer; delay (ms) holds it back, to test answers arriving out of order. */
type Reply = { status: number; body?: unknown; delay?: number; raw?: string; type?: string };
type Handler = (call: Call) => Reply | undefined;

/**
 * Replaces fetch with a small in-memory control plane: handlers are tried
 * in order, the first answer wins, anything else is a 404 problem.
 */
export function fakeServer(handlers: Handler[]) {
  const calls: Call[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url, 'http://localhost');
    const call: Call = {
      method: init?.method ?? 'GET',
      path: url.pathname.replace(/^\/api\/v1/, '') + url.search,
      body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined,
      headers: (init?.headers ?? {}) as Record<string, string>,
    };
    calls.push(call);
    for (const h of handlers) {
      const res = h(call);
      if (res) {
        // raw: a body sent as is (non-JSON answers such as recordings).
        const response = new Response(res.raw ?? (res.body === undefined ? null : JSON.stringify(res.body)), {
          status: res.status,
          headers: { 'Content-Type': res.type ?? 'application/json' },
        });
        if (!res.delay) return Promise.resolve(response);
        return new Promise<Response>((resolve) => setTimeout(() => { resolve(response); }, res.delay));
      }
    }
    return Promise.resolve(
      new Response(JSON.stringify({ type: 'about:blank', title: 'Not found', status: 404, code: 'NOT_FOUND' }), { status: 404 }),
    );
  });
  return calls;
}

export const on =
  (method: string, path: string | RegExp, reply: (c: Call) => Reply): Handler =>
  (c) =>
    c.method === method && (typeof path === 'string' ? c.path === path : path.test(c.path)) ? reply(c) : undefined;

export const ORG: Schemas['Organization'] = {
  id: '0193a9b0-0000-7000-8000-00000000a001',
  slug: 'acme',
  display_name: 'Acme',
  is_system: false,
  status: 'active',
  session_watermark: true,
  guest_shares: 'control',
  created_at: '2026-11-17T10:00:00Z',
  updated_at: '2026-11-17T10:00:00Z',
};

export function sessionInfo(over: Partial<Schemas['SessionInfo']> = {}): Schemas['SessionInfo'] {
  return {
    user: {
      id: '0193a9b0-0000-7000-8000-000000000101',
      username: 'alice',
      display_name: 'Alice Martin',
      status: 'active',
      created_at: '2026-11-17T10:00:00Z',
      updated_at: '2026-11-17T10:00:00Z',
    },
    organizations: [ORG],
    csrf_token: 'csrf-token-for-tests',
    expires_at: '2026-11-17T22:00:00Z',
    idle_expires_at: '2026-11-17T11:00:00Z',
    preferences: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true },
    mfa_state: 'complete',
    ...over,
  };
}
