// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { components } from '../api-schema.gen';

export type Schemas = components['schemas'];
export type Problem = Schemas['Problem'];

/** An API error: the RFC 9457 problem returned by the control plane. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: string | undefined;
  /** The problem's `reason`, when it gives one (LICENSE_REFUSED). */
  readonly reason: string | undefined;
  /** With EDITION_REQUIRED, the first edition that opens the function. */
  readonly edition: string | undefined;
  /** With CONFIRMATION_REQUIRED, the confirmation the connection waits for (ADR-0138). */
  reviewId: string | undefined;

  constructor(status: number, code: string, title: string, detail?: string, reason?: string, edition?: string) {
    super(title);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.reason = reason;
    this.edition = edition;
    this.reviewId = undefined;
  }
}

/** How long a refusal for too many attempts lasts, as the server says it ("Retry in 4 minutes."). */
export function minutesLeft(e: unknown): number {
  const m = e instanceof ApiError ? /(\d+) minutes/.exec(e.detail ?? '') : null;
  return m ? Number(m[1]) : 1;
}

/** A connection waits for a reviewer (ADR-0138): the panel that follows it listens. */
export const CONFIRMATION_EVENT = 'bastionos:confirmation';

function announceConfirmation(org: string, review: string) {
  window.dispatchEvent(new CustomEvent(CONFIRMATION_EVENT, { detail: { org, review } }));
}

let csrfToken = '';

/** Sets the CSRF token sent on every state-changing request (ADR-0019). */
export function setCsrfToken(token: string) {
  csrfToken = token;
}

function isProblem(v: unknown): v is Problem {
  if (typeof v !== 'object' || v === null) return false;
  const o = v as Record<string, unknown>;
  return typeof o.code === 'string' && typeof o.title === 'string' && typeof o.status === 'number';
}

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

/**
 * Calls the control plane under /api/v1. The session is the HTTP-only
 * cookie; state-changing requests carry the CSRF token. Errors become
 * ApiError with the problem's stable code.
 */
export async function api<T>(method: Method, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken;
  const res = await fetch(`/api/v1${path}`, {
    method,
    headers,
    credentials: 'same-origin',
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    ...(signal ? { signal } : {}),
  });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let data: unknown = undefined;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      throw new ApiError(res.status, 'BAD_RESPONSE', 'Unexpected response');
    }
  }
  if (!res.ok) {
    if (isProblem(data)) {
      const reason = (data as { reason?: unknown }).reason;
      const err = new ApiError(res.status, data.code, data.title, data.detail, typeof reason === 'string' ? reason : undefined, data.edition);
      if (data.code === 'CONFIRMATION_REQUIRED' && typeof data.review_id === 'string') {
        err.reviewId = data.review_id;
        const org = /^\/orgs\/([0-9a-f-]{36})\//.exec(path)?.[1];
        if (org) announceConfirmation(org, data.review_id);
      }
      throw err;
    }
    throw new ApiError(res.status, 'HTTP_' + String(res.status), `HTTP ${String(res.status)}`);
  }
  return data as T;
}

/** Builds a query string from the defined, non-empty values. */
export function query(params: Record<string, string | number | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '') q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `?${s}` : '';
}

/**
 * Fetches every page of a cursor-paginated list, for screens that need the
 * whole list (selectors, node paths). Gives up after maxPages pages rather
 * than show a silently truncated list.
 */
// T names the item type for the caller, as with api<T>.
// eslint-disable-next-line @typescript-eslint/no-unnecessary-type-parameters
export async function fetchAll<T>(path: string, signal?: AbortSignal, maxPages = 100): Promise<{ items: T[] }> {
  const items: T[] = [];
  const sep = path.includes('?') ? '&' : '?';
  let next: string | undefined;
  for (let page = 0; page < maxPages; page++) {
    const res = await api<{ items: T[]; next_cursor?: string }>(
      'GET',
      next === undefined ? path : `${path}${sep}cursor=${encodeURIComponent(next)}`,
      undefined,
      signal,
    );
    items.push(...res.items);
    if (!res.next_cursor) return { items };
    next = res.next_cursor;
  }
  throw new ApiError(0, 'LIST_TOO_LONG', 'List too long to show');
}

/**
 * POSTs body and returns the file the control plane answers with, and the
 * name its Content-Disposition gives (fallback otherwise).
 */
export async function postForFile(path: string, body: unknown, fallback: string): Promise<{ file: Blob; name: string }> {
  const headers: Record<string, string> = { Accept: 'application/octet-stream, application/problem+json', 'Content-Type': 'application/json' };
  if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
  const res = await fetch(`/api/v1${path}`, { method: 'POST', headers, credentials: 'same-origin', body: JSON.stringify(body) });
  if (!res.ok) {
    const p = (await res.json().catch(() => undefined)) as unknown;
    if (isProblem(p)) throw new ApiError(res.status, p.code, p.title, p.detail);
    throw new ApiError(res.status, 'HTTP_' + String(res.status), `HTTP ${String(res.status)}`);
  }
  const name = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '')?.[1] ?? fallback;
  return { file: await res.blob(), name };
}
