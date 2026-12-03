// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { components } from './api-schema.gen';

/**
 * Response of GET /api/v1/system/health, generated from the OpenAPI
 * contract (api/openapi/bastionos.v1.yaml, scripts/generate-api.sh).
 */
export type SystemHealth = components['schemas']['SystemHealth'];

/** RFC 9457 problem details returned by every error response. */
export type Problem = components['schemas']['Problem'];

function isSystemHealth(v: unknown): v is SystemHealth {
  if (typeof v !== 'object' || v === null) return false;
  const o = v as Record<string, unknown>;
  return (
    typeof o.service === 'string' &&
    typeof o.version === 'string' &&
    (o.status === 'ready' || o.status === 'degraded' || o.status === 'not_ready' || o.status === 'draining') &&
    typeof o.checks === 'object' &&
    o.checks !== null
  );
}

/**
 * Fetches the control-plane health summary. A 503 still carries a valid
 * body describing which dependency is failing, so it is not treated as an
 * error. Any malformed body is rejected rather than rendered.
 */
export async function fetchSystemHealth(signal?: AbortSignal): Promise<SystemHealth> {
  const res = await fetch('/api/v1/system/health', {
    headers: { Accept: 'application/json' },
    credentials: 'same-origin',
    ...(signal ? { signal } : {}),
  });
  if (!res.ok && res.status !== 503) {
    throw new Error(`HTTP ${String(res.status)}`);
  }
  const body: unknown = await res.json();
  if (!isSystemHealth(body)) {
    throw new Error('unexpected response format');
  }
  return body;
}
