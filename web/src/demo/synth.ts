// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Answers built from the OpenAPI contract (scripts/demo-schema.mjs): the
// demo's server falls back on them for every route without a fixture, so
// that any screen opens on a well-formed, empty answer instead of failing.

import contract from './schema.gen.json';

type Schema = Record<string, unknown>;
type Op = [method: string, path: string, status: number, schema: Schema | null];

const schemas = contract.schemas as Record<string, Schema>;
const ops = (contract.ops as unknown as Op[]).map(([method, path, status, schema]) => ({
  method,
  path,
  status,
  schema,
  re: new RegExp('^' + path.replace(/\{[^}]+\}/g, '[^/]+') + '$'),
}));

export interface Operation {
  method: string;
  path: string;
  status: number;
  schema: Schema | null;
}

/** The contract's operation for a request, or undefined when none matches. */
export function findOperation(method: string, path: string): Operation | undefined {
  return ops.find((o) => o.method === method && o.re.test(path));
}

function resolve(s: Schema): Schema {
  let cur = s;
  for (let i = 0; i < 20 && typeof cur.$ref === 'string'; i++) {
    const next = schemas[cur.$ref.split('/').pop() ?? ''];
    if (!next) break;
    cur = next;
  }
  return cur;
}

let seq = 0;
/** A stable-looking identifier, distinct on each call. */
export function uuid(): string {
  seq += 1;
  const n = (0x5e0000 + seq).toString(16).padStart(12, '0');
  return `00000000-de00-4000-8000-${n}`;
}

/** The smallest value a schema accepts: required fields only, empty lists. */
export function synth(schema: Schema | null | undefined, name = '', depth = 0): unknown {
  if (!schema || depth > 12) return undefined;
  const s = resolve(schema);
  if (Array.isArray(s.allOf)) {
    const parts = (s.allOf as Schema[]).map((p) => synth(p, name, depth + 1));
    return Object.assign({}, ...parts.filter((p) => typeof p === 'object' && p !== null));
  }
  for (const k of ['oneOf', 'anyOf'] as const) {
    const alts = s[k];
    if (Array.isArray(alts) && alts.length > 0) return synth(alts[0] as Schema, name, depth + 1);
  }
  if ('const' in s) return s.const;
  if (s.default !== undefined) return s.default;
  if (Array.isArray(s.enum) && s.enum.length > 0) return s.enum[0];
  const type = Array.isArray(s.type) ? (s.type as string[]).find((t) => t !== 'null') : s.type;
  switch (type) {
    case 'object': {
      const props = (s.properties ?? {}) as Record<string, Schema>;
      const required = (s.required ?? []) as string[];
      const out: Record<string, unknown> = {};
      for (const k of required) {
        const p = props[k];
        out[k] = p ? synth(p, k, depth + 1) : '';
      }
      return out;
    }
    case 'array':
      return [];
    case 'integer':
    case 'number':
      return typeof s.minimum === 'number' ? s.minimum : 0;
    case 'boolean':
      return false;
    case 'string': {
      if (s.format === 'uuid' || name === 'id' || name.endsWith('_id')) return uuid();
      if (s.format === 'date-time') return new Date().toISOString();
      if (s.format === 'date') return new Date().toISOString().slice(0, 10);
      if (Array.isArray(s.examples) && typeof s.examples[0] === 'string') return s.examples[0];
      if (typeof s.example === 'string') return s.example;
      return '';
    }
    default:
      if (s.properties) return synth({ ...s, type: 'object' }, name, depth + 1);
      return undefined;
  }
}
