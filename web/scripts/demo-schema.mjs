// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Builds src/demo/schema.gen.json from the OpenAPI contract: the success
// response schema of every operation, descriptions stripped. The demo's
// in-browser server uses it to answer any route it has no fixture for
// with a well-formed body (scripts/build-demo.sh).
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { load } from 'js-yaml';

const root = fileURLToPath(new URL('../../', import.meta.url));
const doc = load(readFileSync(root + 'api/openapi/bastionos.v1.yaml', 'utf8'));

const DROP = new Set(['description', 'title', 'summary', 'externalDocs', 'deprecated', 'readOnly', 'writeOnly', 'pattern', 'maxLength', 'minLength', 'maxItems', 'minItems', 'additionalProperties']);
function strip(v) {
  if (Array.isArray(v)) return v.map(strip);
  if (v && typeof v === 'object') {
    const o = {};
    for (const [k, x] of Object.entries(v)) {
      if (DROP.has(k) || k.startsWith('x-')) continue;
      o[k] = k === 'properties' ? Object.fromEntries(Object.entries(x).map(([p, s]) => [p, strip(s)])) : strip(x);
    }
    return o;
  }
  return v;
}

function resolveResponse(r) {
  while (r && r.$ref) r = doc.components.responses[r.$ref.split('/').pop()];
  return r;
}

const ops = [];
for (const [path, item] of Object.entries(doc.paths)) {
  for (const [method, op] of Object.entries(item)) {
    if (method === 'parameters') continue;
    const codes = Object.keys(op.responses ?? {}).filter((c) => /^2/.test(c)).sort();
    const code = codes[0];
    if (!code) continue;
    const resp = resolveResponse(op.responses[code]);
    const content = resp?.content ?? {};
    const json = content['application/json'] ?? content['application/problem+json'];
    ops.push([method.toUpperCase(), path, Number(code), json?.schema ? strip(json.schema) : null]);
  }
}
const schemas = strip(doc.components.schemas);
writeFileSync(fileURLToPath(new URL('../src/demo/schema.gen.json', import.meta.url)), JSON.stringify({ ops, schemas }));
console.log(`${ops.length} operations, ${Object.keys(schemas).length} schemas`);
