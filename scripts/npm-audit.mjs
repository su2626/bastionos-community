#!/usr/bin/env node
// Runs `npm audit` in the current directory and fails on any high or
// critical advisory that audit-exceptions.json does not accept, or whose
// acceptance has expired. Run from web/: node ../scripts/npm-audit.mjs
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

let raw;
try {
  raw = execFileSync('npm', ['audit', '--json'], { encoding: 'utf8', maxBuffer: 64 << 20 });
} catch (e) {
  raw = e.stdout; // npm audit exits non-zero when it finds anything
}
const report = JSON.parse(raw);
if (report.error) {
  console.error('npm audit failed:', report.error.summary ?? report.error);
  process.exit(2);
}
const { exceptions } = JSON.parse(readFileSync('audit-exceptions.json', 'utf8'));
const today = new Date().toISOString().slice(0, 10);
const accepted = new Map(exceptions.map((x) => [x.advisory, x]));

const found = new Map();
for (const [pkg, v] of Object.entries(report.vulnerabilities ?? {})) {
  for (const via of v.via) {
    if (typeof via !== 'object' || !['high', 'critical'].includes(via.severity)) continue;
    const id = String(via.url ?? via.source).split('/').pop();
    found.set(id, { pkg, severity: via.severity, title: via.title, url: via.url });
  }
}

let failed = false;
for (const [id, f] of found) {
  const x = accepted.get(id);
  if (!x || x.package !== f.pkg) {
    console.error(`FAIL ${f.severity} ${id} ${f.pkg}: ${f.title} ${f.url}`);
    failed = true;
  } else if (x.expires < today) {
    console.error(`FAIL ${id} ${f.pkg}: accepted until ${x.expires}, expired`);
    failed = true;
  } else {
    console.log(`accepted until ${x.expires}: ${f.severity} ${id} ${f.pkg}`);
  }
}
for (const id of accepted.keys()) {
  if (!found.has(id)) console.log(`note: exception ${id} is no longer needed; remove it`);
}
console.log(failed ? 'npm audit: refused' : `npm audit: ${String(found.size)} high or critical advisories, all accepted`);
process.exit(failed ? 1 : 0);
