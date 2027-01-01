// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// A tiny simulated database for the demo's SQL workbench: the catalog
// queries of the schema browser (lib/catalog.ts) and plain SELECTs on a few
// fictitious tables. Anything else gets a plausible answer or an error.

export interface Result {
  columns: string[];
  rows: (string | null)[][];
  row_count: number;
  tag?: string;
  /** The columns the masking policies of the demo cover. */
  masked?: number[];
}

interface Table {
  columns: [name: string, type: string, nullable?: boolean, def?: string][];
  rows: (string | null)[][];
}

const customers = ['Atelier Brun', 'Boulangerie Favre', 'Garage du Lac', 'Clinique Vétérinaire Sud', 'Imprimerie Rossi', 'Menuiserie Dubois', 'Optique Lambert', 'Cave Perret'];
const cities = ['Fribourg', 'Lausanne', 'Genève', 'Neuchâtel', 'Sion', 'Bern', 'Bulle', 'Morges'];

const TABLES: Record<string, Record<string, Table>> = {
  public: {
    customers: {
      columns: [['id', 'integer', false, "nextval('customers_id_seq')"], ['name', 'text', false], ['city', 'text'], ['email', 'text'], ['created_at', 'timestamp with time zone', false, 'now()']],
      rows: customers.map((c, i) => [String(i + 1), c, cities[i] ?? null, `contact${String(i + 1)}@example.invalid`, `2026-0${String(1 + (i % 9))}-1${String(i % 9)} 09:3${String(i)}:00+01`]),
    },
    orders: {
      columns: [['id', 'integer', false, "nextval('orders_id_seq')"], ['customer_id', 'integer', false], ['status', 'text', false, "'new'"], ['total_chf', 'numeric(10,2)', false], ['placed_at', 'timestamp with time zone', false, 'now()']],
      rows: Array.from({ length: 24 }, (_, i) => [String(4160 + i), String(1 + ((i * 3) % 8)), ['shipped', 'paid', 'new', 'shipped', 'cancelled'][i % 5] ?? 'new', (49.9 + ((i * 37.35) % 900)).toFixed(2), `2026-11-${String(1 + (i % 26)).padStart(2, '0')} 1${String(i % 10)}:0${String(i % 6)}:00+01`]),
    },
    products: {
      columns: [['sku', 'text', false], ['label', 'text', false], ['stock', 'integer', false, '0'], ['price_chf', 'numeric(10,2)', false]],
      rows: [['PL-220', 'Pallet 120x80', '412', '18.50'], ['BX-040', 'Carton box 40L', '2310', '1.20'], ['TP-050', 'Packing tape 50m', '980', '3.90'], ['LB-A6', 'Labels A6 (500)', '144', '24.00']],
    },
  },
  reporting: {
    daily_sales: {
      columns: [['day', 'date', false], ['orders', 'integer', false], ['revenue_chf', 'numeric(12,2)', false]],
      rows: Array.from({ length: 10 }, (_, i) => [`2026-11-${String(17 + i)}`, String(30 + ((i * 7) % 19)), (5200 + ((i * 731) % 3100)).toFixed(2)]),
    },
  },
};

const DATABASES = ['orders', 'postgres'];

function result(columns: string[], rows: (string | null)[][]): Result {
  // The "email-addresses" policy of the demo, as the gateway applies it.
  const masked = columns.flatMap((c, i) => (/^(.*_)?email$/i.test(c) ? [i] : []));
  const shown = masked.length === 0 ? rows : rows.map((r) => r.map((v, i) => (v && masked.includes(i) ? v.replace(/^(.)[^@]*/, '$1***') : v)));
  return { columns, rows: shown, row_count: rows.length, tag: `SELECT ${String(rows.length)}`, ...(masked.length > 0 && { masked }) };
}

/** The value compared to a column in the WHERE clause (n.nspname = 'public'). */
function predicate(sql: string, ...columns: string[]): string | undefined {
  for (const c of columns) {
    const m = new RegExp(`${c.replace('.', '\\.')}\\s*=\\s*'((?:[^']|'')*)'`, 'i').exec(sql);
    if (m) return (m[1] ?? '').replace(/''/g, "'");
  }
  return undefined;
}

function target(sql: string): { schema: string; table: string } {
  return { schema: predicate(sql, 'n.nspname', 'table_schema') ?? 'public', table: predicate(sql, 'c.relname', 'table_name') ?? '' };
}

/** Answers one statement, or throws an Error with the database's message. */
export function runSQL(raw: string): Result {
  const sql = raw.trim().replace(/;\s*$/, '');
  const low = sql.toLowerCase();
  if (low.includes('pg_database')) return result(['datname'], DATABASES.map((d) => [d]));
  if (low.includes('pg_namespace') && !low.includes('pg_class')) return result(['nspname'], Object.keys(TABLES).map((s) => [s]));
  if (low.includes('pg_class') && low.includes('relkind') && !low.includes('pg_attribute') && !low.includes('pg_index')) {
    const { schema } = target(sql);
    return result(['relname', 'relkind'], Object.keys(TABLES[schema] ?? {}).map((t) => [t, 'table']));
  }
  if (low.includes('pg_attribute')) {
    const { schema, table } = target(sql);
    const t = TABLES[schema]?.[table];
    return result(['attname', 'format_type', 'nullable', 'default'], (t?.columns ?? []).map(([n, ty, nul = true, def]) => [n, ty, nul ? 'YES' : 'NO', def ?? null]));
  }
  if (low.includes('pg_index')) {
    const { schema, table } = target(sql);
    const t = TABLES[schema]?.[table];
    const pk = t?.columns[0]?.[0];
    return result(['relname', 'indexdef', 'unique'], pk ? [[`${table}_pkey`, `CREATE UNIQUE INDEX ${table}_pkey ON ${schema}.${table} USING btree (${pk})`, 'unique']] : []);
  }
  if (/^select\s+version\(\)/.test(low)) return result(['version'], [['PostgreSQL 16.4 (Debian 16.4-1.pgdg120+1) on x86_64-pc-linux-gnu']]);
  if (/^select\s+(current_user|user)\b/.test(low)) return result(['current_user'], [['app_ro']]);
  if (/^select\s+now\(\)/.test(low)) return result(['now'], [[new Date().toISOString()]]);
  if (/^select\s+1\b/.test(low)) return result(['?column?'], [['1']]);
  if (/^(insert|update|delete|drop|alter|truncate|create)\b/.test(low)) {
    throw new Error('ERROR: permission denied: the demo account app_ro is read-only (SQLSTATE 42501)');
  }
  const from = /^select\s+(.+?)\s+from\s+("?[\w]+"?\.)?"?(\w+)"?(.*)$/is.exec(sql);
  if (from) {
    const schema = (from[2] ?? 'public.').replace(/["."]/g, '') || 'public';
    const name = (from[3] ?? '').toLowerCase();
    const t = TABLES[schema]?.[name];
    if (!t) throw new Error(`ERROR: relation "${name}" does not exist (SQLSTATE 42P01)`);
    const rest = from[4] ?? '';
    const limit = /limit\s+(\d+)/i.exec(rest);
    const sel = (from[1] ?? '*').trim();
    if (/^count\(\*\)$/i.test(sel)) return result(['count'], [[String(t.rows.length)]]);
    const cols = sel === '*' ? t.columns.map((c) => c[0]) : sel.split(',').map((c) => c.trim().replace(/"/g, ''));
    const idx = cols.map((c) => t.columns.findIndex((x) => x[0] === c));
    const missing = cols.find((_, i) => idx[i] === -1);
    if (missing) throw new Error(`ERROR: column "${missing}" does not exist (SQLSTATE 42703)`);
    let rows = t.rows.map((r) => idx.map((i) => r[i] ?? null));
    const where = /where\s+(\w+)\s*=\s*'([^']*)'/i.exec(rest);
    if (where) {
      const wi = t.columns.findIndex((x) => x[0] === where[1]);
      rows = rows.filter((_, ri) => t.rows[ri]?.[wi] === where[2]);
    }
    if (limit) rows = rows.slice(0, Number(limit[1]));
    return result(cols, rows);
  }
  throw new Error('ERROR: the demo database only answers SELECT queries on customers, orders, products and reporting.daily_sales');
}
