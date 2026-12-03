// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// The workbench's graphical mode: what it asks a database's catalog, and
// how it reads a table. Every query here is ordinary SQL sent through the
// workbench's session, so the database gateway's command policies and its
// statement records apply to it like to a typed query (ADR-0073). Each one
// ends with a comment saying the console made it.

import type { Result } from './workbench';

/** The engines of the graphical mode, by the workbench's protocol. */
export type Engine = 'postgresql' | 'mysql' | 'sqlserver' | 'oracle';

export function isEngine(p: string): p is Engine {
  return p === 'postgresql' || p === 'mysql' || p === 'sqlserver' || p === 'oracle';
}

/** Ends each query of the graphical mode, so its records say who wrote it. */
export const BROWSE_MARK = ' /* BastionOS: browse */';

/** The most rows of a page of a table. */
export const PAGE_ROWS = 100;
/**
 * The most objects of a schema listed: below the 1,000 rows the gateway
 * returns of a result, so that a longer list is seen as such.
 */
export const MAX_OBJECTS = 999;

/** A string literal of the engine, safe whatever its settings. */
export function literal(e: Engine, s: string): string {
  const q = s.replace(/'/g, "''");
  switch (e) {
    // E'' reads backslashes as escapes whatever standard_conforming_strings.
    case 'postgresql':
      return `E'${q.replace(/\\/g, '\\\\')}'`;
    // Doubled quotes hold in every sql_mode; doubled backslashes keep the
    // default one from reading an escape (with NO_BACKSLASH_ESCAPES, a
    // name holding a backslash is not found, nothing worse).
    case 'mysql':
      return `'${q.replace(/\\/g, '\\\\')}'`;
    case 'sqlserver':
      return `N'${q}'`;
    case 'oracle':
      return `'${q}'`;
  }
}

/** A quoted identifier of the engine. */
export function ident(e: Engine, s: string): string {
  switch (e) {
    case 'mysql':
      return '`' + s.replace(/`/g, '``') + '`';
    case 'sqlserver':
      return '[' + s.replace(/]/g, ']]') + ']';
    default:
      return '"' + s.replace(/"/g, '""') + '"';
  }
}

const mark = (sql: string) => sql + BROWSE_MARK;

/** Whether the engine has databases to switch to, beside schemas. */
export function hasDatabases(e: Engine): boolean {
  return e === 'postgresql' || e === 'sqlserver';
}

/** The databases of the server one can switch to: one column, the name. */
export function databasesSQL(e: Engine): string | null {
  switch (e) {
    case 'postgresql':
      return mark('SELECT datname FROM pg_catalog.pg_database WHERE datallowconn AND NOT datistemplate ORDER BY 1');
    case 'sqlserver':
      return mark('SELECT name FROM sys.databases WHERE state = 0 ORDER BY 1');
    default:
      return null;
  }
}

/** The database the session is in: one row, one column. */
export function currentDatabaseSQL(e: Engine): string | null {
  switch (e) {
    case 'postgresql':
      return mark('SELECT current_database()');
    case 'sqlserver':
      return mark('SELECT DB_NAME()');
    default:
      return null;
  }
}

/** The schemas, system ones left out: one column, the name. */
export function schemasSQL(e: Engine): string {
  switch (e) {
    case 'postgresql':
      return mark(
        "SELECT nspname FROM pg_catalog.pg_namespace WHERE nspname <> 'information_schema' AND nspname !~ '^pg_' ORDER BY 1",
      );
    case 'mysql':
      return mark(
        "SELECT schema_name FROM information_schema.schemata WHERE schema_name NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys') ORDER BY 1",
      );
    case 'sqlserver':
      return mark(
        "SELECT name FROM sys.schemas WHERE name NOT IN ('sys', 'INFORMATION_SCHEMA', 'guest') AND name NOT LIKE 'db[_]%' ORDER BY 1",
      );
    case 'oracle':
      return mark("SELECT username FROM all_users WHERE oracle_maintained = 'N' ORDER BY 1");
  }
}

/** The tables and views of a schema: the name, then 'table' or 'view'. */
export function objectsSQL(e: Engine, schema: string): string {
  const s = literal(e, schema);
  switch (e) {
    case 'postgresql':
      return mark(
        `SELECT c.relname, CASE WHEN c.relkind IN ('v', 'm') THEN 'view' ELSE 'table' END FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = ${s} AND c.relkind IN ('r', 'p', 'v', 'm', 'f') ORDER BY 1 LIMIT ${String(MAX_OBJECTS + 1)}`,
      );
    case 'mysql':
      return mark(
        `SELECT table_name, CASE WHEN table_type = 'VIEW' THEN 'view' ELSE 'table' END FROM information_schema.tables WHERE table_schema = ${s} ORDER BY 1 LIMIT ${String(MAX_OBJECTS + 1)}`,
      );
    case 'sqlserver':
      return mark(
        `SELECT TOP (${String(MAX_OBJECTS + 1)}) TABLE_NAME, CASE WHEN TABLE_TYPE = 'VIEW' THEN 'view' ELSE 'table' END FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = ${s} ORDER BY 1`,
      );
    case 'oracle':
      return mark(
        `SELECT object_name, LOWER(object_type) FROM all_objects WHERE owner = ${s} AND object_type IN ('TABLE', 'VIEW') ORDER BY 1 FETCH FIRST ${String(MAX_OBJECTS + 1)} ROWS ONLY`,
      );
  }
}

/** The columns of a table: name, type, nullable (YES or NO), default. */
export function columnsSQL(e: Engine, schema: string, table: string): string {
  const s = literal(e, schema);
  const t = literal(e, table);
  switch (e) {
    case 'postgresql':
      return mark(
        `SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), CASE WHEN a.attnotnull THEN 'NO' ELSE 'YES' END, pg_catalog.pg_get_expr(d.adbin, d.adrelid) FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum WHERE n.nspname = ${s} AND c.relname = ${t} AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`,
      );
    case 'mysql':
      return mark(
        `SELECT column_name, column_type, is_nullable, column_default FROM information_schema.columns WHERE table_schema = ${s} AND table_name = ${t} ORDER BY ordinal_position`,
      );
    case 'sqlserver':
      return mark(
        `SELECT COLUMN_NAME, DATA_TYPE + CASE WHEN DATA_TYPE IN ('decimal', 'numeric') THEN '(' + CAST(NUMERIC_PRECISION AS varchar(3)) + ',' + CAST(NUMERIC_SCALE AS varchar(3)) + ')' WHEN CHARACTER_MAXIMUM_LENGTH IS NULL THEN '' WHEN CHARACTER_MAXIMUM_LENGTH = -1 THEN '(max)' ELSE '(' + CAST(CHARACTER_MAXIMUM_LENGTH AS varchar(10)) + ')' END, IS_NULLABLE, COLUMN_DEFAULT FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = ${s} AND TABLE_NAME = ${t} ORDER BY ORDINAL_POSITION`,
      );
    case 'oracle':
      // data_default is a LONG, which is left out.
      return mark(
        `SELECT column_name, data_type || CASE WHEN data_type IN ('VARCHAR2', 'NVARCHAR2', 'CHAR', 'NCHAR', 'RAW') THEN '(' || char_length || ')' WHEN data_type = 'NUMBER' AND data_precision IS NOT NULL THEN '(' || data_precision || ',' || data_scale || ')' END, CASE nullable WHEN 'Y' THEN 'YES' ELSE 'NO' END, NULL FROM all_tab_columns WHERE owner = ${s} AND table_name = ${t} ORDER BY column_id`,
      );
  }
}

/** The indexes of a table: name, columns or definition, 'unique' or ''. */
export function indexesSQL(e: Engine, schema: string, table: string): string {
  const s = literal(e, schema);
  const t = literal(e, table);
  switch (e) {
    case 'postgresql':
      return mark(
        `SELECT i.relname, pg_catalog.pg_get_indexdef(x.indexrelid), CASE WHEN x.indisunique THEN 'unique' ELSE '' END FROM pg_catalog.pg_index x JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid JOIN pg_catalog.pg_class c ON c.oid = x.indrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = ${s} AND c.relname = ${t} ORDER BY 1`,
      );
    case 'mysql':
      return mark(
        `SELECT index_name, GROUP_CONCAT(column_name ORDER BY seq_in_index SEPARATOR ', '), CASE WHEN MIN(non_unique) = 0 THEN 'unique' ELSE '' END FROM information_schema.statistics WHERE table_schema = ${s} AND table_name = ${t} GROUP BY index_name ORDER BY 1`,
      );
    case 'sqlserver':
      return mark(
        `SELECT i.name, STRING_AGG(c.name, ', ') WITHIN GROUP (ORDER BY ic.key_ordinal), CASE WHEN i.is_unique = 1 THEN 'unique' ELSE '' END FROM sys.indexes i JOIN sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id WHERE i.object_id = OBJECT_ID(${literal(e, `${ident(e, schema)}.${ident(e, table)}`)}) AND i.name IS NOT NULL GROUP BY i.name, i.is_unique ORDER BY 1`,
      );
    case 'oracle':
      return mark(
        `SELECT i.index_name, LISTAGG(c.column_name, ', ') WITHIN GROUP (ORDER BY c.column_position), CASE i.uniqueness WHEN 'UNIQUE' THEN 'unique' ELSE '' END FROM all_indexes i JOIN all_ind_columns c ON c.index_owner = i.owner AND c.index_name = i.index_name WHERE i.table_owner = ${s} AND i.table_name = ${t} GROUP BY i.index_name, i.uniqueness ORDER BY 1`,
      );
  }
}

/** How a page of a table is sorted: by a column, or as the server likes. */
export interface Sort {
  column: string;
  desc: boolean;
}

/** One page of a table, PAGE_ROWS rows from offset. */
export function pageSQL(e: Engine, schema: string, table: string, offset: number, sort?: Sort): string {
  const from = `${ident(e, schema)}.${ident(e, table)}`;
  const off = String(Math.max(0, Math.floor(offset)));
  const n = String(PAGE_ROWS);
  const order = sort ? ` ORDER BY ${ident(e, sort.column)}${sort.desc ? ' DESC' : ''}` : '';
  switch (e) {
    case 'postgresql':
    case 'mysql':
      return mark(`SELECT * FROM ${from}${order} LIMIT ${n} OFFSET ${off}`);
    case 'sqlserver':
      return mark(`SELECT * FROM ${from}${order || ' ORDER BY (SELECT NULL)'} OFFSET ${off} ROWS FETCH NEXT ${n} ROWS ONLY`);
    case 'oracle':
      return mark(`SELECT * FROM ${from}${order} OFFSET ${off} ROWS FETCH NEXT ${n} ROWS ONLY`);
  }
}

/** The rows of a table, counted: one row, one column. */
export function countSQL(e: Engine, schema: string, table: string): string {
  return mark(`SELECT COUNT(*) FROM ${ident(e, schema)}.${ident(e, table)}`);
}

/** A typed query on a table, for the editor: what one would write first. */
export function starterSQL(e: Engine, schema: string, table: string): string {
  const from = `${ident(e, schema)}.${ident(e, table)}`;
  switch (e) {
    case 'sqlserver':
      return `SELECT TOP (100) * FROM ${from};`;
    case 'oracle':
      return `SELECT * FROM ${from} FETCH FIRST 100 ROWS ONLY`;
    default:
      return `SELECT * FROM ${from} LIMIT 100;`;
  }
}

/** The first column of a result, NULLs left out. */
export function names(r: Result | undefined): string[] {
  return (r?.rows ?? []).map((row) => row[0]).filter((v): v is string => v !== null && v !== undefined);
}

/** A table or a view of a schema. */
export interface DBObject {
  name: string;
  kind: 'table' | 'view';
}

export function objects(r: Result | undefined): DBObject[] {
  return (r?.rows ?? []).flatMap((row) => (row[0] ? [{ name: row[0], kind: row[1] === 'view' ? ('view' as const) : ('table' as const) }] : []));
}

/** A column of a table. */
export interface Column {
  name: string;
  type: string;
  nullable: boolean;
  default: string | null;
}

export function columns(r: Result | undefined): Column[] {
  return (r?.rows ?? []).flatMap((row) =>
    row[0] ? [{ name: row[0], type: row[1] ?? '', nullable: (row[2] ?? '').toUpperCase() === 'YES', default: row[3] ?? null }] : [],
  );
}

/** An index of a table. */
export interface Index {
  name: string;
  definition: string;
  unique: boolean;
}

export function indexes(r: Result | undefined): Index[] {
  return (r?.rows ?? []).flatMap((row) => (row[0] ? [{ name: row[0], definition: row[1] ?? '', unique: row[2] === 'unique' }] : []));
}
