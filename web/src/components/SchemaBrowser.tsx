// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  MAX_OBJECTS,
  PAGE_ROWS,
  columns as readColumns,
  columnsSQL,
  countSQL,
  currentDatabaseSQL,
  databasesSQL,
  hasDatabases,
  indexes as readIndexes,
  indexesSQL,
  names,
  objects as readObjects,
  objectsSQL,
  pageSQL,
  schemasSQL,
  starterSQL,
  type Column,
  type DBObject,
  type Engine,
  type Index,
  type Sort,
} from '../lib/catalog';
import { downloadFile } from '../lib/download';
import { useDateFormat, useT } from '../lib/i18n';
import type { Answer, ExportAnswer } from '../lib/useWorkbench';
import type { ExportRequest, Result } from '../lib/workbench';
import { CopyButton } from './ui';
import { asTSV } from '../lib/workbench';

type Run = (sql: string) => { id: number; answer: Promise<Answer> };
type Export = (req: ExportRequest) => { id: number; answer: Promise<ExportAnswer> };
type Objects = { schema: string; table: string }[];

/** What an export is doing (ADR-0093). */
type ExportState =
  | { kind: 'running'; what: string; id: number }
  | { kind: 'done'; name: string; bytes: number; sha256: string }
  | { kind: 'failed'; message: string };


/** A query's state in the browser. */
type Load<T> = { kind: 'loading' } | { kind: 'done'; value: T; truncated?: boolean } | { kind: 'failed'; message: string };

const failed = (a: Answer & { kind: 'failed' }, fallback: string): string => a.message || a.code || fallback;

/** Runs sql and reads its first result with read; truncated says the gateway cut it. */
async function ask<T>(run: Run, sql: string, read: (r: Result | undefined) => T): Promise<Load<T>> {
  const a = await run(sql).answer;
  if (a.kind === 'failed') return { kind: 'failed', message: failed(a, 'error') };
  const r = a.results[0];
  return { kind: 'done', value: read(r), truncated: r?.truncated === true };
}

/** The table chosen in the tree. */
export interface Chosen {
  schema: string;
  name: string;
  kind: DBObject['kind'];
}

/**
 * The tree of the graphical mode: databases (PostgreSQL, SQL Server),
 * schemas, then their tables and views, loaded when opened and filtered
 * by name.
 */
function Tree({
  engine,
  run,
  chosen,
  onChoose,
  onSwitch,
  onCurrent,
  onExportSchema,
  onExportDatabase,
}: {
  engine: Engine;
  run: Run;
  chosen: Chosen | null;
  onChoose: (c: Chosen) => void;
  onSwitch: (db: string) => void;
  onCurrent: (db: string) => void;
  /** Absent: no export. */
  onExportSchema?: ((schema: string) => void) | undefined;
  onExportDatabase?: ((schemas: string[]) => void) | undefined;
}) {
  const t = useT();
  const [filter, setFilter] = useState('');
  const [schemas, setSchemas] = useState<Load<string[]>>({ kind: 'loading' });
  const [open, setOpen] = useState<Record<string, Load<DBObject[]> | undefined>>({});
  const [current, setCurrent] = useState('');
  const [databases, setDatabases] = useState<Load<string[]> | null>(null);

  useEffect(() => {
    let live = true;
    void ask(run, schemasSQL(engine), names).then((l) => {
      if (live) setSchemas(l);
    });
    const cur = currentDatabaseSQL(engine);
    if (cur) {
      void ask(run, cur, (r) => names(r)[0] ?? '').then((l) => {
        if (live && l.kind === 'done') {
          setCurrent(l.value);
          onCurrent(l.value);
        }
      });
    }
    return () => {
      live = false;
    };
  }, [engine, run, onCurrent]);

  const toggle = (schema: string) => {
    if (open[schema]) {
      setOpen((o) => ({ ...o, [schema]: undefined }));
      return;
    }
    setOpen((o) => ({ ...o, [schema]: { kind: 'loading' } }));
    void ask(run, objectsSQL(engine, schema), readObjects).then((l) => {
      setOpen((o) => (o[schema] ? { ...o, [schema]: l } : o));
    });
  };
  const listDatabases = () => {
    const sql = databasesSQL(engine);
    if (!sql) return;
    setDatabases({ kind: 'loading' });
    void ask(run, sql, names).then(setDatabases);
  };
  const f = filter.trim().toLowerCase();
  const match = (s: string) => f === '' || s.toLowerCase().includes(f);

  return (
    <nav className="wb-tree" aria-label={t('wbg.tree')}>
      <input
        className="box"
        type="search"
        value={filter}
        placeholder={t('wbg.filter')}
        aria-label={t('wbg.filter')}
        onChange={(e) => { setFilter(e.target.value); }}
      />
      {hasDatabases(engine) && (
        <div className="wb-dbs">
          <span className="d">{t('wb.database')}</span> <b>{current || '…'}</b>{' '}
          {databases === null ? (
            <button type="button" className="btn" onClick={listDatabases}>
              {t('wbg.otherDatabases')}
            </button>
          ) : databases.kind === 'loading' ? (
            <span className="f">{t('common.loading')}</span>
          ) : databases.kind === 'failed' ? (
            <span className="bad">{databases.message}</span>
          ) : (
            <ul aria-label={t('wbg.databases')}>
              {databases.value.filter(match).map((d) => (
                <li key={d}>
                  <button type="button" className="wb-node" aria-current={d === current ? 'true' : undefined} onClick={() => { if (d !== current) onSwitch(d); }}>
                    {d}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      {schemas.kind === 'loading' && <p className="f">{t('common.loading')}</p>}
      {schemas.kind === 'failed' && <p className="bad wb-error">{schemas.message}</p>}
      {schemas.kind === 'done' && onExportDatabase && schemas.value.length > 0 && schemas.truncated !== true && (
        <button type="button" className="btn wb-export-all" onClick={() => { onExportDatabase(schemas.value); }}>
          {t('wbg.exportDatabase')}
        </button>
      )}
      {schemas.kind === 'done' && (
        <ul className="wb-schemas" aria-label={t('wbg.schemas')}>
          {schemas.value.length === 0 && <li className="f">{t('wbg.noSchemas')}</li>}
          {schemas.value.map((s) => {
            const objs = open[s];
            const shown = objs?.kind === 'done' ? objs.value.slice(0, MAX_OBJECTS).filter((o) => match(o.name)) : [];
            if (f !== '' && !match(s) && shown.length === 0) return null;
            return (
              <li key={s}>
                <span className="wb-schema-row">
                  <button type="button" className="wb-node wb-schema" aria-expanded={objs !== undefined} onClick={() => { toggle(s); }}>
                    {objs ? '▾' : '▸'} {s}
                  </button>
                  {onExportSchema && (
                    <button type="button" className="wb-node wb-export" title={t('wbg.exportSchema', { schema: s })} aria-label={t('wbg.exportSchema', { schema: s })} onClick={() => { onExportSchema(s); }}>
                      ⤓
                    </button>
                  )}
                </span>
                {objs?.kind === 'loading' && <p className="f wb-sub">{t('common.loading')}</p>}
                {objs?.kind === 'failed' && <p className="bad wb-sub wb-error">{objs.message}</p>}
                {objs?.kind === 'done' && (
                  <ul className="wb-sub" aria-label={t('wbg.objectsOf', { schema: s })}>
                    {objs.value.length === 0 && <li className="f">{t('wbg.noObjects')}</li>}
                    {shown.map((o) => (
                      <li key={o.name}>
                        <button
                          type="button"
                          className="wb-node"
                          aria-current={chosen?.schema === s && chosen.name === o.name ? 'true' : undefined}
                          onClick={() => { onChoose({ schema: s, name: o.name, kind: o.kind }); }}
                        >
                          <span className="f">{o.kind === 'view' ? t('wbg.view') : t('wbg.table')}</span> {o.name}
                        </button>
                      </li>
                    ))}
                    {(objs.value.length > MAX_OBJECTS || objs.truncated === true) && <li className="f">{t('wbg.moreObjects', { n: MAX_OBJECTS })}</li>}
                  </ul>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </nav>
  );
}

/** A page of a table's rows, sortable by a column. */
function Rows({ engine, run, table }: { engine: Engine; run: Run; table: Chosen }) {
  const t = useT();
  const [offset, setOffset] = useState(0);
  const [sort, setSort] = useState<Sort | undefined>(undefined);
  const sql = pageSQL(engine, table.schema, table.name, offset, sort);
  // The page answered, by its query: another query is still loading.
  const [answered, setAnswered] = useState<{ sql: string; load: Load<Result | undefined> } | null>(null);
  const [count, setCount] = useState<Load<string> | null>(null);
  const page: Load<Result | undefined> = answered?.sql === sql ? answered.load : { kind: 'loading' };

  useEffect(() => {
    let live = true;
    void ask(run, sql, (r) => r).then((load) => {
      if (live) setAnswered({ sql, load });
    });
    return () => {
      live = false;
    };
  }, [run, sql]);

  const r = page.kind === 'done' ? page.value : undefined;
  const rows = r?.rows.length ?? 0;
  const by = (c: string) => {
    setOffset(0);
    setSort((s) => (s?.column === c ? (s.desc ? undefined : { column: c, desc: true }) : { column: c, desc: false }));
  };
  return (
    <div className="wb-rows">
      <div className="wb-result-head">
        <button type="button" className="btn" disabled={offset === 0 || page.kind === 'loading'} onClick={() => { setOffset(Math.max(0, offset - PAGE_ROWS)); }}>
          {t('wbg.previous')}
        </button>
        <button type="button" className="btn" disabled={rows < PAGE_ROWS || page.kind === 'loading'} onClick={() => { setOffset(offset + PAGE_ROWS); }}>
          {t('wbg.next')}
        </button>
        <span className="d" role="status">
          {page.kind === 'loading' ? t('common.loading') : rows === 0 ? t('wb.noRows') : t('wbg.range', { from: offset + 1, to: offset + rows })}
        </span>
        {count === null ? (
          <button
            type="button"
            className="btn"
            onClick={() => {
              setCount({ kind: 'loading' });
              void ask(run, countSQL(engine, table.schema, table.name), (x) => names(x)[0] ?? '?').then(setCount);
            }}
          >
            {t('wbg.count')}
          </button>
        ) : (
          <span className="d">
            {count.kind === 'loading' ? t('common.loading') : count.kind === 'failed' ? count.message : t('wbg.total', { n: count.value })}
          </span>
        )}
        <span className="r" />
        {r && r.columns.length > 0 && <CopyButton text={asTSV(r)} label={t('wbg.copyPage')} />}
      </div>
      {page.kind === 'failed' && <p className="bad wb-error pad">{page.message}</p>}
      {r && r.clipped && <p className="f pad">{t('wb.clipped')}</p>}
      {r && r.columns.length > 0 && (
        <div className="wb-grid">
          <table>
            <thead>
              <tr>
                <th className="num" aria-label={t('wb.rowNumber')}>#</th>
                {r.columns.map((c, i) => (
                  <th key={i} aria-sort={sort?.column === c ? (sort.desc ? 'descending' : 'ascending') : undefined}>
                    <button type="button" className="wb-sort" title={t('wbg.sortBy', { column: c })} onClick={() => { by(c); }}>
                      {c} {sort?.column === c ? (sort.desc ? '▼' : '▲') : ''}
                    </button>
                    {r.masked?.includes(i) && <span className="tag wb-masked">{t('wb.masked')}</span>}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {r.rows.map((row, i) => (
                <tr key={i}>
                  <td className="num f">{offset + i + 1}</td>
                  {row.map((v, j) => (
                    <td key={j} className={v === null ? 'wb-null' : undefined} title={v ?? undefined}>
                      {v ?? 'NULL'}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** A table's columns and indexes. */
function Structure({ engine, run, table }: { engine: Engine; run: Run; table: Chosen }) {
  const t = useT();
  const [cols, setCols] = useState<Load<Column[]>>({ kind: 'loading' });
  const [idx, setIdx] = useState<Load<Index[]>>({ kind: 'loading' });
  // Mounted once per table (its key).
  useEffect(() => {
    let live = true;
    void ask(run, columnsSQL(engine, table.schema, table.name), readColumns).then((l) => {
      if (live) setCols(l);
    });
    if (table.kind === 'table') {
      void ask(run, indexesSQL(engine, table.schema, table.name), readIndexes).then((l) => {
        if (live) setIdx(l);
      });
    }
    return () => {
      live = false;
    };
  }, [engine, run, table]);
  return (
    <div className="pad">
      <h3 className="sec">{t('wbg.columns')}</h3>
      {cols.kind === 'loading' && <p className="f">{t('common.loading')}</p>}
      {cols.kind === 'failed' && <p className="bad wb-error">{cols.message}</p>}
      {cols.kind === 'done' && (
        <table aria-label={t('wbg.columns')}>
          <thead>
            <tr>
              <th>{t('wbg.column')}</th>
              <th>{t('wbg.type')}</th>
              <th>{t('wbg.nullable')}</th>
              <th>{t('wbg.default')}</th>
            </tr>
          </thead>
          <tbody>
            {cols.value.map((c) => (
              <tr key={c.name}>
                <td>
                  <code>{c.name}</code>
                </td>
                <td>{c.type}</td>
                <td>{c.nullable ? t('wbg.yes') : t('wbg.no')}</td>
                <td>{c.default === null ? <span className="f">—</span> : <code>{c.default}</code>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {table.kind === 'table' && (
        <>
          <h3 className="sec">{t('wbg.indexes')}</h3>
          {idx.kind === 'loading' && <p className="f">{t('common.loading')}</p>}
          {idx.kind === 'failed' && <p className="bad wb-error">{idx.message}</p>}
          {idx.kind === 'done' && idx.value.length === 0 && <p className="f">{t('wbg.noIndexes')}</p>}
          {idx.kind === 'done' && idx.value.length > 0 && (
            <table aria-label={t('wbg.indexes')}>
              <tbody>
                {idx.value.map((i) => (
                  <tr key={i.name}>
                    <td>
                      <code>{i.name}</code>
                    </td>
                    <td>{i.unique ? t('wbg.unique') : ''}</td>
                    <td>
                      <code>{i.definition}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </div>
  );
}

/**
 * The tables of schema; a schema of more than MAX_OBJECTS objects fails
 * with tooMany, so that an export never misses tables silently.
 */
async function tablesOf(engine: Engine, run: Run, schema: string, tooMany: string): Promise<Load<Objects>> {
  const l = await ask(run, objectsSQL(engine, schema), readObjects);
  if (l.kind !== 'done') return l;
  if (l.truncated === true || l.value.length > MAX_OBJECTS) return { kind: 'failed', message: tooMany };
  return { kind: 'done', value: l.value.filter((o) => o.kind === 'table').map((o) => ({ schema, table: o.name })) };
}

/**
 * The graphical mode of the workbench: the database's tree, and the chosen
 * table's rows and structure. Its queries go through the same session as
 * the editor's. With exportTables, a table, a schema or the whole database
 * downloads as SQL or CSV, when the access includes exports (ADR-0093).
 */
export function SchemaBrowser({
  engine,
  run,
  exportTables,
  cancel,
  onEdit,
  onSwitch,
}: {
  engine: Engine;
  run: Run;
  exportTables?: Export | undefined;
  /** Cancels a running export. */
  cancel?: ((id: number) => void) | undefined;
  onEdit: (sql: string) => void;
  onSwitch: (db: string) => void;
}) {
  const t = useT();
  const fmt = useDateFormat();
  const [chosen, setChosen] = useState<Chosen | null>(null);
  const [tab, setTab] = useState<'rows' | 'structure'>('rows');
  const [format, setFormat] = useState<ExportRequest['format']>('sql');
  const [exp, setExp] = useState<ExportState | null>(null);
  const [database, setDatabase] = useState('');
  // A stable run, so the tree and the table load once per choice.
  const stableRun = useCallback<Run>((sql) => run(sql), [run]);
  const title = useMemo(() => (chosen ? `${chosen.schema}.${chosen.name}` : ''), [chosen]);
  const exporting = exp?.kind === 'running';
  const canExport = exportTables !== undefined && engine !== 'oracle';

  const start = async (what: string, list: () => Promise<Load<Objects>>) => {
    if (!exportTables || exporting) return;
    setExp({ kind: 'running', what, id: 0 });
    const l = await list();
    if (l.kind === 'failed') {
      setExp({ kind: 'failed', message: l.message });
      return;
    }
    if (l.kind !== 'done' || l.value.length === 0) {
      setExp({ kind: 'failed', message: t('wbg.exportNone') });
      return;
    }
    if (l.value.length > MAX_OBJECTS) {
      setExp({ kind: 'failed', message: tooMany });
      return;
    }
    const { id, answer } = exportTables({ format, objects: l.value, ...(database ? { database } : {}) });
    setExp({ kind: 'running', what, id });
    const a = await answer;
    if (a.kind === 'failed') {
      const message =
        a.code === 'EXPORT_DENIED' ? t('wbg.exportDenied') : a.code === 'EXPORT_TOO_LARGE' ? t('wbg.exportTooLarge') : a.message || a.code;
      setExp({ kind: 'failed', message });
      return;
    }
    downloadFile(a.file, a.name);
    setExp({ kind: 'done', name: a.name, bytes: a.bytes, sha256: a.sha256 });
  };
  const tooMany = t('wbg.exportTooMany', { n: MAX_OBJECTS });
  const exportSchema = (schema: string) => {
    void start(schema, () => tablesOf(engine, stableRun, schema, tooMany));
  };
  const exportDatabase = (schemas: string[]) => {
    void start(database || t('wbg.wholeDatabase'), async () => {
      const all: Objects = [];
      for (const schema of schemas) {
        const l = await tablesOf(engine, stableRun, schema, tooMany);
        if (l.kind !== 'done') return l;
        all.push(...l.value);
        if (all.length > MAX_OBJECTS) break;
      }
      return { kind: 'done', value: all };
    });
  };
  const exportTable = (c: Chosen) => {
    void start(`${c.schema}.${c.name}`, () => Promise.resolve({ kind: 'done', value: [{ schema: c.schema, table: c.name }] }));
  };

  return (
    <div className="wb-gui">
      <div className="wb-side">
        {canExport && (
          <div className="wb-export-bar">
            <span className="d" id="wbg-format">
              {t('wbg.exportFormat')}
            </span>
            <span className="tabs" role="radiogroup" aria-labelledby="wbg-format">
              {(['sql', 'csv'] as const).map((f) => (
                <button key={f} type="button" role="radio" aria-checked={format === f} className={format === f ? 'btn pri' : 'btn'} onClick={() => { setFormat(f); }}>
                  {f.toUpperCase()}
                </button>
              ))}
            </span>
          </div>
        )}
        <Tree
          engine={engine}
          run={stableRun}
          chosen={chosen}
          onChoose={(c) => { setChosen(c); setTab('rows'); }}
          onSwitch={onSwitch}
          onCurrent={setDatabase}
          onExportSchema={canExport ? exportSchema : undefined}
          onExportDatabase={canExport ? exportDatabase : undefined}
        />
      </div>
      <section className="wb-table" aria-label={title || t('wbg.noTable')}>
        {exp && (
          <p className={exp.kind === 'failed' ? 'bad wb-error pad' : 'f pad'} role="status">
            {exp.kind === 'running' && (
              <>
                {t('wbg.exporting', { what: exp.what })}{' '}
                {exp.id > 0 && cancel && (
                  <button type="button" className="btn" onClick={() => { cancel(exp.id); }}>
                    {t('wbg.cancelExport')}
                  </button>
                )}
              </>
            )}
            {exp.kind === 'done' && t('wbg.exported', { name: exp.name, size: fmt.size(exp.bytes), sha: exp.sha256.slice(0, 16) })}
            {exp.kind === 'failed' && exp.message}
          </p>
        )}
        {!chosen ? (
          <p className="f pad">{t('wbg.chooseTable')}</p>
        ) : (
          <>
            <div className="wb-result-head">
              <b>{title}</b>
              <span className="f">{chosen.kind === 'view' ? t('wbg.view') : t('wbg.table')}</span>
              <span className="tabs" role="tablist">
                <button type="button" role="tab" aria-selected={tab === 'rows'} className={tab === 'rows' ? 'btn pri' : 'btn'} onClick={() => { setTab('rows'); }}>
                  {t('wbg.rows')}
                </button>
                <button type="button" role="tab" aria-selected={tab === 'structure'} className={tab === 'structure' ? 'btn pri' : 'btn'} onClick={() => { setTab('structure'); }}>
                  {t('wbg.structure')}
                </button>
              </span>
              <span className="r" />
              {canExport && chosen.kind === 'table' && (
                <button type="button" className="btn" disabled={exporting} onClick={() => { exportTable(chosen); }}>
                  {t('wbg.exportTable')}
                </button>
              )}
              <button type="button" className="btn" onClick={() => { onEdit(starterSQL(engine, chosen.schema, chosen.name)); }}>
                {t('wbg.toEditor')}
              </button>
            </div>
            {tab === 'rows' ? (
              <Rows key={title} engine={engine} run={stableRun} table={chosen} />
            ) : (
              <Structure key={title} engine={engine} run={stableRun} table={chosen} />
            )}
          </>
        )}
      </section>
    </div>
  );
}
