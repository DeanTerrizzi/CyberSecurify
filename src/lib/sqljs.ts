/**
 * SQLite in WebAssembly (sql.js) for the SQL-injection and log-hunting labs: real SQL, bundled with the
 * app, so the labs work offline and start instantly (no Python download needed).
 */
import type { Database, SqlJsStatic } from 'sql.js';
import initSqlJs from 'sql.js';
import wasmUrl from 'sql.js/dist/sql-wasm.wasm?url';

let engine: Promise<SqlJsStatic> | null = null;

export function sqlEngine(): Promise<SqlJsStatic> {
  engine ??= initSqlJs({ locateFile: () => wasmUrl });
  return engine;
}

export interface QueryResult {
  columns: string[];
  rows: (string | number | null)[][];
  error?: string;
}

export function runQuery(db: Database, sql: string, params: (string | number)[] = []): QueryResult {
  try {
    const stmt = db.prepare(sql);
    stmt.bind(params);
    const rows: (string | number | null)[][] = [];
    const columns = stmt.getColumnNames();
    let guard = 0;
    while (stmt.step() && guard++ < 2000) rows.push(stmt.get() as (string | number | null)[]);
    stmt.free();
    return { columns, rows };
  } catch (e) {
    return { columns: [], rows: [], error: (e as Error).message };
  }
}

/** Run possibly several statements (as a vulnerable app concatenating strings would). */
export function execAll(db: Database, sql: string): QueryResult {
  try {
    const res = db.exec(sql);
    const last = res[res.length - 1];
    return last ? { columns: last.columns, rows: last.values as (string | number | null)[][] } : { columns: [], rows: [] };
  } catch (e) {
    return { columns: [], rows: [], error: (e as Error).message };
  }
}

export type { Database };
