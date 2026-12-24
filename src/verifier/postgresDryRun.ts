import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { InvariantFinding, MigrationDryRunResult } from "../types.js";

function findPsqlBinary(): string | null {
  const candidates = [
    "psql",
    "/opt/homebrew/opt/postgresql@17/bin/psql",
    "/opt/homebrew/opt/postgresql@16/bin/psql",
    "/opt/homebrew/opt/postgresql@15/bin/psql",
    "/opt/homebrew/bin/psql",
    "/usr/local/bin/psql",
    "/usr/bin/psql",
  ];
  for (const bin of candidates) {
    const res = spawnSync(bin, ["--version"], { stdio: "pipe", timeout: 2500 });
    if (res.status === 0) return bin;
  }
  return null;
}

/**
 * Extracts only the UP section of a goose/dbmate migration (stripping `-- +goose Down` / `-- migrate:down`)
 * and reports whether `-- +goose NO TRANSACTION` is set.
 */
export function extractMigrationUpSql(rawSql: string): { upSql: string; noTransaction: boolean } {
  const noTransaction = /^--\s*\+goose\s+NO\s+TRANSACTION\b/im.test(rawSql);
  const lines = rawSql.split("\n");
  const out: string[] = [];
  let inDown = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (/^--\s*\+goose\s+Down\b/i.test(trimmed) || /^--\s*migrate:down\b/i.test(trimmed)) {
      inDown = true;
      continue;
    }
    if (/^--\s*\+goose\s+Up\b/i.test(trimmed) || /^--\s*migrate:up\b/i.test(trimmed)) {
      inDown = false;
      continue;
    }
    if (!inDown) out.push(line);
  }
  return { upSql: out.join("\n").trim(), noTransaction };
}

function readGitFileSafe(repoPath: string, ref: string, relPath: string): string | null {
  try {
    return execFileSync("git", ["-C", repoPath, "show", `${ref}:${relPath}`], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 10 * 1024 * 1024,
    });
  } catch {
    return null;
  }
}

function listGitMigrationFiles(repoPath: string, ref: string, dirRel: string): string[] {
  try {
    const prefix = dirRel === "." ? "" : `${dirRel}/`;
    const raw = execFileSync("git", ["-C", repoPath, "ls-tree", "-r", "--name-only", ref, ...(prefix ? [prefix] : [])], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    return raw
      .split("\n")
      .map((s) => s.trim())
      .filter((f) => f.endsWith(".sql"))
      .sort();
  } catch {
    return [];
  }
}

function runPsql(
  psqlBin: string,
  pgUrl: string,
  sql: string,
  opts: { singleTransaction?: boolean; tuplesOnly?: boolean } = {}
): { ok: boolean; stdout: string; stderr: string } {
  const args = [pgUrl, "-v", "ON_ERROR_STOP=1", "-X"];
  if (opts.singleTransaction) args.push("--single-transaction");
  if (opts.tuplesOnly) args.push("-t", "-A");

  const res = spawnSync(psqlBin, args, {
    input: sql,
    encoding: "utf8",
    timeout: 15_000,
    env: { ...process.env, PGCONNECT_TIMEOUT: "5" },
  });
  return {
    ok: res.status === 0,
    stdout: (res.stdout ?? "").trim(),
    stderr: (res.stderr ?? "").trim(),
  };
}

function syntheticValueForPgType(dataType: string, udtName: string): string {
  const dt = dataType.toLowerCase();
  const udt = udtName.toLowerCase();
  if (udt === "uuid" || dt === "uuid") return "'00000000-0000-4000-8000-000000000001'";
  if (dt.includes("bool")) return "true";
  if (dt.includes("int") || dt === "numeric" || dt === "double precision" || dt === "real") return "1";
  if (dt.includes("json")) return "'{}'::jsonb";
  if (dt.includes("timestamp")) return "NOW()";
  if (dt === "date") return "CURRENT_DATE";
  if (dt === "bytea") return "'\\x00'::bytea";
  return "'pg_dryrun_seed'";
}

function quoteIdent(ident: string): string {
  return `"${ident.replace(/"/g, '""')}"`;
}

/**
 * Real Disposable-Schema Postgres Migration Dry-Run.
 * Against a live Postgres database (`--pg-url` / `PROOFGATE_DRY_RUN_DB_URL`):
 *  1. Creates an isolated disposable schema (`pg_dryrun_<ts>_<rand>`)
 *  2. Applies all base-ref `.sql` migrations in that directory
 *  3. Seeds synthetic rows into every base table (exposing NOT NULL / constraint crashes on populated tables!)
 *  4. Applies the HEAD migration with `SET lock_timeout = '2s'` (in a tx unless `-- +goose NO TRANSACTION`)
 *  5. Executes backward-compatibility `SELECT` checks for every base-schema column (catches dropped/renamed columns that break rolling deploys)
 *  6. ALWAYS drops the disposable schema with `DROP SCHEMA ... CASCADE` in `finally`
 */
export function runPostgresMigrationDryRun(opts: {
  repoPath: string;
  baseRef: string;
  headRef: string;
  changedSqlFiles: string[];
  pgUrl?: string;
}): { results: MigrationDryRunResult[]; findings: InvariantFinding[] } {
  const pgUrl = (opts.pgUrl || process.env.PROOFGATE_DRY_RUN_DB_URL || "").trim();
  if (!pgUrl || opts.changedSqlFiles.length === 0) {
    return { results: [], findings: [] };
  }

  const psqlBin = findPsqlBinary();
  if (!psqlBin) {
    return {
      results: [],
      findings: [
        {
          id: "migration:psql-missing",
          severity: "warning",
          category: "migration",
          file: opts.changedSqlFiles[0],
          title: "Postgres Migration Dry-Run skipped: psql binary not found on PATH",
          detail: "Install PostgreSQL client tools (psql) to run live disposable-schema migration dry-runs.",
        },
      ],
    };
  }

  const results: MigrationDryRunResult[] = [];
  const findings: InvariantFinding[] = [];
  const isWorktree = opts.headRef.toUpperCase() === "WORKTREE";

  for (const sqlFile of opts.changedSqlFiles) {
    const started = Date.now();
    const rand = Math.random().toString(36).slice(2, 8);
    // Postgres reserves the `pg_` prefix for system schemas — always use `proofgate_dryrun_*`
    const schemaName = `proofgate_dryrun_${Date.now().toString(36)}_${rand}`;
    let baseApplied = false;
    let rowsSeeded = 0;
    let headApplied = false;
    let backwardCompatPassed = false;
    let backwardCompatStatus: "passed" | "failed" | "not_run" = "not_run";
    let errMsg: string | undefined;

    try {
      // 1. Create isolated disposable schema
      const createRes = runPsql(psqlBin, pgUrl, `CREATE SCHEMA ${quoteIdent(schemaName)};`);
      if (!createRes.ok) {
        throw new Error(`Could not create disposable schema: ${createRes.stderr.split("\n")[0]}`);
      }

      // 2. Apply prior base-ref migrations from the same directory in sorted order (strictly isolated search_path — NEVER fall back to public!)
      const dirRel = path.posix.dirname(sqlFile);
      const baseFiles = listGitMigrationFiles(opts.repoPath, opts.baseRef, dirRel);
      for (const bf of baseFiles) {
        if (bf > sqlFile) continue;
        const rawBase = readGitFileSafe(opts.repoPath, opts.baseRef, bf);
        if (!rawBase) continue;
        const { upSql } = extractMigrationUpSql(rawBase);
        if (!upSql) continue;
        if (/\bpublic\./i.test(upSql)) {
          throw new Error(`Refusing to execute base migration ${bf} referencing explicit public.* schema against shared database.`);
        }
        const res = runPsql(psqlBin, pgUrl, `SET search_path TO ${quoteIdent(schemaName)};\n${upSql}`);
        if (!res.ok) {
          throw new Error(`Base migration ${bf} failed to apply: ${res.stderr.split("\n")[0]}`);
        }
      }
      baseApplied = true;

      // 3. Introspect base tables & columns and seed 1 synthetic row per table (best-effort)
      const colQuery = `
        SELECT table_name, column_name, data_type, udt_name, is_nullable, column_default
        FROM information_schema.columns
        WHERE table_schema = '${schemaName}'
        ORDER BY table_name, ordinal_position;
      `;
      const colRes = runPsql(psqlBin, pgUrl, colQuery, { tuplesOnly: true });
      const baseColumnsByTable = new Map<string, Array<{ name: string; dataType: string; udtName: string; nullable: boolean; hasDefault: boolean }>>();

      if (colRes.ok && colRes.stdout) {
        for (const row of colRes.stdout.split("\n").filter(Boolean)) {
          const [tableName, colName, dataType, udtName, isNullable, colDefault] = row.split("|");
          if (!tableName || !colName) continue;
          const list = baseColumnsByTable.get(tableName) ?? [];
          list.push({
            name: colName,
            dataType: dataType || "text",
            udtName: udtName || "text",
            nullable: isNullable === "YES",
            hasDefault: Boolean(colDefault && colDefault.trim()),
          });
          baseColumnsByTable.set(tableName, list);
        }
      }

      // Seed synthetic rows into base tables (so NOT NULL without DEFAULT fails realistically!)
      for (const [tableName, cols] of baseColumnsByTable.entries()) {
        const requiredCols = cols.filter((c) => !c.hasDefault);
        const insertCols = requiredCols.length > 0 ? requiredCols : cols.slice(0, 1);
        const colNamesSql = insertCols.map((c) => quoteIdent(c.name)).join(", ");
        const valsSql = insertCols.map((c) => syntheticValueForPgType(c.dataType, c.udtName)).join(", ");
        const seedRes = runPsql(
          psqlBin,
          pgUrl,
          `SET search_path TO ${quoteIdent(schemaName)};\nINSERT INTO ${quoteIdent(tableName)} (${colNamesSql}) VALUES (${valsSql});`
        );
        if (seedRes.ok) rowsSeeded++;
      }

      // 4. Read HEAD migration SQL and execute against the populated disposable schema with lock_timeout='2s'
      const rawHead = isWorktree
        ? fs.readFileSync(path.join(opts.repoPath, sqlFile), "utf8")
        : readGitFileSafe(opts.repoPath, opts.headRef, sqlFile);
      if (!rawHead) {
        throw new Error(`Could not read head migration file ${sqlFile}`);
      }
      const { upSql, noTransaction } = extractMigrationUpSql(rawHead);
      if (upSql) {
        if (/\bpublic\./i.test(upSql)) {
          throw new Error(
            `Refusing to dry-run ${sqlFile}: explicit "public." schema qualifier could mutate the target database outside disposable schema ${schemaName}. Use unqualified table names or a dedicated throwaway DB.`
          );
        }
        const execSql = `SET search_path TO ${quoteIdent(schemaName)};\nSET lock_timeout = '2s';\n${upSql}`;
        const headRes = runPsql(psqlBin, pgUrl, execSql, { singleTransaction: !noTransaction });
        if (!headRes.ok) {
          throw new Error(headRes.stderr.split("\n").slice(0, 3).join(" | "));
        }
      }
      headApplied = true;

      // 5. Rolling-deploy backward-compatibility check: ensure every base table/column is still selectable
      const compatChecks: string[] = [];
      for (const [tableName, cols] of baseColumnsByTable.entries()) {
        const selCols = cols.map((c) => quoteIdent(c.name)).join(", ");
        compatChecks.push(`SELECT ${selCols} FROM ${quoteIdent(schemaName)}.${quoteIdent(tableName)} LIMIT 1;`);
      }
      if (compatChecks.length > 0) {
        const compatRes = runPsql(psqlBin, pgUrl, compatChecks.join("\n"));
        if (!compatRes.ok) {
          backwardCompatStatus = "failed";
          throw new Error(
            `Rolling-deploy backward-compatibility failed (old replicas would crash): ${compatRes.stderr.split("\n")[0]}`
          );
        }
      }
      backwardCompatPassed = true;
      backwardCompatStatus = "passed";
    } catch (err) {
      errMsg = err instanceof Error ? err.message : String(err);
      findings.push({
        id: `migration:dry-run-failed:${sqlFile}`,
        severity: "blocker",
        category: "migration",
        file: sqlFile,
        title: `Postgres Migration Dry-Run FAILED on populated disposable schema`,
        detail: errMsg,
        snippet: `schema=${schemaName} (seeded ${rowsSeeded} table(s), lock_timeout=2s)`,
      });
    } finally {
      // 6. ALWAYS clean up the disposable schema
      runPsql(psqlBin, pgUrl, `DROP SCHEMA IF EXISTS ${quoteIdent(schemaName)} CASCADE;`);
    }

    results.push({
      file: sqlFile,
      schemaName,
      baseApplied,
      rowsSeeded,
      headApplied,
      backwardCompatPassed,
      backwardCompatStatus,
      passed: !errMsg && headApplied && backwardCompatPassed,
      error: errMsg,
      durationMs: Date.now() - started,
    });
  }

  return { results, findings };
}
