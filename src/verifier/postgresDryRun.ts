import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { assertSafeGitRef } from "../graph/gitSafe.js";
import { redactSecrets } from "../graph/redact.js";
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

interface ScannedSql {
  /** SQL with comments removed and single/dollar-quoted string contents masked (double-quoted idents preserved). */
  codeOnly: string;
  /** SQL with comments removed and string literals preserved (for checking set_config('search_path', ...)). */
  withoutComments: string;
  /** Individual SQL statements split on top-level semicolons. */
  statements: string[];
  /** Whether any backslash meta-command character appeared outside string literals and comments. */
  hasOutsideBackslash: boolean;
}

function scanSql(sql: string): ScannedSql {
  const codeChars: string[] = [];
  const noCommentChars: string[] = [];
  const statements: string[] = [];
  let stmtStart = 0;
  let hasOutsideBackslash = false;

  let i = 0;
  const n = sql.length;
  let blockCommentDepth = 0;
  let inLineComment = false;
  let inSingleQuote = false;
  let singleQuoteEscape = false;
  let inDoubleQuote = false;
  let dollarTag: string | null = null;

  while (i < n) {
    const ch = sql[i];
    const next = i + 1 < n ? sql[i + 1] : "";

    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        codeChars.push("\n");
        noCommentChars.push("\n");
      }
      i++;
      continue;
    }

    if (blockCommentDepth > 0) {
      if (ch === "/" && next === "*") {
        blockCommentDepth++;
        i += 2;
        continue;
      }
      if (ch === "*" && next === "/") {
        blockCommentDepth--;
        if (blockCommentDepth === 0) {
          codeChars.push(" ");
          noCommentChars.push(" ");
        }
        i += 2;
        continue;
      }
      if (ch === "\n") {
        codeChars.push("\n");
        noCommentChars.push("\n");
      }
      i++;
      continue;
    }

    if (inSingleQuote) {
      noCommentChars.push(ch);
      if (singleQuoteEscape && ch === "\\" && i + 1 < n) {
        noCommentChars.push(next);
        i += 2;
        continue;
      }
      if (ch === "'" && next === "'") {
        noCommentChars.push(next);
        i += 2;
        continue;
      }
      if (ch === "'") {
        inSingleQuote = false;
        singleQuoteEscape = false;
        codeChars.push("'");
      }
      i++;
      continue;
    }

    if (inDoubleQuote) {
      codeChars.push(ch);
      noCommentChars.push(ch);
      if (ch === '"' && next === '"') {
        codeChars.push(next);
        noCommentChars.push(next);
        i += 2;
        continue;
      }
      if (ch === '"') {
        inDoubleQuote = false;
      }
      i++;
      continue;
    }

    if (dollarTag !== null) {
      if (sql.startsWith(dollarTag, i)) {
        noCommentChars.push(dollarTag);
        codeChars.push("''");
        i += dollarTag.length;
        dollarTag = null;
        continue;
      }
      noCommentChars.push(ch);
      i++;
      continue;
    }

    // Normal SQL state
    if (ch === "-" && next === "-") {
      inLineComment = true;
      codeChars.push(" ");
      noCommentChars.push(" ");
      i += 2;
      continue;
    }

    if (ch === "/" && next === "*") {
      blockCommentDepth = 1;
      i += 2;
      continue;
    }

    if ((ch === "E" || ch === "e") && next === "'") {
      const prev = i > 0 ? sql[i - 1] : " ";
      if (!/[A-Za-z0-9_$]/.test(prev)) {
        inSingleQuote = true;
        singleQuoteEscape = true;
        codeChars.push("'");
        noCommentChars.push(ch, "'");
        i += 2;
        continue;
      }
    }

    if (ch === "'") {
      inSingleQuote = true;
      singleQuoteEscape = false;
      codeChars.push("'");
      noCommentChars.push("'");
      i++;
      continue;
    }

    if (ch === '"') {
      inDoubleQuote = true;
      codeChars.push('"');
      noCommentChars.push('"');
      i++;
      continue;
    }

    if (ch === "$") {
      const tail = sql.slice(i);
      const tagMatch = tail.match(/^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (tagMatch) {
        dollarTag = tagMatch[0];
        noCommentChars.push(dollarTag);
        i += dollarTag.length;
        continue;
      }
    }

    if (ch === "\\") {
      hasOutsideBackslash = true;
    }

    if (ch === ";") {
      const rawStmt = sql.slice(stmtStart, i + 1).trim();
      if (rawStmt && rawStmt !== ";") {
        statements.push(rawStmt);
      }
      stmtStart = i + 1;
    }

    codeChars.push(ch);
    noCommentChars.push(ch);
    i++;
  }

  const trailing = sql.slice(stmtStart).trim();
  if (trailing) {
    statements.push(trailing);
  }

  return {
    codeOnly: codeChars.join(""),
    withoutComments: noCommentChars.join(""),
    statements,
    hasOutsideBackslash,
  };
}

/**
 * Strips leading SQL comments/whitespace to inspect the real first token of a statement.
 */
function stripLeadingSqlComments(stmt: string): string {
  let s = stmt.trimStart();
  while (true) {
    if (s.startsWith("--")) {
      const nl = s.indexOf("\n");
      s = nl === -1 ? "" : s.slice(nl + 1).trimStart();
      continue;
    }
    if (s.startsWith("/*")) {
      const end = s.indexOf("*/", 2);
      s = end === -1 ? "" : s.slice(end + 2).trimStart();
      continue;
    }
    break;
  }
  return s;
}

/**
 * Splits a SQL script into individual statements (respecting quotes, dollar-quotes, and comments).
 * Drops comment-only chunks.
 */
export function splitSqlStatements(sql: string): string[] {
  return scanSql(sql).statements.filter((stmt) => stripLeadingSqlComments(stmt).length > 0);
}

/**
 * Static safety gate executed before any migration SQL is sent to `psql -c`.
 * Blocks:
 *  - psql backslash meta-commands (`\!`, `\copy`, `\i`, `\ir`, `\o`, `\g`, etc.) outside string literals/comments
 *  - `COPY ... PROGRAM` (server-side OS command execution)
 *  - Explicit `public.` / `"public".` schema escapes (case-insensitive, allowing whitespace before `.`)
 *  - `SET [LOCAL|SESSION] search_path`, `RESET search_path/ALL`, `ALTER ROLE/USER/DATABASE/SYSTEM ... search_path`,
 *    and `set_config('search_path', ...)` schema isolation escapes
 */
export function validateDryRunSqlSafety(sql: string, contextLabel: string): void {
  const scanned = scanSql(sql);
  if (scanned.hasOutsideBackslash) {
    throw new Error(
      `Refusing to dry-run ${contextLabel}: psql backslash meta-commands (e.g. \\!, \\copy, \\i) are forbidden.`
    );
  }
  if (/\bCOPY\b[^;]*\bPROGRAM\b/i.test(scanned.codeOnly)) {
    throw new Error(
      `Refusing to dry-run ${contextLabel}: COPY ... PROGRAM is forbidden (OS command execution risk).`
    );
  }
  if (/\bpublic\s*\./i.test(scanned.codeOnly) || /"public"\s*\./i.test(scanned.codeOnly)) {
    throw new Error(
      `Refusing to dry-run ${contextLabel}: explicit "public." schema qualifier could mutate the target database outside the disposable schema. Use unqualified table names or a dedicated throwaway DB.`
    );
  }
  if (
    /\bSET\s+(?:LOCAL\s+|SESSION\s+)?search_path\b/i.test(scanned.codeOnly) ||
    /\bRESET\s+(?:search_path|ALL)\b/i.test(scanned.codeOnly) ||
    /\bALTER\s+(?:ROLE|USER|DATABASE|SYSTEM)\b[^;]*\bsearch_path\b/i.test(scanned.codeOnly) ||
    /\bset_config\s*\(\s*'search_path'/i.test(scanned.withoutComments)
  ) {
    throw new Error(
      `Refusing to dry-run ${contextLabel}: modifying search_path is forbidden during isolated disposable-schema dry-run.`
    );
  }
}

function readGitFileSafe(repoPath: string, ref: string, relPath: string): string | null {
  assertSafeGitRef(ref);
  try {
    return execFileSync("git", ["-C", repoPath, "show", `${ref}:${relPath}`, "--"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 10 * 1024 * 1024,
    });
  } catch {
    return null;
  }
}

function listGitMigrationFiles(repoPath: string, ref: string, dirRel: string): string[] {
  assertSafeGitRef(ref);
  try {
    const prefix = dirRel === "." ? "" : `${dirRel}/`;
    const raw = execFileSync(
      "git",
      ["-C", repoPath, "ls-tree", "-r", "--name-only", ref, "--", ...(prefix ? [prefix] : [])],
      {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      }
    );
    return raw
      .split("\n")
      .map((s) => s.trim())
      .filter((f) => f.endsWith(".sql"))
      .sort();
  } catch {
    return [];
  }
}

/**
 * Executes SQL statements via `psql -c <stmt>` (NEVER piping SQL to psql stdin).
 * Each `-c` statement is verified not to begin with a psql backslash meta-command so `psql`
 * sends it directly to PostgreSQL via `PQexec` without invoking `HandleSlashCmds`.
 */
function runPsql(
  psqlBin: string,
  pgUrl: string,
  sqlOrStatements: string | string[],
  opts: { singleTransaction?: boolean; tuplesOnly?: boolean } = {}
): { ok: boolean; stdout: string; stderr: string } {
  const stmts = (Array.isArray(sqlOrStatements) ? sqlOrStatements : [sqlOrStatements])
    .map((s) => s.trim())
    .filter((s) => stripLeadingSqlComments(s).length > 0);

  if (stmts.length === 0) {
    return { ok: true, stdout: "", stderr: "" };
  }

  for (const stmt of stmts) {
    if (stmt.startsWith("\\") || stripLeadingSqlComments(stmt).startsWith("\\")) {
      return {
        ok: false,
        stdout: "",
        stderr: "Refused psql backslash meta-command in -c execution",
      };
    }
  }

  const args = [pgUrl, "-v", "ON_ERROR_STOP=1", "-X"];
  if (opts.singleTransaction) args.push("--single-transaction");
  if (opts.tuplesOnly) args.push("-t", "-A");
  for (const stmt of stmts) {
    args.push("-c", stmt);
  }

  const res = spawnSync(psqlBin, args, {
    stdio: ["ignore", "pipe", "pipe"],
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
 *  1. Validates all base & HEAD SQL against psql meta-commands (`\!`), `COPY ... PROGRAM`, and schema escapes
 *  2. Creates an isolated disposable schema (`proofgate_dryrun_<ts>_<rand>`)
 *  3. Applies all strictly prior base-ref `.sql` migrations in that directory via `psql -c`
 *  4. Seeds synthetic rows into every base table (exposing NOT NULL / constraint crashes on populated tables!)
 *  5. Applies the HEAD migration with `SET lock_timeout = '2s'` via `psql -c` (in a tx unless `-- +goose NO TRANSACTION`)
 *  6. Executes backward-compatibility `SELECT` checks for every base-schema column (catches dropped/renamed columns that break rolling deploys)
 *  7. ALWAYS drops the disposable schema with `DROP SCHEMA ... CASCADE` in `finally`
 */
export function runPostgresMigrationDryRun(opts: {
  repoPath: string;
  baseRef: string;
  headRef: string;
  changedSqlFiles: string[];
  pgUrl?: string;
}): { results: MigrationDryRunResult[]; findings: InvariantFinding[] } {
  assertSafeGitRef(opts.baseRef);
  const isWorktree = opts.headRef.toUpperCase() === "WORKTREE";
  if (!isWorktree) assertSafeGitRef(opts.headRef);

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

  for (const sqlFile of opts.changedSqlFiles) {
    const started = Date.now();
    const rand = Math.random().toString(36).slice(2, 8);
    // Postgres reserves the `pg_` prefix for system schemas — always use `proofgate_dryrun_*`
    const schemaName = `proofgate_dryrun_${Date.now().toString(36)}_${rand}`;
    let schemaCreated = false;
    let baseApplied = false;
    let rowsSeeded = 0;
    let headApplied = false;
    let backwardCompatPassed = false;
    let backwardCompatStatus: "passed" | "failed" | "not_run" = "not_run";
    let errMsg: string | undefined;

    try {
      // 0. Read & statically validate HEAD and strictly prior base migrations BEFORE touching Postgres
      const rawHead = isWorktree
        ? fs.readFileSync(path.join(opts.repoPath, sqlFile), "utf8")
        : readGitFileSafe(opts.repoPath, opts.headRef, sqlFile);
      if (!rawHead) {
        throw new Error(`Could not read head migration file ${sqlFile}`);
      }
      const { upSql: headUpSql, noTransaction } = extractMigrationUpSql(rawHead);
      if (headUpSql) {
        validateDryRunSqlSafety(headUpSql, sqlFile);
      }

      const dirRel = path.posix.dirname(sqlFile);
      const baseFiles = listGitMigrationFiles(opts.repoPath, opts.baseRef, dirRel);
      const priorBaseMigrations: Array<{ file: string; statements: string[] }> = [];
      for (const bf of baseFiles) {
        // Strictly prior migrations only (`>=` avoids applying base version of an edited migration before head)
        if (bf >= sqlFile) continue;
        const rawBase = readGitFileSafe(opts.repoPath, opts.baseRef, bf);
        if (!rawBase) continue;
        const { upSql } = extractMigrationUpSql(rawBase);
        if (!upSql) continue;
        validateDryRunSqlSafety(upSql, `base migration ${bf}`);
        const statements = splitSqlStatements(upSql);
        if (statements.length > 0) {
          priorBaseMigrations.push({ file: bf, statements });
        }
      }

      // 1. Create isolated disposable schema
      const createRes = runPsql(psqlBin, pgUrl, `CREATE SCHEMA ${quoteIdent(schemaName)};`);
      if (!createRes.ok) {
        throw new Error(`Could not create disposable schema: ${redactSecrets(createRes.stderr.split("\n")[0])}`);
      }
      schemaCreated = true;

      // 2. Apply strictly prior base-ref migrations from the same directory (strictly isolated search_path)
      for (const bm of priorBaseMigrations) {
        const res = runPsql(psqlBin, pgUrl, [`SET search_path TO ${quoteIdent(schemaName)};`, ...bm.statements]);
        if (!res.ok) {
          throw new Error(`Base migration ${bm.file} failed to apply: ${redactSecrets(res.stderr.split("\n")[0])}`);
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
      const baseColumnsByTable = new Map<
        string,
        Array<{ name: string; dataType: string; udtName: string; nullable: boolean; hasDefault: boolean }>
      >();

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
        const seedRes = runPsql(psqlBin, pgUrl, [
          `SET search_path TO ${quoteIdent(schemaName)};`,
          `INSERT INTO ${quoteIdent(tableName)} (${colNamesSql}) VALUES (${valsSql});`,
        ]);
        if (seedRes.ok) rowsSeeded++;
      }

      // 4. Execute HEAD migration statements against the populated disposable schema with lock_timeout='2s'
      if (headUpSql) {
        const headStatements = splitSqlStatements(headUpSql);
        if (headStatements.length > 0) {
          const headRes = runPsql(
            psqlBin,
            pgUrl,
            [`SET search_path TO ${quoteIdent(schemaName)};`, `SET lock_timeout = '2s';`, ...headStatements],
            { singleTransaction: !noTransaction }
          );
          if (!headRes.ok) {
            throw new Error(redactSecrets(headRes.stderr.split("\n").slice(0, 3).join(" | ")));
          }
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
        const compatRes = runPsql(psqlBin, pgUrl, compatChecks);
        if (!compatRes.ok) {
          backwardCompatStatus = "failed";
          throw new Error(
            `Rolling-deploy backward-compatibility failed (old replicas would crash): ${redactSecrets(compatRes.stderr.split("\n")[0])}`
          );
        }
      }
      backwardCompatPassed = true;
      backwardCompatStatus = "passed";
    } catch (err) {
      errMsg = redactSecrets(err instanceof Error ? err.message : String(err));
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
      if (schemaCreated) {
        runPsql(psqlBin, pgUrl, `DROP SCHEMA IF EXISTS ${quoteIdent(schemaName)} CASCADE;`);
      }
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
