import type { InvariantFinding } from "../types.js";

export function isMigrationFile(filePath: string): boolean {
  return (
    /\.sql$/i.test(filePath) ||
    /(^|\/)(migrations|prisma\/migrations|drizzle)\/.+\.(sql|ts|js)$/i.test(filePath)
  );
}

interface ParsedSqlStatement {
  text: string;
  startLine: number;
  endLine: number;
  inTransaction: boolean;
}

/**
 * Splits a SQL migration file into full multi-line `;`-delimited statements (ignoring
 * `-- +goose Down` / `-- migrate:down` sections and comments), preserving exact line spans
 * and tracking whether each statement runs inside an explicit or implicit transaction block.
 */
function extractUpSqlStatements(sourceText: string): ParsedSqlStatement[] {
  const lines = sourceText.split("\n");
  const hasGooseNoTx = /^--\s*\+goose\s+NO\s+TRANSACTION\b/im.test(sourceText);
  const isGooseFile = /^--\s*\+goose\s+Up\b/im.test(sourceText);

  const statements: ParsedSqlStatement[] = [];
  let inDown = false;
  let explicitTx = false;
  let inDollarQuote = false;
  let buf = "";
  let stmtStartLine = 0;

  const flush = (endLine: number) => {
    const cleaned = buf.trim();
    if (cleaned) {
      const upper = cleaned.toUpperCase();
      if (/^BEGIN(?:\s+TRANSACTION)?\b/.test(upper)) {
        explicitTx = true;
      } else if (/^(?:COMMIT|ROLLBACK)\b/.test(upper)) {
        explicitTx = false;
      } else {
        statements.push({
          text: cleaned,
          startLine: stmtStartLine,
          endLine,
          inTransaction: explicitTx || (isGooseFile && !hasGooseNoTx),
        });
      }
    }
    buf = "";
    stmtStartLine = 0;
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNo = idx + 1;
    const raw = lines[idx];
    const trimmed = raw.trim();

    if (/^--\s*\+goose\s+Down\b/i.test(trimmed) || /^--\s*migrate:down\b/i.test(trimmed)) {
      flush(lineNo - 1);
      inDown = true;
      continue;
    }
    if (/^--\s*\+goose\s+Up\b/i.test(trimmed) || /^--\s*migrate:up\b/i.test(trimmed)) {
      inDown = false;
      continue;
    }
    if (inDown) continue;

    // Strip `-- ...` line comment outside quotes
    let code = "";
    let inSingle = false;
    for (let i = 0; i < raw.length; i++) {
      const ch = raw[i];
      const next = raw[i + 1];
      if (!inSingle && ch === "$" && next === "$") {
        inDollarQuote = !inDollarQuote;
        code += "$$";
        i++;
        continue;
      }
      if (!inDollarQuote && ch === "'") {
        inSingle = !inSingle;
        code += ch;
        continue;
      }
      if (!inSingle && !inDollarQuote && ch === "-" && next === "-") {
        break;
      }
      if (!inSingle && !inDollarQuote && ch === ";") {
        if (!stmtStartLine && code.trim()) stmtStartLine = lineNo;
        buf += (buf ? "\n" : "") + code;
        flush(lineNo);
        code = "";
        continue;
      }
      code += ch;
    }

    if (code.trim()) {
      if (!stmtStartLine) stmtStartLine = lineNo;
      buf += (buf ? "\n" : "") + code;
    }
  }
  flush(lines.length);

  return statements;
}

/**
 * Deterministic multi-line SQL & database migration safety analyzer.
 * Parses full `;`-delimited UP statements (never single-line regexes) across `.sql` and
 * TS/JS migration files. Does NOT honor self-waivable inline comments in HEAD diffs.
 */
export function analyzeSqlMigrationSafety(
  filePath: string,
  sourceText: string,
  addedLines: Set<number>
): InvariantFinding[] {
  if (!isMigrationFile(filePath)) return [];

  const findings: InvariantFinding[] = [];
  const statements = extractUpSqlStatements(sourceText);

  const stmtTouchesAdded = (st: ParsedSqlStatement): boolean => {
    for (let l = st.startLine; l <= st.endLine; l++) {
      if (addedLines.has(l)) return true;
    }
    return false;
  };

  for (const st of statements) {
    if (!stmtTouchesAdded(st)) continue;
    const normalized = st.text.replace(/\s+/g, " ").trim();

    // 1. Destructive table/column drop or truncate in an UP migration (NO self-waiver comment bypass!)
    if (/\b(DROP\s+TABLE|DROP\s+COLUMN|TRUNCATE\s+TABLE|TRUNCATE)\b/i.test(normalized)) {
      findings.push({
        id: `sql-destructive:${filePath}:${st.startLine}`,
        severity: "blocker",
        category: "migration",
        file: filePath,
        line: st.startLine,
        title: "Destructive SQL migration statement in UP migration",
        detail:
          "DROP TABLE / DROP COLUMN / TRUNCATE can cause immediate data loss or break rolling deploys. Use an expand-and-contract migration (deploy code stopping reads first, drop in a later release).",
        snippet: normalized.slice(0, 140),
      });
      continue;
    }

    // 2. ADD COLUMN ... NOT NULL without DEFAULT (multi-line aware!)
    if (
      /\bADD\s+(?:COLUMN\s+)?/i.test(normalized) &&
      /\bALTER\s+TABLE\b/i.test(normalized) &&
      /\bNOT\s+NULL\b/i.test(normalized) &&
      !/\bDEFAULT\b/i.test(normalized)
    ) {
      findings.push({
        id: `sql-notnull-no-default:${filePath}:${st.startLine}`,
        severity: "warning",
        category: "migration",
        file: filePath,
        line: st.startLine,
        title: "ADD COLUMN NOT NULL without DEFAULT",
        detail:
          "Adding a NOT NULL column without a DEFAULT fails on populated tables during deployment. Add a DEFAULT or backfill before setting NOT NULL.",
        snippet: normalized.slice(0, 140),
      });
    }

    // 3. CREATE INDEX CONCURRENTLY inside a transaction block (always crashes on Postgres!)
    if (/\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b/i.test(normalized) && st.inTransaction) {
      findings.push({
        id: `sql-concurrent-in-tx:${filePath}:${st.startLine}`,
        severity: "blocker",
        category: "migration",
        file: filePath,
        line: st.startLine,
        title: "CREATE INDEX CONCURRENTLY inside a transaction block",
        detail:
          "Postgres rejects CREATE INDEX CONCURRENTLY inside BEGIN..COMMIT or default goose transactions (SQLSTATE 25001). Add `-- +goose NO TRANSACTION` or run outside a transaction.",
        snippet: normalized.slice(0, 140),
      });
    } else if (
      /\bCREATE\s+(?:UNIQUE\s+)?INDEX\b/i.test(normalized) &&
      !/\bCONCURRENTLY\b/i.test(normalized) &&
      !/\bCREATE\s+TABLE\b/i.test(normalized)
    ) {
      // 4. CREATE INDEX without CONCURRENTLY (takes SHARE lock blocking writes)
      findings.push({
        id: `sql-index-lock:${filePath}:${st.startLine}`,
        severity: "warning",
        category: "migration",
        file: filePath,
        line: st.startLine,
        title: "CREATE INDEX without CONCURRENTLY",
        detail:
          "Standard CREATE INDEX blocks table writes while building on large tables. Consider CREATE INDEX CONCURRENTLY (outside a transaction) where supported.",
        snippet: normalized.slice(0, 140),
      });
    }
  }

  return findings;
}
