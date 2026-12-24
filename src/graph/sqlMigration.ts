import type { InvariantFinding } from "../types.js";

function isMigrationFile(filePath: string): boolean {
  return (
    /\.sql$/i.test(filePath) ||
    /(^|\/)(migrations|prisma\/migrations|drizzle)\/.+\.(sql|ts|js)$/i.test(filePath)
  );
}

/**
 * Deterministic SQL & database migration safety analyzer.
 * Runs strictly on added lines in migration files so down-migrations (after `-- +goose Down`)
 * or comments never trigger false positives.
 */
export function analyzeSqlMigrationSafety(
  filePath: string,
  sourceText: string,
  addedLines: Set<number>
): InvariantFinding[] {
  if (!isMigrationFile(filePath)) return [];

  const findings: InvariantFinding[] = [];
  const lines = sourceText.split("\n");
  let inDownMigration = false;

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNo = idx + 1;
    const raw = lines[idx];
    const trimmed = raw.trim();

    if (/^--\s*\+goose\s+Down\b/i.test(trimmed) || /^--\s*migrate:down\b/i.test(trimmed)) {
      inDownMigration = true;
      continue;
    }
    if (/^--\s*\+goose\s+Up\b/i.test(trimmed) || /^--\s*migrate:up\b/i.test(trimmed)) {
      inDownMigration = false;
      continue;
    }

    if (inDownMigration || !addedLines.has(lineNo)) continue;
    if (!trimmed || trimmed.startsWith("--") || trimmed.startsWith("//")) continue;
    if (/proofgate:allow-destructive/i.test(raw)) continue;

    // 1. Destructive table/column drop or truncate in an UP migration
    if (/\b(DROP\s+TABLE|DROP\s+COLUMN|TRUNCATE\s+TABLE|TRUNCATE)\b/i.test(trimmed)) {
      findings.push({
        id: `sql-destructive:${filePath}:${lineNo}`,
        severity: "blocker",
        category: "security",
        file: filePath,
        line: lineNo,
        title: "Destructive SQL migration statement in UP migration",
        detail:
          "DROP TABLE / DROP COLUMN / TRUNCATE can cause immediate data loss or break rolling deploys. Use expand-and-contract or add `-- proofgate:allow-destructive` if intentional.",
        snippet: trimmed.slice(0, 120),
      });
      continue;
    }

    // 2. ADD COLUMN ... NOT NULL without DEFAULT (fails on non-empty tables)
    if (
      /\bADD\s+COLUMN\b/i.test(trimmed) &&
      /\bNOT\s+NULL\b/i.test(trimmed) &&
      !/\bDEFAULT\b/i.test(trimmed)
    ) {
      findings.push({
        id: `sql-notnull-no-default:${filePath}:${lineNo}`,
        severity: "warning",
        category: "runtime",
        file: filePath,
        line: lineNo,
        title: "ADD COLUMN NOT NULL without DEFAULT",
        detail:
          "Adding a NOT NULL column without a DEFAULT fails on populated tables during deployment. Add a DEFAULT or backfill first.",
        snippet: trimmed.slice(0, 120),
      });
    }

    // 3. CREATE INDEX without CONCURRENTLY (takes SHARE lock blocking writes on Postgres)
    if (
      /\bCREATE\s+(?:UNIQUE\s+)?INDEX\b/i.test(trimmed) &&
      !/\bCONCURRENTLY\b/i.test(trimmed) &&
      !/\bCREATE\s+TABLE\b/i.test(trimmed)
    ) {
      findings.push({
        id: `sql-index-lock:${filePath}:${lineNo}`,
        severity: "warning",
        category: "runtime",
        file: filePath,
        line: lineNo,
        title: "CREATE INDEX without CONCURRENTLY",
        detail:
          "Standard CREATE INDEX blocks table writes while building on large tables. Consider CREATE INDEX CONCURRENTLY where supported.",
        snippet: trimmed.slice(0, 120),
      });
    }
  }

  return findings;
}
