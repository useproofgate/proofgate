import fs from "node:fs";
import path from "node:path";
import type { InvariantFinding, PinnedInvariant } from "../types.js";

const INVARIANTS_REL_PATH = path.join(".proofgate", "invariants.json");

export function invariantsFilePath(repoPath: string): string {
  return path.join(repoPath, INVARIANTS_REL_PATH);
}

export function loadPinnedInvariants(repoPath: string): PinnedInvariant[] {
  const file = invariantsFilePath(repoPath);
  if (!fs.existsSync(file)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8")) as { invariants?: PinnedInvariant[] } | PinnedInvariant[];
    if (Array.isArray(parsed)) return parsed;
    return Array.isArray(parsed.invariants) ? parsed.invariants : [];
  } catch {
    return [];
  }
}

export function savePinnedInvariants(repoPath: string, invariants: PinnedInvariant[]): string {
  const file = invariantsFilePath(repoPath);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ version: 1, invariants }, null, 2) + "\n", "utf8");
  return file;
}

export function pinInvariant(
  repoPath: string,
  input: {
    title: string;
    pattern: string;
    severity?: "blocker" | "warning";
    kind?: "forbid-regex" | "require-regex";
    fileGlob?: string;
    detail?: string;
  }
): { invariant: PinnedInvariant; filePath: string } {
  // Validate regex syntax upfront so bad patterns never silently break runs
  new RegExp(input.pattern);

  const list = loadPinnedInvariants(repoPath);
  const slug = input.title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 36);
  const invariant: PinnedInvariant = {
    id: `inv_${slug || "rule"}_${Date.now().toString(36)}`,
    title: input.title.trim(),
    severity: input.severity || "blocker",
    kind: input.kind || "forbid-regex",
    pattern: input.pattern,
    fileGlob: input.fileGlob?.trim() || undefined,
    detail: input.detail?.trim() || "Permanent regression guard pinned via proofgate pin.",
    createdAt: new Date().toISOString(),
  };
  list.push(invariant);
  const filePath = savePinnedInvariants(repoPath, list);
  return { invariant, filePath };
}

export function removePinnedInvariant(repoPath: string, id: string): boolean {
  const list = loadPinnedInvariants(repoPath);
  const next = list.filter((i) => i.id !== id);
  if (next.length === list.length) return false;
  savePinnedInvariants(repoPath, next);
  return true;
}

function matchesGlob(filePath: string, glob?: string): boolean {
  if (!glob) return true;
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "___DOUBLE___")
    .replace(/\*/g, "[^/]*")
    .replace(/___DOUBLE___/g, ".*");
  return new RegExp(`^${escaped}$`).test(filePath);
}

/**
 * Evaluates all pinned "Never Regress Twice" invariants from `.proofgate/invariants.json`
 * against added diff lines (for `forbid-regex`) and changed file contents (for `require-regex`).
 */
export function evaluatePinnedInvariants(
  repoPath: string,
  diffText: string,
  changedFiles: string[],
  extraInvariants: PinnedInvariant[] = []
): InvariantFinding[] {
  const invariants = [...loadPinnedInvariants(repoPath), ...extraInvariants];
  if (invariants.length === 0) return [];

  const findings: InvariantFinding[] = [];
  const forbidRules: Array<{ inv: PinnedInvariant; re: RegExp }> = [];
  const requireRules: Array<{ inv: PinnedInvariant; re: RegExp }> = [];

  for (const inv of invariants) {
    try {
      const re = new RegExp(inv.pattern);
      if (inv.kind === "require-regex") requireRules.push({ inv, re });
      else forbidRules.push({ inv, re });
    } catch {
      // ignore invalid regex
    }
  }

  // 1. Scan added diff lines for forbidden patterns
  if (forbidRules.length > 0) {
    let currentFile = "";
    let currentLine = 0;
    for (const rawLine of diffText.split("\n")) {
      if (rawLine.startsWith("diff --git ")) {
        const m = rawLine.match(/ b\/(.+)$/);
        currentFile = m ? m[1] : "";
        currentLine = 0;
        continue;
      }
      if (rawLine.startsWith("@@ ")) {
        const m = rawLine.match(/\+(\d+)/);
        currentLine = m ? Number(m[1]) - 1 : 0;
        continue;
      }
      if (!currentFile || currentFile.endsWith(".proofgate/invariants.json")) continue;

      if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
        currentLine++;
        const content = rawLine.slice(1);
        for (const { inv, re } of forbidRules) {
          if (!matchesGlob(currentFile, inv.fileGlob)) continue;
          if (re.test(content)) {
            findings.push({
              id: `pinned:${inv.id}:${currentFile}:${currentLine}`,
              severity: inv.severity,
              category: "invariant",
              file: currentFile,
              line: currentLine,
              title: `Pinned Invariant Violated: ${inv.title}`,
              detail: inv.detail || `Matched forbidden regression pattern /${inv.pattern}/.`,
              snippet: content.trim().slice(0, 120),
            });
          }
        }
      } else if (rawLine.startsWith(" ")) {
        currentLine++;
      }
    }
  }

  // 2. Scan changed files matching glob for required patterns
  if (requireRules.length > 0) {
    for (const rel of changedFiles) {
      if (rel.endsWith(".proofgate/invariants.json")) continue;
      const abs = path.join(repoPath, rel);
      if (!fs.existsSync(abs)) continue;
      let text: string;
      try {
        text = fs.readFileSync(abs, "utf8");
      } catch {
        continue;
      }
      for (const { inv, re } of requireRules) {
        if (!matchesGlob(rel, inv.fileGlob)) continue;
        if (!re.test(text)) {
          findings.push({
            id: `pinned:${inv.id}:${rel}`,
            severity: inv.severity,
            category: "invariant",
            file: rel,
            title: `Pinned Invariant Missing: ${inv.title}`,
            detail: inv.detail || `Required pattern /${inv.pattern}/ is missing from ${rel}.`,
          });
        }
      }
    }
  }

  return findings;
}
