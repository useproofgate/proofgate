import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import type {
  DiffAnalysis,
  DiffFileStat,
  DiscoveredApiRoute,
  InvariantFinding,
  PinnedInvariant,
  ProofGateConfig,
  UnverifiedFile,
} from "../types.js";
import { analyzeAntiCheat } from "./antiCheat.js";
import { loadTrustedBasePolicy } from "./basePolicy.js";
import { assertSafeGitRef } from "./gitSafe.js";
import { parseGoRouterSource } from "./goRouter.js";

export { assertSafeGitRef } from "./gitSafe.js";
import { evaluatePinnedInvariants } from "./pinnedInvariants.js";
import { redactSecrets, SECRET_RE } from "./redact.js";
import { analyzeSqlMigrationSafety, isMigrationFile } from "./sqlMigration.js";
import { buildTsSemanticGraph, isTestFilePath } from "./tsGraph.js";

function git(repoPath: string, args: string[]): string {
  return execFileSync("git", ["-C", repoPath, ...args], {
    encoding: "utf8",
    maxBuffer: 25 * 1024 * 1024,
  }).trimEnd();
}

function isLockOrGenerated(file: string): boolean {
  return (
    /(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|go\.sum)$/.test(file) ||
    /(^|\/)(dist|build|\.next|proofgate-report|playwright-report|test-results)\//.test(file)
  );
}

const AUTH_GUARD_RE =
  /\b(authMiddleware|requireAuth|Authenticate\(|CheckAdminKey|RequireProxyAuth|withAuth)\b/;

export interface ParsedDiffHunks {
  addedLinesByFile: Map<string, Set<number>>;
  findings: InvariantFinding[];
}

/**
 * Parses unified diff hunks to extract exact added line numbers per file
 * plus structural diff-only invariants (removed auth guards, SQL interpolation, non-TS secrets).
 */
export function parseUnifiedDiffHunks(
  diffText: string,
  files: DiffFileStat[],
  config: ProofGateConfig = {}
): ParsedDiffHunks {
  const addedLinesByFile = new Map<string, Set<number>>();
  const findings: InvariantFinding[] = [];

  let currentFile = "";
  let currentLine = 0;
  let hunkRemovedAuth: Array<{ file: string; line: number; text: string }> = [];
  let hunkAddedAuth = false;

  const isTsLike = (f: string) => /\.(ts|tsx|js|jsx|mts|mjs)$/.test(f);

  const flushHunkAuth = () => {
    if (hunkRemovedAuth.length > 0 && !hunkAddedAuth) {
      for (const rem of hunkRemovedAuth) {
        if (!isTestFilePath(rem.file)) {
          findings.push({
            id: `auth-removed:${rem.file}:${rem.line}`,
            severity: "blocker",
            category: "auth",
            file: rem.file,
            line: rem.line,
            title: "Authentication guard removed in diff",
            detail:
              "An auth middleware or guard check was removed without an equivalent guard added in the same hunk.",
            snippet: rem.text.trim(),
          });
        }
      }
    }
    hunkRemovedAuth = [];
    hunkAddedAuth = false;
  };

  for (const rawLine of diffText.split("\n")) {
    if (rawLine.startsWith("diff --git ")) {
      flushHunkAuth();
      const m = rawLine.match(/ b\/(.+)$/);
      currentFile = m ? m[1] : "";
      currentLine = 0;
      continue;
    }
    if (rawLine.startsWith("@@ ")) {
      flushHunkAuth();
      const m = rawLine.match(/\+(\d+)/);
      currentLine = m ? Number(m[1]) - 1 : 0;
      continue;
    }
    if (!currentFile || isLockOrGenerated(currentFile)) continue;

    if (rawLine.startsWith("-") && !rawLine.startsWith("---")) {
      const content = rawLine.slice(1);
      if (AUTH_GUARD_RE.test(content)) {
        hunkRemovedAuth.push({ file: currentFile, line: Math.max(1, currentLine), text: content });
      }
      continue;
    }

    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      currentLine++;
      let set = addedLinesByFile.get(currentFile);
      if (!set) {
        set = new Set();
        addedLinesByFile.set(currentFile, set);
      }
      set.add(currentLine);

      const content = rawLine.slice(1);
      if (AUTH_GUARD_RE.test(content)) hunkAddedAuth = true;
      if (isTestFilePath(currentFile)) continue;

      // Non-TS files (Go, Python, YAML, env, HTML): check hardcoded secrets
      if (!isTsLike(currentFile)) {
        const secretMatch = content.match(SECRET_RE);
        if (secretMatch && !/example|placeholder|visual_check|dummy|fake/i.test(content)) {
          findings.push({
            id: `secret:${currentFile}:${currentLine}`,
            severity: "blocker",
            category: "security",
            file: currentFile,
            line: currentLine,
            title: "Potential hardcoded credential or API key",
            detail: "Detected a live/test credential prefix committed directly in source code.",
            snippet: redactSecrets(content.trim()).slice(0, 120),
          });
        }
      }

      // SQL string interpolation in Go/Python/etc.
      if (
        /fmt\.Sprintf\(\s*["'`]\s*(SELECT|INSERT|UPDATE|DELETE)\b.*%s/i.test(content) &&
        !/ORDER BY|LIMIT|SET LOCAL/i.test(content)
      ) {
        findings.push({
          id: `sql-interp:${currentFile}:${currentLine}`,
          severity: "warning",
          category: "security",
          file: currentFile,
          line: currentLine,
          title: "String-formatted SQL query",
          detail: "Verify all dynamic values use parameterized placeholders ($1, $2) rather than %s formatting.",
          snippet: content.trim().slice(0, 120),
        });
      }

      // --no-verify hook bypass in scripts/workflows
      if (/--no-verify\b/.test(content)) {
        findings.push({
          id: `hook-bypass:${currentFile}:${currentLine}`,
          severity: "warning",
          category: "hygiene",
          file: currentFile,
          line: currentLine,
          title: "Git hook bypass (--no-verify) added",
          detail: "Avoid skipping pre-commit or pre-push verification hooks.",
          snippet: content.trim().slice(0, 120),
        });
      }
      continue;
    }

    if (rawLine.startsWith(" ")) {
      currentLine++;
    }
  }
  flushHunkAuth();

  const maxLines = config.maxPrLines ?? 800;
  const nonLockAdded = files
    .filter((f) => !isLockOrGenerated(f.path))
    .reduce((sum, f) => sum + f.added, 0);
  if (nonLockAdded > maxLines) {
    findings.push({
      id: "scope:large-pr",
      severity: "warning",
      category: "scope",
      file: "(PR scope)",
      title: `Large PR diff (${nonLockAdded.toLocaleString()} non-lockfile lines added)`,
      detail: `Diff exceeds the ${maxLines}-line reviewability budget. Consider splitting into focused commits before human review.`,
    });
  }

  return { addedLinesByFile, findings };
}

function listUntrackedFiles(repoPath: string): string[] {
  try {
    const out = git(repoPath, ["ls-files", "--others", "--exclude-standard"]);
    return out
      .split("\n")
      .map((s) => s.trim())
      .filter((f) => Boolean(f) && !isLockOrGenerated(f));
  } catch {
    return [];
  }
}

function buildSyntheticDiffForUntracked(repoPath: string, untracked: string[]): string {
  const chunks: string[] = [];
  for (const rel of untracked) {
    const abs = path.join(repoPath, rel);
    try {
      const stat = fs.statSync(abs);
      if (!stat.isFile() || stat.size > 512 * 1024) continue;
      const raw = fs.readFileSync(abs);
      // Skip binary files containing null bytes
      if (raw.includes(0)) continue;
      const text = raw.toString("utf8");
      const lines = text.split("\n");
      if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
      chunks.push(
        `diff --git a/${rel} b/${rel}`,
        "new file mode 100644",
        "--- /dev/null",
        `+++ b/${rel}`,
        `@@ -0,0 +1,${lines.length} @@`,
        ...lines.map((l) => `+${l}`)
      );
    } catch {
      // ignore unreadable untracked file
    }
  }
  return chunks.join("\n");
}

export function getRepoUnifiedDiff(repoPath: string, baseRef: string, headRef: string): string {
  assertSafeGitRef(baseRef);
  const isWorktree = headRef.toUpperCase() === "WORKTREE";
  if (!isWorktree) assertSafeGitRef(headRef);
  const diffRangeArgs = isWorktree ? [baseRef] : [`${baseRef}..${headRef}`];
  const trackedDiff = git(repoPath, [
    "diff",
    "--no-ext-diff",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "-U3",
    ...diffRangeArgs,
    "--",
  ]);
  if (!isWorktree) return trackedDiff;
  const untracked = listUntrackedFiles(repoPath);
  if (untracked.length === 0) return trackedDiff;
  const synth = buildSyntheticDiffForUntracked(repoPath, untracked);
  if (!synth) return trackedDiff;
  return trackedDiff ? `${trackedDiff}\n${synth}` : synth;
}

/**
 * Full semantic diff analyzer:
 * 1. Git diff stats & added-line maps (`base..head` or `WORKTREE`)
 * 2. TypeScript Compiler API reverse import graph + AST security checks
 * 3. Lexical scope-aware Go router parser (resolving nested `r.Route` prefixes + auth middleware scope)
 */
export function analyzeSemanticRepoDiff(
  repoPath: string,
  baseRef: string,
  headRef: string,
  config: ProofGateConfig = {},
  extraInvariants: PinnedInvariant[] = []
): DiffAnalysis {
  assertSafeGitRef(baseRef);
  const branchName = git(repoPath, ["rev-parse", "--abbrev-ref", "HEAD"]) || "HEAD";
  const isWorktree = headRef.toUpperCase() === "WORKTREE";
  if (!isWorktree) assertSafeGitRef(headRef);
  const headCommit = isWorktree ? "worktree" : git(repoPath, ["rev-parse", "--short", headRef, "--"]);
  const diffRangeArgs = isWorktree ? [baseRef] : [`${baseRef}..${headRef}`];

  const statusLines = git(repoPath, ["diff", "--no-ext-diff", "--name-status", ...diffRangeArgs, "--"])
    .split("\n")
    .filter(Boolean);
  const statusMap = new Map<string, "A" | "M" | "D" | "R">();
  for (const line of statusLines) {
    const parts = line.split("\t");
    const code = (parts[0]?.[0] || "M") as "A" | "M" | "D" | "R";
    const file = parts[parts.length - 1];
    if (file) statusMap.set(file, code);
  }

  const numstatLines = git(repoPath, ["diff", "--no-ext-diff", "--numstat", ...diffRangeArgs, "--"])
    .split("\n")
    .filter(Boolean);
  const files: DiffFileStat[] = [];
  let totalAdded = 0;
  let totalRemoved = 0;
  for (const line of numstatLines) {
    const [aStr, rStr, ...pathParts] = line.split("\t");
    const filePath = pathParts[pathParts.length - 1] || "";
    if (!filePath) continue;
    const added = aStr === "-" ? 0 : Number(aStr) || 0;
    const removed = rStr === "-" ? 0 : Number(rStr) || 0;
    totalAdded += added;
    totalRemoved += removed;
    files.push({
      path: filePath,
      added,
      removed,
      status: statusMap.get(filePath) ?? "M",
    });
  }

  const existingPaths = new Set(files.map((f) => f.path));
  if (isWorktree) {
    for (const rel of listUntrackedFiles(repoPath)) {
      if (existingPaths.has(rel)) continue;
      const abs = path.join(repoPath, rel);
      try {
        const stat = fs.statSync(abs);
        if (!stat.isFile() || stat.size > 512 * 1024) continue;
        const raw = fs.readFileSync(abs);
        if (raw.includes(0)) continue;
        const lines = raw.toString("utf8").split("\n");
        const added = lines.length > 0 && lines[lines.length - 1] === "" ? lines.length - 1 : lines.length;
        totalAdded += added;
        files.push({ path: rel, added, removed: 0, status: "A" });
        existingPaths.add(rel);
      } catch {
        // ignore unreadable untracked file
      }
    }
  }

  const unifiedDiff = getRepoUnifiedDiff(repoPath, baseRef, headRef);
  const basePolicy = loadTrustedBasePolicy(repoPath, baseRef, headRef, config);
  const effectiveConfig = basePolicy.trustedConfig;
  const { addedLinesByFile, findings } = parseUnifiedDiffHunks(unifiedDiff, files, effectiveConfig);
  findings.push(...basePolicy.tamperFindings);
  findings.push(
    ...analyzeAntiCheat(unifiedDiff, repoPath, {
      baseRef,
      headRef,
      addedLinesByFile,
      changedFiles: files.filter((f) => f.status !== "D").map((f) => f.path),
    })
  );

  const changedFilePaths = files.filter((f) => f.status !== "D").map((f) => f.path);
  findings.push(
    ...evaluatePinnedInvariants(
      repoPath,
      unifiedDiff,
      changedFilePaths,
      extraInvariants,
      basePolicy.anchoredToBase ? basePolicy.trustedInvariants : undefined
    )
  );

  // 1. TS/TSX/JS AST Semantic Graph (includes reverse-traced Express/Hono/Next API handlers!)
  const tsGraph = buildTsSemanticGraph(repoPath, changedFilePaths, addedLinesByFile, Boolean(effectiveConfig.allowMailto));
  findings.push(...tsGraph.astFindings);

  // 2. Scope-aware Go Router Parser + Handler-to-Router Call-Graph Tracing
  const apiRoutesMap = new Map<string, DiscoveredApiRoute>();
  for (const r of tsGraph.discoveredApiRoutes) {
    apiRoutesMap.set(`${r.method} ${r.path}`, r);
  }

  // Collect modified Go handler function names so edits inside `*_handlers.go` trace back to their router!
  const modifiedGoHandlerNames = new Set<string>();
  const modifiedGoDirs = new Set<string>();
  for (const fileRel of changedFilePaths) {
    if (!fileRel.endsWith(".go") || isTestFilePath(fileRel)) continue;
    modifiedGoDirs.add(path.posix.dirname(fileRel));
    const addedLines = addedLinesByFile.get(fileRel);
    if (!addedLines || addedLines.size === 0) continue;

    let sourceText: string;
    try {
      sourceText = isWorktree
        ? fs.readFileSync(path.join(repoPath, fileRel), "utf8")
        : git(repoPath, ["show", `${headRef}:${fileRel}`, "--"]);
    } catch {
      continue;
    }

    // Track which `func (s *Server) handleFoo(...)` surrounds any added line
    const srcLines = sourceText.split("\n");
    let currentFuncName = "";
    for (let i = 0; i < srcLines.length; i++) {
      const fnMatch = srcLines[i].match(/^func\s+(?:\([^)]+\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
      if (fnMatch) currentFuncName = fnMatch[1];
      if (addedLines.has(i + 1) && currentFuncName) {
        modifiedGoHandlerNames.add(currentFuncName);
      }
    }

    const parsed = parseGoRouterSource(sourceText, fileRel);
    for (const route of parsed.routes) {
      if (!addedLines.has(route.line)) continue;
      const key = `${route.method} ${route.path}`;
      if (!apiRoutesMap.has(key)) {
        apiRoutesMap.set(key, route);
      }
      if (
        parsed.fileUsesAuthMiddleware &&
        route.likelyProtected &&
        route.authMiddlewareInScope === false &&
        !route.path.includes("/portal/") &&
        !route.path.includes("/runner/")
      ) {
        findings.push({
          id: `go-unprotected-route:${fileRel}:${route.line}`,
          severity: "warning",
          category: "auth",
          file: fileRel,
          line: route.line,
          title: `API route registered outside auth middleware scope (${route.method} ${route.path})`,
          detail:
            "This route was added outside an auth middleware group in a router that uses auth elsewhere. Confirm token auth is enforced inside the handler or move it into the authenticated group.",
          snippet: `${route.method} ${route.path}`,
        });
      }
    }
  }

  // Call-graph trace: scan sibling Go router files in modified Go packages for references to modified handler functions
  if (modifiedGoHandlerNames.size > 0) {
    for (const dirRel of modifiedGoDirs) {
      const absDir = path.join(repoPath, dirRel);
      if (!fs.existsSync(absDir)) continue;
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(absDir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const e of entries) {
        if (!e.isFile() || !e.name.endsWith(".go") || e.name.endsWith("_test.go")) continue;
        const siblingRel = dirRel === "." ? e.name : `${dirRel}/${e.name}`;
        let sibText: string;
        try {
          sibText = fs.readFileSync(path.join(repoPath, siblingRel), "utf8");
        } catch {
          continue;
        }
        if (!/\.(?:Get|Post|Put|Patch|Delete|Route|Mount)\s*\(/.test(sibText)) continue;
        const sibLines = sibText.split("\n");
        const parsed = parseGoRouterSource(sibText, siblingRel);
        for (const route of parsed.routes) {
          const lineText = sibLines[route.line - 1] ?? "";
          for (const fnName of modifiedGoHandlerNames) {
            if (new RegExp(`\\b${fnName}\\b`).test(lineText)) {
              const key = `${route.method} ${route.path}`;
              if (!apiRoutesMap.has(key)) {
                apiRoutesMap.set(key, route);
              }
            }
          }
        }
      }
    }
  }

  // 3. SQL & database migration safety checks on added migration lines (.sql AND TS/JS migrations)
  for (const fileRel of changedFilePaths) {
    if (!isMigrationFile(fileRel) || isTestFilePath(fileRel)) continue;
    const addedLines = addedLinesByFile.get(fileRel);
    if (!addedLines || addedLines.size === 0) continue;

    let sourceText: string;
    try {
      sourceText = isWorktree
        ? fs.readFileSync(path.join(repoPath, fileRel), "utf8")
        : git(repoPath, ["show", `${headRef}:${fileRel}`, "--"]);
    } catch {
      continue;
    }
    findings.push(...analyzeSqlMigrationSafety(fileRel, sourceText, addedLines));
  }

  // Deduplicate findings by id
  const dedupFindings = Array.from(new Map(findings.map((f) => [f.id, f])).values());

  // Compute "Unverified Surface": changed source files that had 0 live UI route hits and 0 discovered API probes
  const coveredFiles = new Set<string>();
  for (const impact of tsGraph.routeImpacts) {
    for (const f of impact.changedFiles) coveredFiles.add(f);
    for (const chain of impact.impactChains) {
      for (const node of chain) coveredFiles.add(node);
    }
  }
  const changedApiRoutes = Array.from(apiRoutesMap.values());
  for (const r of changedApiRoutes) coveredFiles.add(r.file);

  const unverifiedFiles: UnverifiedFile[] = [];
  for (const f of files) {
    if (f.status === "D" || isLockOrGenerated(f.path) || isTestFilePath(f.path)) continue;
    if (/\.(md|txt|png|jpg|jpeg|svg|ico|gitignore)$/i.test(f.path)) continue;
    if (coveredFiles.has(f.path)) continue;

    let reason = "No AST route impact or live API probe hit — review manually";
    if (/\.sql$/i.test(f.path)) reason = "Database migration (statically checked, 0 live runtime hits)";
    else if (/\.(go|py|rb|rs|java)$/i.test(f.path)) reason = "Backend / worker logic with 0 directly probed HTTP routes";
    else if (/\.(yml|yaml|json|toml|dockerfile)$/i.test(f.path) || f.path.endsWith("Dockerfile"))
      reason = "Config / infrastructure file (0 live runtime hits)";
    else if (/\.(ts|tsx|js|jsx|css)$/i.test(f.path))
      reason = "Frontend / shared module not statically linked to a discovered route";

    unverifiedFiles.push({
      path: f.path,
      added: f.added,
      removed: f.removed,
      reason,
    });
  }

  return {
    repoPath,
    baseRef,
    headRef,
    branchName,
    headCommit,
    files,
    totalAdded,
    totalRemoved,
    inferredUiRoutes: tsGraph.routeImpacts.map((r) => r.route),
    routeImpacts: tsGraph.routeImpacts,
    changedApiRoutes,
    unverifiedFiles,
    findings: dedupFindings,
  };
}
