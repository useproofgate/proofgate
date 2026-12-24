import { execFileSync } from "node:child_process";
import type {
  DiffAnalysis,
  DiffFileStat,
  DiscoveredApiRoute,
  InvariantFinding,
  ProofGateConfig,
} from "./types.js";

function git(repoPath: string, args: string[]): string {
  return execFileSync("git", ["-C", repoPath, ...args], {
    encoding: "utf8",
    maxBuffer: 25 * 1024 * 1024,
  }).trimEnd();
}

function isTestFile(file: string): boolean {
  return (
    /(^|\/)(test|tests|__tests__|e2e)\//.test(file) ||
    /\.(test|spec)\.(ts|tsx|js|jsx|mjs)$/.test(file) ||
    /_test\.go$/.test(file)
  );
}

function isLockOrGenerated(file: string): boolean {
  return (
    /(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|go\.sum)$/.test(file) ||
    /(^|\/)(dist|build|\.next)\//.test(file)
  );
}

function isPublicRoutePath(p: string): boolean {
  return (
    p.includes("/public/") ||
    p.includes("/webhooks/") ||
    p.includes("/auth/") ||
    p === "/healthz" ||
    p === "/readyz"
  );
}

export function inferUiRoutesFromFiles(files: DiffFileStat[]): string[] {
  const routes = new Set<string>();
  for (const f of files) {
    const p = f.path;
    // Next.js App Router: app/<route>/page.tsx
    const nextApp = p.match(/(?:^|\/)app\/(.+)\/page\.(tsx|jsx|ts|js)$/);
    if (nextApp) {
      const seg = nextApp[1].replace(/\([^)]+\)\//g, "").replace(/\[[^\]]+\]/g, "");
      if (!seg.includes(":")) routes.add("/" + seg.replace(/^\/+|\/+$/g, ""));
      continue;
    }
    // React / TanStack screens: screens/<Name>Screen.tsx or screens/<section>/*.tsx
    const screenNested = p.match(/(?:^|\/)screens\/([a-z0-9_-]+)\/[^/]+\.(tsx|jsx)$/i);
    if (screenNested) {
      const seg = screenNested[1].toLowerCase();
      if (seg !== "login" && seg !== "auth") routes.add("/" + seg);
      continue;
    }
    const screenDirect = p.match(/(?:^|\/)screens\/([A-Za-z0-9_-]+?)(?:Screen|Page|View)\.(tsx|jsx)$/);
    if (screenDirect) {
      const seg = screenDirect[1].toLowerCase();
      if (seg !== "login" && seg !== "auth" && !seg.includes("hosted")) {
        routes.add("/" + seg);
      }
      continue;
    }
    // Marketing site / SPA root edits
    if (/(?:^|\/)site\/src\/.+\.(tsx|css)$/.test(p) || /(?:^|\/)src\/App\.tsx$/.test(p)) {
      routes.add("/");
    }
  }
  return Array.from(routes).sort();
}

const SECRET_RE =
  /\b(sk_live_[A-Za-z0-9]{12,}|sk_test_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{12,}|re_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{12,})\b/;
const AUTH_GUARD_RE =
  /\b(authMiddleware|requireAuth|Authenticate\(|CheckAdminKey|RequireProxyAuth|withAuth)\b/;
const GO_ROUTE_RE =
  /\.\s*(Get|Post|Put|Patch|Delete)\(\s*"(\/api\/[^"]+)"/;
const JS_ROUTE_RE =
  /\.\s*(get|post|put|patch|delete)\(\s*["'`](\/api\/[^"'`]+)["'`]/;

export function analyzeUnifiedDiff(
  diffText: string,
  files: DiffFileStat[],
  config: ProofGateConfig = {}
): { findings: InvariantFinding[]; changedApiRoutes: DiscoveredApiRoute[] } {
  const findings: InvariantFinding[] = [];
  const apiRoutesMap = new Map<string, DiscoveredApiRoute>();

  let currentFile = "";
  let currentLine = 0;
  let hunkRemovedAuth: Array<{ file: string; line: number; text: string }> = [];
  let hunkAddedAuth = false;

  const flushHunkAuth = () => {
    if (hunkRemovedAuth.length > 0 && !hunkAddedAuth) {
      for (const rem of hunkRemovedAuth) {
        if (!isTestFile(rem.file)) {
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
      const content = rawLine.slice(1);
      if (AUTH_GUARD_RE.test(content)) {
        hunkAddedAuth = true;
      }

      // Discover added/changed API routes for live unauthenticated 401 probing
      const goRoute = content.match(GO_ROUTE_RE);
      const jsRoute = !goRoute ? content.match(JS_ROUTE_RE) : null;
      const routeMatch = goRoute || jsRoute;
      if (routeMatch && !isTestFile(currentFile)) {
        const method = routeMatch[1].toUpperCase();
        const routePath = routeMatch[2];
        const key = `${method} ${routePath}`;
        if (!apiRoutesMap.has(key)) {
          apiRoutesMap.set(key, {
            method,
            path: routePath,
            file: currentFile,
            line: currentLine,
            likelyProtected: !isPublicRoutePath(routePath),
          });
        }
      }

      if (isTestFile(currentFile)) continue;

      // 1. Hardcoded secret/key detection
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
          snippet: content.trim().slice(0, 120),
        });
      }

      // 2. Dangerous HTML / eval injection
      if (/\bdangerouslySetInnerHTML\b|\binnerHTML\s*=|\beval\s*\(/.test(content)) {
        findings.push({
          id: `xss-eval:${currentFile}:${currentLine}`,
          severity: "blocker",
          category: "security",
          file: currentFile,
          line: currentLine,
          title: "Unsafe HTML injection or dynamic eval introduced",
          detail: "Avoid dangerouslySetInnerHTML, innerHTML assignments, or eval() in application code.",
          snippet: content.trim().slice(0, 120),
        });
      }

      // 3. Potential SQL string interpolation in Go/TS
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

      // 4. Suppressed type/lint checks
      if (/@ts-ignore|@ts-nocheck|--no-verify/.test(content)) {
        findings.push({
          id: `suppress:${currentFile}:${currentLine}`,
          severity: "warning",
          category: "hygiene",
          file: currentFile,
          line: currentLine,
          title: "Type check or git hook suppression added",
          detail: "AI agents often silence type errors with @ts-ignore instead of fixing the contract.",
          snippet: content.trim().slice(0, 120),
        });
      }

      // 5. mailto: links in UI
      if (!config.allowMailto && /mailto:/i.test(content) && /\.(tsx|jsx|html)$/.test(currentFile)) {
        findings.push({
          id: `mailto:${currentFile}:${currentLine}`,
          severity: "warning",
          category: "hygiene",
          file: currentFile,
          line: currentLine,
          title: "mailto: link added in UI",
          detail: "Prefer an inline Contact modal backed by an API endpoint instead of raw mailto: links.",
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

  // PR blast radius / AI-slop size warning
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

  return {
    findings,
    changedApiRoutes: Array.from(apiRoutesMap.values()),
  };
}

export function analyzeRepoDiff(
  repoPath: string,
  baseRef: string,
  headRef: string,
  config: ProofGateConfig = {}
): DiffAnalysis {
  const branchName = git(repoPath, ["rev-parse", "--abbrev-ref", "HEAD"]) || "HEAD";
  const isWorktree = headRef.toUpperCase() === "WORKTREE";
  const headCommit = isWorktree ? "worktree" : git(repoPath, ["rev-parse", "--short", headRef]);
  const diffRangeArgs = isWorktree ? [baseRef] : [`${baseRef}..${headRef}`];

  const statusLines = git(repoPath, ["diff", "--name-status", ...diffRangeArgs])
    .split("\n")
    .filter(Boolean);
  const statusMap = new Map<string, "A" | "M" | "D" | "R">();
  for (const line of statusLines) {
    const parts = line.split("\t");
    const code = (parts[0]?.[0] || "M") as "A" | "M" | "D" | "R";
    const file = parts[parts.length - 1];
    if (file) statusMap.set(file, code);
  }

  const numstatLines = git(repoPath, ["diff", "--numstat", ...diffRangeArgs])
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

  const unifiedDiff = git(repoPath, ["diff", "-U3", ...diffRangeArgs]);
  const { findings, changedApiRoutes } = analyzeUnifiedDiff(unifiedDiff, files, config);
  const inferredUiRoutes = inferUiRoutesFromFiles(files);

  return {
    repoPath,
    baseRef,
    headRef,
    branchName,
    headCommit,
    files,
    totalAdded,
    totalRemoved,
    inferredUiRoutes,
    changedApiRoutes,
    findings,
  };
}
