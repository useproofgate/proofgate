import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { buildTsSemanticGraph } from "../graph/tsGraph.js";

export interface InitRepoDetection {
  stack: string[];
  detectedRoutes: string[];
  hasGoApi: boolean;
  defaultPort: number;
}

export interface InitResult {
  detection: InitRepoDetection;
  configPath: string;
  workflowPath: string;
  hookPath: string;
  configWritten: boolean;
  workflowWritten: boolean;
  hookWritten: boolean;
  hookActivated: boolean;
}

function fileExists(repoPath: string, rel: string): boolean {
  return fs.existsSync(path.join(repoPath, rel));
}

function readPkgDeps(pkgPath: string): Record<string, string> {
  if (!fs.existsSync(pkgPath)) return {};
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    return { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
  } catch {
    return {};
  }
}

export function detectRepoStack(repoPath: string): InitRepoDetection {
  const stack: string[] = [];
  let defaultPort = 3000;

  const rootDeps = readPkgDeps(path.join(repoPath, "package.json"));
  const webDeps = readPkgDeps(path.join(repoPath, "web/package.json"));
  const allDeps = { ...rootDeps, ...webDeps };

  if (allDeps.next) {
    stack.push("Next.js");
    defaultPort = 3000;
  } else if (allDeps.vite || allDeps.react) {
    stack.push("React / Vite");
    defaultPort = 5173;
  }
  if (allDeps["@tanstack/react-router"]) stack.push("TanStack Router");
  if (allDeps.express || allDeps.hono || allDeps.fastify) stack.push("Node API");

  const hasGoApi =
    fileExists(repoPath, "go.mod") ||
    fileExists(repoPath, "api/go.mod");
  if (hasGoApi) {
    stack.push("Go API");
    defaultPort = 8080;
  }

  // Discover sample routes by scanning existing screen/page files through the AST graph
  const candidateFiles: string[] = [];
  for (const dir of ["web/src/screens", "src/screens", "app", "src/app", "pages", "src/pages"]) {
    const abs = path.join(repoPath, dir);
    if (!fs.existsSync(abs)) continue;
    try {
      for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
        if (entry.isFile() && /\.(tsx|jsx|ts|js)$/.test(entry.name)) {
          candidateFiles.push(`${dir}/${entry.name}`);
        } else if (entry.isDirectory()) {
          const page = path.join(abs, entry.name, "page.tsx");
          if (fs.existsSync(page)) candidateFiles.push(`${dir}/${entry.name}/page.tsx`);
        }
      }
    } catch {
      // ignore unreadable dirs
    }
  }

  const graph = buildTsSemanticGraph(repoPath, candidateFiles, new Map(), false);
  const detectedRoutes = Array.from(new Set(graph.routeImpacts.map((r) => r.route))).slice(0, 6);
  if (detectedRoutes.length === 0) detectedRoutes.push("/");

  return {
    stack: stack.length > 0 ? stack : ["Web App"],
    detectedRoutes,
    hasGoApi,
    defaultPort,
  };
}

export function renderStarterConfig(detection: InitRepoDetection): string {
  const cfg = {
    routes: detection.detectedRoutes,
    maxPrLines: 800,
    stormThreshold: 10,
    allowHttpErrors: [{ status: 401, pathContains: "/api/v1/me" }],
  };
  return JSON.stringify(cfg, null, 2) + "\n";
}

export function renderStarterWorkflow(detection: InitRepoDetection): string {
  return `name: ProofGate PR Verification

on:
  push:
    branches: [main]
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

jobs:
  proofgate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      # Replace this URL with your preview deploy URL, or boot your app locally in a step above.
      - name: Run ProofGate Verification
        uses: useproofgate/proofgate@v0.3
        with:
          url: \${{ vars.PROOFGATE_PREVIEW_URL || 'http://127.0.0.1:${detection.defaultPort}' }}
          base-url: \${{ vars.PROOFGATE_BASE_URL || '' }}
          proofgate-token: \${{ secrets.PROOFGATE_TOKEN }}
          github-token: \${{ secrets.GITHUB_TOKEN }}
`;
}

export function renderPrePushHook(detection?: InitRepoDetection): string {
  const defaultPort = detection?.defaultPort ?? 3000;
  return `#!/usr/bin/env bash
set -euo pipefail

# ProofGate pre-push autonomous safety gate
# Diffs against the upstream tracking branch (@{u}) when present, else HEAD~1.
# Automatically runs live Chromium + API proofs when a local server is reachable on PROOFGATE_URL
# (default http://127.0.0.1:${defaultPort}); otherwise runs tamper-proof static/AST/anti-cheat checks
# and honestly reports UNVERIFIED runtime checks.
BASE_REF="$(git rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>/dev/null || echo 'HEAD~1')"
TARGET_URL="\${PROOFGATE_URL:-http://127.0.0.1:${defaultPort}}"
PG_BIN="npx --yes @useproofgate/cli"
if command -v proofgate >/dev/null 2>&1; then
  PG_BIN="proofgate"
fi

if curl -sS -o /dev/null --max-time 2 "$TARGET_URL" 2>/dev/null; then
  $PG_BIN check --base "$BASE_REF" --head HEAD --url "$TARGET_URL"
else
  echo "[ProofGate] No local server listening at $TARGET_URL — running static/AST/anti-cheat/supply-chain checks (runtime checks UNVERIFIED)."
  $PG_BIN check --base "$BASE_REF" --head HEAD --skip-browser
fi
`;
}

export function runInitWizard(
  repoPath: string,
  opts: { force?: boolean; installHook?: boolean } = {}
): InitResult {
  const detection = detectRepoStack(repoPath);
  const configPath = path.join(repoPath, "proofgate.json");
  const workflowDir = path.join(repoPath, ".github", "workflows");
  const workflowPath = path.join(workflowDir, "proofgate.yml");
  const hookDir = path.join(repoPath, ".githooks");
  const hookPath = path.join(hookDir, "pre-push");

  let configWritten = false;
  if (!fs.existsSync(configPath) || opts.force) {
    fs.writeFileSync(configPath, renderStarterConfig(detection), "utf8");
    configWritten = true;
  }

  let workflowWritten = false;
  if (!fs.existsSync(workflowPath) || opts.force) {
    fs.mkdirSync(workflowDir, { recursive: true });
    fs.writeFileSync(workflowPath, renderStarterWorkflow(detection), "utf8");
    workflowWritten = true;
  }

  let hookWritten = false;
  let hookActivated = false;
  if (opts.installHook) {
    if (!fs.existsSync(hookPath) || opts.force) {
      fs.mkdirSync(hookDir, { recursive: true });
      fs.writeFileSync(hookPath, renderPrePushHook(detection), { encoding: "utf8", mode: 0o755 });
      hookWritten = true;
    }
    // Activate core.hooksPath automatically inside git repos ONLY when no custom hooksPath
    // and no existing active non-sample hooks exist in .git/hooks (avoids displacing Husky / Git LFS / pre-commit).
    if (fs.existsSync(path.join(repoPath, ".git"))) {
      const gitHooksDir = path.join(repoPath, ".git", "hooks");
      let hasExistingHooks = false;
      try {
        if (fs.existsSync(gitHooksDir)) {
          hasExistingHooks = fs
            .readdirSync(gitHooksDir)
            .some((name) => !name.endsWith(".sample") && !name.startsWith("."));
        }
      } catch {
        hasExistingHooks = false;
      }
      if (!hasExistingHooks) {
        try {
          const existingHooksPath = execFileSync("git", ["-C", repoPath, "config", "--local", "--get", "core.hooksPath"], {
            encoding: "utf8",
            stdio: ["ignore", "pipe", "ignore"],
          }).trim();
          if (!existingHooksPath || existingHooksPath === ".githooks") {
            execFileSync("git", ["-C", repoPath, "config", "--local", "core.hooksPath", ".githooks"], { stdio: "ignore" });
            hookActivated = true;
          }
        } catch {
          try {
            execFileSync("git", ["-C", repoPath, "config", "--local", "core.hooksPath", ".githooks"], { stdio: "ignore" });
            hookActivated = true;
          } catch {
            // ignore non-writable git config
          }
        }
      }
    }
  }

  return {
    detection,
    configPath,
    workflowPath,
    hookPath,
    configWritten,
    workflowWritten,
    hookWritten,
    hookActivated,
  };
}
