import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { fetchCloudInvariants } from "../cloud/uploader.js";
import { loadTrustedBasePolicy } from "../graph/basePolicy.js";
import { analyzeSemanticRepoDiff, getRepoUnifiedDiff, parseUnifiedDiffHunks } from "../graph/index.js";
import { pinInvariant } from "../graph/pinnedInvariants.js";
import { verifyAddedDependencies } from "../graph/supplyChain.js";
import { computeVerdict } from "../reportGenerator.js";
import type { ProofGateConfig, ProofPacket, RouteImpact, VerificationLedger } from "../types.js";
import {
  probeCrossTenantIdor,
  probeMalformedInputs,
  probeUnauthenticatedApiRoutes,
} from "../verifier/apiProber.js";
import { verifyRoutesWithBrowserEngine } from "../verifier/browserEngine.js";
import { runChangedLineMutationGate } from "../verifier/mutationGate.js";
import { runPostgresMigrationDryRun } from "../verifier/postgresDryRun.js";
import { runSmokeCanary } from "../verifier/smokeCanary.js";

export interface AgentSummaryOutput {
  verdict: ProofPacket["verdict"];
  summary: string;
  ledger?: VerificationLedger;
  triage: {
    anythingBroken: boolean;
    cheatyOrRisky: boolean;
    visuallyChangedRoutes: Array<{ route: string; diffPercent: number }>;
    blindSpotCount: number;
  };
  blockers: Array<{ kind: string; location: string; detail: string; repro?: string }>;
  warnings: Array<{ kind: string; location: string; detail: string }>;
  moneyPaths: Array<{ name: string; passed: boolean; failedStep?: string; error?: string }>;
  mutations?: ProofPacket["mutations"];
  migrationDryRuns?: ProofPacket["migrationDryRuns"];
  unverifiedSurface: Array<{ path: string; added: number; removed: number; reason: string }>;
  tracePaths: string[];
  verifiedRoutes: string[];
}

export function formatAgentJson(packet: ProofPacket): AgentSummaryOutput {
  const blockers: AgentSummaryOutput["blockers"] = [];
  const warnings: AgentSummaryOutput["warnings"] = [];
  const tracePaths: string[] = [];

  for (const f of packet.diff.findings) {
    const item = {
      kind: f.category,
      location: f.line ? `${f.file}:${f.line}` : f.file,
      detail: `${f.title} — ${f.detail}`,
    };
    if (f.severity === "blocker") blockers.push(item);
    else if (f.severity === "warning") warnings.push(item);
  }

  for (const m of packet.moneyPaths ?? []) {
    if (!m.passed) {
      blockers.push({
        kind: "money-path",
        location: `${m.name} -> ${m.failedStep?.target || "step"}`,
        detail: m.failedStep?.error || "Money path regression",
      });
    }
  }

  for (const p of packet.authProbes) {
    if (!p.passed) {
      blockers.push({ kind: "auth-probe", location: `${p.method} ${p.path}`, detail: p.note, repro: p.curlRepro });
    }
  }
  for (const f of packet.fuzzProbes) {
    if (!f.passed) {
      blockers.push({ kind: "fuzz-probe", location: `${f.method} ${f.path}`, detail: f.note, repro: f.curlRepro });
    }
  }
  for (const p of packet.idorProbes) {
    if (!p.passed) {
      blockers.push({ kind: "idor-probe", location: `${p.method} ${p.path}`, detail: p.note, repro: p.curlRepro });
    }
  }

  const visuallyChangedRoutes: Array<{ route: string; diffPercent: number }> = [];
  for (const r of packet.routes) {
    if (r.tracePath) tracePaths.push(r.tracePath);
    if (r.desktop.visualDiff?.changed) {
      visuallyChangedRoutes.push({ route: r.route, diffPercent: r.desktop.visualDiff.diffPercent });
    }
    for (const vp of [r.desktop, r.mobile]) {
      if (vp.horizontalOverflowPx > 0) {
        blockers.push({ kind: "layout-overflow", location: `${r.route} (${vp.viewport})`, detail: `${vp.horizontalOverflowPx}px horizontal overflow` });
      }
      for (const s of vp.networkStorms) {
        blockers.push({ kind: "network-storm", location: `${r.route} (${vp.viewport})`, detail: `${s.method} ${s.pathname} fired ${s.count}x in ${s.windowMs}ms` });
      }
      for (const e of vp.consoleErrors) {
        blockers.push({ kind: "console-error", location: `${r.route} (${vp.viewport})`, detail: e });
      }
      for (const e of vp.pageErrors) {
        blockers.push({ kind: "page-error", location: `${r.route} (${vp.viewport})`, detail: e });
      }
      for (const n of vp.networkIssues) {
        blockers.push({ kind: "http-error", location: `${r.route} (${vp.viewport})`, detail: `HTTP ${n.status} ${n.method} ${n.url}` });
      }
      if (vp.unlabeledIconButtons > 0) {
        warnings.push({ kind: "a11y", location: `${r.route} (${vp.viewport})`, detail: `${vp.unlabeledIconButtons} unlabeled icon button(s)` });
      }
    }
    if (r.mobile.smallTapTargets > 0) {
      warnings.push({ kind: "mobile-tap", location: r.route, detail: `${r.mobile.smallTapTargets} button(s) under 30px tall` });
    }
  }

  const cheatyOrRisky = packet.diff.findings.some(
    (f) => f.severity === "blocker" || f.category === "anticheat" || f.category === "invariant" || f.category === "security" || f.category === "auth"
  );
  const anythingBroken =
    packet.routes.some((r) => !r.passed) ||
    (packet.moneyPaths ?? []).some((m) => !m.passed) ||
    packet.authProbes.some((p) => !p.passed) ||
    packet.fuzzProbes.some((p) => !p.passed) ||
    packet.idorProbes.some((p) => !p.passed);

  return {
    verdict: packet.verdict,
    summary: packet.summary,
    ledger: packet.ledger,
    triage: {
      anythingBroken,
      cheatyOrRisky,
      visuallyChangedRoutes,
      blindSpotCount: (packet.diff.unverifiedFiles ?? []).length,
    },
    blockers,
    warnings,
    moneyPaths: (packet.moneyPaths ?? []).map((m) => ({
      name: m.name,
      passed: m.passed,
      failedStep: m.failedStep?.target,
      error: m.failedStep?.error,
    })),
    mutations: packet.mutations,
    migrationDryRuns: packet.migrationDryRuns,
    unverifiedSurface: packet.diff.unverifiedFiles ?? [],
    tracePaths,
    verifiedRoutes: packet.routes.map((r) => r.route),
  };
}

interface JsonRpcReq {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

function getPackageVersion(): string {
  try {
    const pkgPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../package.json");
    const parsed = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as { version?: string };
    return parsed.version || "0.3.0";
  } catch {
    return "0.3.0";
  }
}

const MCP_SERVER_VERSION = getPackageVersion();

/**
 * Zero-dependency JSON-RPC 2.0 stdio MCP server (`proofgate mcp`)
 * powering the autonomous agent self-healing loop before code hits `main`.
 */
export function startMcpStdioServer(): void {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

  const send = (msg: Record<string, unknown>) => {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", ...msg }) + "\n");
  };

  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let req: JsonRpcReq;
    try {
      req = JSON.parse(trimmed) as JsonRpcReq;
    } catch {
      return;
    }

    const id = req.id ?? null;

    if (req.method === "initialize") {
      send({
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "proofgate", version: MCP_SERVER_VERSION },
        },
      });
      return;
    }

    if (req.method === "notifications/initialized") {
      return;
    }

    if (req.method === "tools/list") {
      send({
        id,
        result: {
          tools: [
            {
              name: "proofgate_check",
              description:
                "Autonomous pre-push self-healing check (Anti-Cheat integrity, env drift, pinned invariants, SQL safety, living money paths, live Chromium + auth/500-fuzz probes). Defaults to head=WORKTREE and returns a deterministic 4-signal triage + agent-json failure packet.",
              inputSchema: {
                type: "object",
                properties: {
                  repo: { type: "string", description: "Absolute path to git repo" },
                  base: { type: "string", description: "Base ref (default HEAD~1)" },
                  head: { type: "string", description: "Head ref or WORKTREE (default WORKTREE)" },
                  url: { type: "string", description: "Optional live local URL for browser, money-path & API verification" },
                  loginEmail: { type: "string", description: "Optional email to sign in before auditing" },
                  mutate: { type: "boolean", description: "Run Differential Changed-Line Mutation Gate against project test suite" },
                  pgUrl: { type: "string", description: "Optional Postgres DSN for live disposable-schema migration dry-run" },
                },
                required: ["repo"],
              },
            },
            {
              name: "proofgate_unverified_surface",
              description:
                "Analyze a git diff and return AST-traced routes, anti-cheat & pinned-invariant findings, and unverified changed files with 0 runtime hits.",
              inputSchema: {
                type: "object",
                properties: {
                  repo: { type: "string" },
                  base: { type: "string" },
                  head: { type: "string" },
                },
                required: ["repo"],
              },
            },
            {
              name: "proofgate_smoke",
              description:
                "Run a fast post-deploy production canary checking /healthz, /readyz, HTTPS/HSTS, live Chromium routes, 0 console errors, and 0 broken asset chunks.",
              inputSchema: {
                type: "object",
                properties: {
                  url: { type: "string", description: "Live production app URL" },
                  siteUrl: { type: "string", description: "Optional marketing site URL" },
                  routes: { type: "array", items: { type: "string" } },
                },
                required: ["url"],
              },
            },
            {
              name: "proofgate_pin_invariant",
              description:
                "Lock a permanent 'Never Regress Twice' invariant into .proofgate/invariants.json so future agent runs can never reintroduce a fixed bug.",
              inputSchema: {
                type: "object",
                properties: {
                  repo: { type: "string" },
                  title: { type: "string" },
                  pattern: { type: "string", description: "JavaScript RegExp pattern to forbid or require" },
                  kind: { type: "string", enum: ["forbid-regex", "require-regex"] },
                  severity: { type: "string", enum: ["blocker", "warning"] },
                  fileGlob: { type: "string", description: "Optional file glob like web/src/**" },
                  detail: { type: "string" },
                },
                required: ["repo", "title", "pattern"],
              },
            },
          ],
        },
      });
      return;
    }

    if (req.method === "tools/call") {
      try {
        const params = (req.params || {}) as { name?: string; arguments?: Record<string, unknown> };
        const args = params.arguments || {};
        const repo = path.resolve(String(args.repo || process.cwd()));
        const base = String(args.base || "HEAD~1");
        const head = String(args.head || "WORKTREE");

        if (params.name === "proofgate_unverified_surface") {
          const diff = analyzeSemanticRepoDiff(repo, base, head);
          send({
            id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify(
                    {
                      inferredUiRoutes: diff.inferredUiRoutes,
                      changedApiRoutes: diff.changedApiRoutes,
                      findings: diff.findings,
                      unverifiedSurface: diff.unverifiedFiles,
                    },
                    null,
                    2
                  ),
                },
              ],
            },
          });
          return;
        }

        if (params.name === "proofgate_smoke") {
          const smokeRes = await runSmokeCanary({
            targetUrl: String(args.url || ""),
            siteUrl: args.siteUrl ? String(args.siteUrl) : undefined,
            routes: Array.isArray(args.routes) ? args.routes.map(String) : undefined,
          });
          send({
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(smokeRes, null, 2) }],
            },
          });
          return;
        }

        if (params.name === "proofgate_pin_invariant") {
          const pinned = pinInvariant(repo, {
            title: String(args.title || ""),
            pattern: String(args.pattern || ""),
            kind: args.kind === "require-regex" ? "require-regex" : "forbid-regex",
            severity: args.severity === "warning" ? "warning" : "blocker",
            fileGlob: args.fileGlob ? String(args.fileGlob) : undefined,
            detail: args.detail ? String(args.detail) : undefined,
          });
          send({
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(pinned, null, 2) }],
            },
          });
          return;
        }

        if (params.name === "proofgate_check") {
          const startedAt = Date.now();
          // Always anchor policy to baseRef (never pass untrusted HEAD proofgate.json as explicitConfig!)
          const basePolicy = loadTrustedBasePolicy(repo, base, head);
          const config: ProofGateConfig = { ...basePolicy.trustedConfig };
          if (args.loginEmail) {
            config.login = { ...(config.login ?? {}), url: config.login?.url || "/", email: String(args.loginEmail) };
          }
          const cloudTok = process.env.PROOFGATE_TOKEN || "";
          const cloudUrl = process.env.PROOFGATE_CLOUD_URL || "https://app.useproofgate.dev";
          const cloudInvariants = cloudTok ? await fetchCloudInvariants({ cloudUrl, token: cloudTok }) : [];
          const diff = analyzeSemanticRepoDiff(repo, base, head, undefined, cloudInvariants);
          const unifiedDiff = getRepoUnifiedDiff(repo, base, head);
          const sc = await verifyAddedDependencies(unifiedDiff);
          if (sc.findings.length > 0) diff.findings.push(...sc.findings);

          const changedSqlFiles = diff.files
            .filter((f) => f.status !== "D" && /\.sql$/i.test(f.path))
            .map((f) => f.path);
          let migrationDryRuns: ProofPacket["migrationDryRuns"] = [];
          const pgUrl = args.pgUrl ? String(args.pgUrl) : process.env.PROOFGATE_DRY_RUN_DB_URL;
          if (changedSqlFiles.length > 0 && pgUrl) {
            const dryRun = runPostgresMigrationDryRun({
              repoPath: repo,
              baseRef: base,
              headRef: head,
              changedSqlFiles,
              pgUrl,
            });
            migrationDryRuns = dryRun.results;
            diff.findings.push(...dryRun.findings);
          }

          let mutations: ProofPacket["mutations"];
          if (Boolean(args.mutate) || config.mutationCheck) {
            const { addedLinesByFile } = parseUnifiedDiffHunks(unifiedDiff, diff.files, config);
            const mutOut = runChangedLineMutationGate({
              repoPath: repo,
              addedLinesByFile,
              testCommand: config.testCommand,
              headRef: head,
            });
            mutations = mutOut.result;
            diff.findings.push(...mutOut.findings);
          }

          let routes: ProofPacket["routes"] = [];
          let moneyPaths: ProofPacket["moneyPaths"] = [];
          let authProbes: ProofPacket["authProbes"] = [];
          let fuzzProbes: ProofPacket["fuzzProbes"] = [];
          let idorProbes: ProofPacket["idorProbes"] = [];

          if (args.url) {
            const url = String(args.url);
            const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-mcp-"));
            try {
              const seen = new Set<string>();
              const impactByRoute = new Map(diff.routeImpacts.map((r) => [r.route, r]));
              const targets: RouteImpact[] = [];
              for (const r of config.routes ?? []) {
                if (!seen.has(r)) {
                  seen.add(r);
                  const ex = impactByRoute.get(r);
                  targets.push({
                    route: r,
                    source: ex ? "ast-graph" : "config",
                    impactChains: ex?.impactChains ?? [],
                    changedFiles: ex?.changedFiles ?? [],
                  });
                }
              }
              for (const imp of diff.routeImpacts) {
                if (!seen.has(imp.route)) {
                  seen.add(imp.route);
                  targets.push(imp);
                }
              }
              if (targets.length === 0) {
                targets.push({ route: "/", source: "default", impactChains: [], changedFiles: [] });
              }
              const bOut = await verifyRoutesWithBrowserEngine(url, targets, outDir, config);
              routes = bOut.routes;
              moneyPaths = bOut.moneyPaths;
              authProbes = await probeUnauthenticatedApiRoutes(url, diff.changedApiRoutes, config);
              fuzzProbes = await probeMalformedInputs(url, diff.changedApiRoutes, bOut.ownerCookieHeader);
              idorProbes = await probeCrossTenantIdor(url, bOut.ownerCookieHeader, bOut.secondUserCookieHeader, config);
            } finally {
              fs.rmSync(outDir, { recursive: true, force: true });
            }
          }

          const partial = {
            generatedAt: new Date().toISOString(),
            baseUrl: args.url ? String(args.url) : "(static-only)",
            durationMs: Date.now() - startedAt,
            diff,
            authProbes,
            fuzzProbes,
            idorProbes,
            moneyPaths,
            mutations,
            migrationDryRuns,
            routes,
          };
          const packet: ProofPacket = { ...partial, ...computeVerdict(partial) };
          send({
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(formatAgentJson(packet), null, 2) }],
            },
          });
          return;
        }

        send({ id, error: { code: -32601, message: `Unknown tool ${params.name}` } });
      } catch (err) {
        send({
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }],
          },
        });
      }
      return;
    }

    if (id !== null) {
      send({ id, error: { code: -32601, message: `Method not found: ${req.method}` } });
    }
  });
}
