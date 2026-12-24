import readline from "node:readline";
import path from "node:path";
import os from "node:os";
import { analyzeSemanticRepoDiff } from "../graph/index.js";
import {
  probeCrossTenantIdor,
  probeMalformedInputs,
  probeUnauthenticatedApiRoutes,
} from "../verifier/apiProber.js";
import { verifyRoutesWithBrowserEngine } from "../verifier/browserEngine.js";
import { computeVerdict } from "../reportGenerator.js";
import type { ProofPacket, RouteImpact } from "../types.js";

export interface AgentSummaryOutput {
  verdict: ProofPacket["verdict"];
  summary: string;
  blockers: Array<{ kind: string; location: string; detail: string; repro?: string }>;
  warnings: Array<{ kind: string; location: string; detail: string }>;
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

  for (const r of packet.routes) {
    if (r.tracePath) tracePaths.push(r.tracePath);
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

  return {
    verdict: packet.verdict,
    summary: packet.summary,
    blockers,
    warnings,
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

/**
 * Minimal, zero-dependency JSON-RPC 2.0 stdio MCP server (`proofgate mcp`)
 * allowing AI coding agents (Claude Code, Codex, Cursor, Antigravity) to
 * self-verify their branch before opening a PR.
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
          serverInfo: { name: "proofgate", version: "0.4.0" },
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
                "Run deterministic PR Proof-of-Work verification (AST impact graph, test-weakening check, SQL migration safety, optional live Chromium + auth/500-fuzz probes) and return structured blockers, warnings, unverified surface, and repros.",
              inputSchema: {
                type: "object",
                properties: {
                  repo: { type: "string", description: "Absolute path to git repo" },
                  base: { type: "string", description: "Base ref (default HEAD~1)" },
                  head: { type: "string", description: "Head ref or WORKTREE (default WORKTREE)" },
                  url: { type: "string", description: "Optional live local URL for browser + API boundary verification" },
                  loginEmail: { type: "string", description: "Optional email to sign in before auditing" },
                },
                required: ["repo"],
              },
            },
            {
              name: "proofgate_unverified_surface",
              description:
                "Analyze a git diff and return the exact AST-traced routes, discovered API endpoints, static/test-weakening findings, and unverified changed files with 0 live hits.",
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
          ],
        },
      });
      return;
    }

    if (req.method === "tools/call") {
      try {
        const params = (req.params || {}) as { name?: string; arguments?: Record<string, string> };
        const args = params.arguments || {};
        const repo = path.resolve(args.repo || process.cwd());
        const base = args.base || "HEAD~1";
        const head = args.head || "WORKTREE";

        if (params.name === "proofgate_unverified_surface") {
          const diff = analyzeSemanticRepoDiff(repo, base, head, {});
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

        if (params.name === "proofgate_check") {
          const startedAt = Date.now();
          const config = args.loginEmail ? { login: { url: "/", email: args.loginEmail } } : {};
          const diff = analyzeSemanticRepoDiff(repo, base, head, config);
          let routes: ProofPacket["routes"] = [];
          let authProbes: ProofPacket["authProbes"] = [];
          let fuzzProbes: ProofPacket["fuzzProbes"] = [];
          let idorProbes: ProofPacket["idorProbes"] = [];

          if (args.url) {
            const outDir = path.join(os.tmpdir(), `proofgate-mcp-${Date.now()}`);
            const targets: RouteImpact[] =
              diff.routeImpacts.length > 0
                ? diff.routeImpacts
                : [{ route: "/", source: "default", impactChains: [], changedFiles: [] }];
            const bOut = await verifyRoutesWithBrowserEngine(args.url, targets, outDir, config);
            routes = bOut.routes;
            authProbes = await probeUnauthenticatedApiRoutes(args.url, diff.changedApiRoutes, config);
            fuzzProbes = await probeMalformedInputs(args.url, diff.changedApiRoutes, bOut.ownerCookieHeader);
            idorProbes = await probeCrossTenantIdor(args.url, bOut.ownerCookieHeader, bOut.secondUserCookieHeader, config);
          }

          const partial = {
            generatedAt: new Date().toISOString(),
            baseUrl: args.url || "(static-only)",
            durationMs: Date.now() - startedAt,
            diff,
            authProbes,
            fuzzProbes,
            idorProbes,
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
