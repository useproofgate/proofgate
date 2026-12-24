#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { analyzeSemanticRepoDiff } from "./graph/index.js";
import {
  probeCrossTenantIdor,
  probeMalformedInputs,
  probeUnauthenticatedApiRoutes,
} from "./verifier/apiProber.js";
import { verifyRoutesWithBrowserEngine } from "./verifier/browserEngine.js";
import { computeVerdict, writeProofPacket } from "./reportGenerator.js";
import { emitPlaywrightSpec } from "./specEmitter.js";
import type { ProofGateConfig, ProofPacket, RouteImpact } from "./types.js";

interface CliOpts {
  repo: string;
  base: string;
  head: string;
  url: string;
  baseUrl?: string;
  out: string;
  routes: string[];
  loginEmail?: string;
  loginUrl?: string;
  secondLoginEmail?: string;
  secondLoginUrl?: string;
  configPath?: string;
  emitPlaywright?: string;
  stormThreshold?: number;
  skipBrowser: boolean;
}

function parseArgs(argv: string[]): { cmd: string; opts: CliOpts } {
  const cmd = argv[0] && !argv[0].startsWith("-") ? argv[0] : "check";
  const start = argv[0] === cmd ? 1 : 0;
  const opts: CliOpts = {
    repo: process.cwd(),
    base: "HEAD~1",
    head: "HEAD",
    url: "",
    out: path.join(process.cwd(), "proofgate-report"),
    routes: [],
    skipBrowser: false,
  };

  for (let i = start; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i] ?? "";
    if (a === "--repo") opts.repo = path.resolve(next());
    else if (a === "--base") opts.base = next();
    else if (a === "--head") opts.head = next();
    else if (a === "--url") opts.url = next();
    else if (a === "--base-url") opts.baseUrl = next();
    else if (a === "--out") opts.out = path.resolve(next());
    else if (a === "--routes") opts.routes = next().split(",").map((s) => s.trim()).filter(Boolean);
    else if (a === "--login-email") opts.loginEmail = next();
    else if (a === "--login-url") opts.loginUrl = next();
    else if (a === "--second-login-email") opts.secondLoginEmail = next();
    else if (a === "--second-login-url") opts.secondLoginUrl = next();
    else if (a === "--storm-threshold") opts.stormThreshold = Number(next()) || undefined;
    else if (a === "--config") opts.configPath = path.resolve(next());
    else if (a === "--emit-playwright") opts.emitPlaywright = path.resolve(next());
    else if (a === "--skip-browser") opts.skipBrowser = true;
    else if (a === "--help" || a === "-h") {
      console.log(`ProofGate — Deterministic PR Proof-of-Work Engine

Usage:
  proofgate check --url http://127.0.0.1:4400 [options]

Options:
  --repo <path>                Git repository path (default: cwd)
  --base <ref>                 Base git ref (default: HEAD~1)
  --head <ref>                 Head git ref or WORKTREE (default: HEAD)
  --url <url>                  Live head/preview URL to verify
  --base-url <url>             Optional base URL for Before-vs-After pixel diffing
  --routes <r1,r2>             Explicit routes to verify (otherwise traced via AST import graph)
  --login-email <email>        Primary user email to sign in via login form
  --login-url <path>           Login route path (default: /)
  --second-login-email <email> Secondary user email for cross-tenant IDOR verification
  --second-login-url <path>    Secondary login route path (default: /)
  --storm-threshold <n>        Requests per 3s to flag as network storm (default: 10)
  --config <path>              Path to proofgate.json
  --out <dir>                  Output directory (default: ./proofgate-report)
  --emit-playwright <path>     Export verified flows as a portable Playwright .spec.ts file
  --skip-browser               Run AST/static invariants only`);
      process.exit(0);
    }
  }
  return { cmd, opts };
}

function loadConfig(repoPath: string, explicitPath?: string): ProofGateConfig {
  const candidate = explicitPath || path.join(repoPath, "proofgate.json");
  if (fs.existsSync(candidate)) {
    return JSON.parse(fs.readFileSync(candidate, "utf8")) as ProofGateConfig;
  }
  return {};
}

export async function runProofGate(argv: string[]): Promise<ProofPacket> {
  const startedAt = Date.now();
  const { cmd, opts } = parseArgs(argv);
  if (cmd !== "check") {
    throw new Error(`Unknown command "${cmd}". Run: proofgate check --help`);
  }

  const config = loadConfig(opts.repo, opts.configPath);
  if (opts.loginEmail) {
    config.login = {
      ...(config.login ?? {}),
      email: opts.loginEmail,
      url: opts.loginUrl || config.login?.url || "/",
    };
  }
  if (opts.secondLoginEmail) {
    config.secondLogin = {
      ...(config.secondLogin ?? {}),
      email: opts.secondLoginEmail,
      url: opts.secondLoginUrl || config.secondLogin?.url || config.login?.url || "/",
    };
  }
  if (opts.stormThreshold) {
    config.stormThreshold = opts.stormThreshold;
  }
  const compareBaseUrl = opts.baseUrl || config.baseUrl;

  console.log(`Building AST Semantic Change Graph (${opts.base}..${opts.head}) in ${opts.repo}...`);
  const diff = analyzeSemanticRepoDiff(opts.repo, opts.base, opts.head, config);
  console.log(
    `  ${diff.files.length} files (+${diff.totalAdded}/-${diff.totalRemoved}), ${diff.findings.length} AST/static finding(s), ${diff.changedApiRoutes.length} API route(s), ${diff.routeImpacts.length} AST-traced UI route(s)`
  );

  const routeTargets: RouteImpact[] = [];
  const seenRoutes = new Set<string>();
  const impactByRoute = new Map(diff.routeImpacts.map((r) => [r.route, r]));

  for (const r of [...opts.routes, ...(config.routes ?? [])]) {
    if (!seenRoutes.has(r)) {
      seenRoutes.add(r);
      const existing = impactByRoute.get(r);
      routeTargets.push({
        route: r,
        source: existing ? "ast-graph" : "config",
        impactChains: existing?.impactChains ?? [],
        changedFiles: existing?.changedFiles ?? [],
      });
    }
  }
  for (const impact of diff.routeImpacts) {
    if (!seenRoutes.has(impact.route)) {
      seenRoutes.add(impact.route);
      routeTargets.push(impact);
    }
  }
  if (routeTargets.length === 0 && opts.url) {
    routeTargets.push({ route: "/", source: "default", impactChains: [], changedFiles: [] });
  }

  let authProbes: ProofPacket["authProbes"] = [];
  let fuzzProbes: ProofPacket["fuzzProbes"] = [];
  let idorProbes: ProofPacket["idorProbes"] = [];
  let routes: ProofPacket["routes"] = [];

  if (!opts.skipBrowser && opts.url) {
    console.log(
      `Auditing ${routeTargets.length} route(s) in headless Chromium${compareBaseUrl ? ` (with Before/After visual diff vs ${compareBaseUrl})` : ""}...`
    );
    const browserOut = await verifyRoutesWithBrowserEngine(
      opts.url,
      routeTargets,
      opts.out,
      config,
      compareBaseUrl
    );
    routes = browserOut.routes;

    const protectedCount = diff.changedApiRoutes.filter((r) => r.likelyProtected).length;
    console.log(`Running API Boundary Proofs (${protectedCount} auth probe(s) + malformed-input 500 fuzzer)...`);
    authProbes = await probeUnauthenticatedApiRoutes(opts.url, diff.changedApiRoutes, config);
    fuzzProbes = await probeMalformedInputs(opts.url, diff.changedApiRoutes, browserOut.ownerCookieHeader);
    if (config.idorProbes && config.idorProbes.length > 0 && browserOut.secondUserCookieHeader) {
      console.log(`Running ${config.idorProbes.length} cross-tenant IDOR isolation probe(s)...`);
      idorProbes = await probeCrossTenantIdor(
        opts.url,
        browserOut.ownerCookieHeader,
        browserOut.secondUserCookieHeader,
        config
      );
    }
  }

  const partial = {
    generatedAt: new Date().toISOString(),
    baseUrl: opts.url || "(static-only)",
    compareBaseUrl,
    durationMs: Date.now() - startedAt,
    diff,
    authProbes,
    fuzzProbes,
    idorProbes,
    routes,
  };
  const { verdict, summary } = computeVerdict(partial);
  const packet: ProofPacket = { ...partial, verdict, summary };

  if (opts.emitPlaywright) {
    packet.emittedSpecPath = emitPlaywrightSpec(opts.emitPlaywright, packet);
  }

  const out = writeProofPacket(opts.out, packet);
  console.log(`\nProofGate Verdict: ${verdict}`);
  console.log(`  ${summary}`);
  console.log(`  Markdown PR comment: ${out.markdownPath}`);
  console.log(`  Visual Proof Packet: ${out.htmlPath}`);
  if (packet.emittedSpecPath) {
    console.log(`  Playwright Spec:     ${packet.emittedSpecPath}`);
  }

  return packet;
}

const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith("/cli.js") || process.argv[1].endsWith("/cli.ts"));

if (isDirectRun) {
  runProofGate(process.argv.slice(2))
    .then((packet) => {
      process.exit(packet.verdict === "BLOCK" ? 1 : 0);
    })
    .catch((err) => {
      console.error("ProofGate error:", err instanceof Error ? err.message : err);
      process.exit(2);
    });
}
