#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { analyzeRepoDiff } from "./diffAnalyzer.js";
import { probeUnauthenticatedApiRoutes, verifyRoutesInBrowser } from "./browserVerifier.js";
import { computeVerdict, writeProofPacket } from "./reportGenerator.js";
import { emitPlaywrightSpec } from "./specEmitter.js";
import type { ProofGateConfig, ProofPacket } from "./types.js";

interface CliOpts {
  repo: string;
  base: string;
  head: string;
  url: string;
  out: string;
  routes: string[];
  loginEmail?: string;
  loginUrl?: string;
  configPath?: string;
  emitPlaywright?: string;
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
    else if (a === "--out") opts.out = path.resolve(next());
    else if (a === "--routes") opts.routes = next().split(",").map((s) => s.trim()).filter(Boolean);
    else if (a === "--login-email") opts.loginEmail = next();
    else if (a === "--login-url") opts.loginUrl = next();
    else if (a === "--config") opts.configPath = path.resolve(next());
    else if (a === "--emit-playwright") opts.emitPlaywright = path.resolve(next());
    else if (a === "--skip-browser") opts.skipBrowser = true;
    else if (a === "--help" || a === "-h") {
      console.log(`ProofGate — Deterministic PR Proof-of-Work CLI

Usage:
  proofgate check --url http://127.0.0.1:4400 [options]

Options:
  --repo <path>              Git repository path (default: cwd)
  --base <ref>               Base git ref (default: HEAD~1)
  --head <ref>               Head git ref (default: HEAD)
  --url <url>                Live local or preview URL to verify
  --routes <r1,r2>           Explicit routes to verify (otherwise auto-inferred from git diff)
  --login-email <email>      Email to sign in via login form before auditing routes
  --login-url <path>         Login route path (default: /)
  --config <path>            Path to proofgate.json
  --out <dir>                Output directory (default: ./proofgate-report)
  --emit-playwright <path>   Export verified flows as a portable Playwright .spec.ts file
  --skip-browser             Run static diff/security invariants only`);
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

async function main() {
  const startedAt = Date.now();
  const { cmd, opts } = parseArgs(process.argv.slice(2));
  if (cmd !== "check") {
    console.error(`Unknown command "${cmd}". Run: proofgate check --help`);
    process.exit(2);
  }

  const config = loadConfig(opts.repo, opts.configPath);
  if (opts.loginEmail) {
    config.login = {
      ...(config.login ?? {}),
      email: opts.loginEmail,
      url: opts.loginUrl || config.login?.url || "/",
    };
  }

  console.log(`Analyzing git diff (${opts.base}..${opts.head}) in ${opts.repo}...`);
  const diff = analyzeRepoDiff(opts.repo, opts.base, opts.head, config);
  console.log(
    `  ${diff.files.length} files (+${diff.totalAdded}/-${diff.totalRemoved}), ${diff.findings.length} static finding(s), ${diff.changedApiRoutes.length} API route(s), ${diff.inferredUiRoutes.length} inferred UI route(s)`
  );

  const routeTargets: Array<{ route: string; source: "diff-inferred" | "config" | "default" }> = [];
  const seenRoutes = new Set<string>();
  for (const r of opts.routes) {
    if (!seenRoutes.has(r)) {
      seenRoutes.add(r);
      routeTargets.push({ route: r, source: "config" });
    }
  }
  for (const r of config.routes ?? []) {
    if (!seenRoutes.has(r)) {
      seenRoutes.add(r);
      routeTargets.push({ route: r, source: "config" });
    }
  }
  for (const r of diff.inferredUiRoutes) {
    if (!seenRoutes.has(r)) {
      seenRoutes.add(r);
      routeTargets.push({ route: r, source: "diff-inferred" });
    }
  }
  if (routeTargets.length === 0 && opts.url) {
    routeTargets.push({ route: "/", source: "default" });
  }

  let authProbes: ProofPacket["authProbes"] = [];
  let routes: ProofPacket["routes"] = [];

  if (!opts.skipBrowser && opts.url) {
    console.log(`Probing ${diff.changedApiRoutes.filter((r) => r.likelyProtected).length} protected API route(s) without auth...`);
    authProbes = await probeUnauthenticatedApiRoutes(opts.url, diff.changedApiRoutes, config);

    console.log(`Auditing ${routeTargets.length} route(s) in headless Chromium (Desktop + Mobile)...`);
    routes = await verifyRoutesInBrowser(opts.url, routeTargets, opts.out, config);
  }

  const partial = {
    generatedAt: new Date().toISOString(),
    baseUrl: opts.url || "(static-only)",
    durationMs: Date.now() - startedAt,
    diff,
    authProbes,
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

  process.exit(verdict === "BLOCK" ? 1 : 0);
}

main().catch((err) => {
  console.error("ProofGate error:", err instanceof Error ? err.message : err);
  process.exit(2);
});
