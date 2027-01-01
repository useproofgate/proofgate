#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { fetchCloudInvariants, renderHostedThumbnailsMarkdown, uploadCanaryToCloud, uploadProofPacketToCloud } from "./cloud/uploader.js";
import { upsertGitHubPrComment } from "./github/comment.js";
import { loadTrustedBasePolicy } from "./graph/basePolicy.js";
import { analyzeSemanticRepoDiff, getRepoUnifiedDiff, parseUnifiedDiffHunks } from "./graph/index.js";
import { loadPinnedInvariants, pinInvariant, removePinnedInvariant } from "./graph/pinnedInvariants.js";
import { verifyAddedDependencies } from "./graph/supplyChain.js";
import { runInitWizard } from "./init/initWizard.js";
import { formatAgentJson, startMcpStdioServer } from "./mcp/server.js";
import { computeVerdict, renderMarkdownReport, renderTriageSummary, writeProofPacket } from "./reportGenerator.js";
import { emitPlaywrightSpec } from "./specEmitter.js";
import type { MoneyPathStep, ProofGateConfig, ProofPacket, RouteImpact } from "./types.js";
import {
  probeCrossTenantIdor,
  probeMalformedInputs,
  probeUnauthenticatedApiRoutes,
} from "./verifier/apiProber.js";
import { verifyRoutesWithBrowserEngine } from "./verifier/browserEngine.js";
import { saveMoneyPathToConfig } from "./verifier/moneyPaths.js";
import { runChangedLineMutationGate } from "./verifier/mutationGate.js";
import { runPostgresMigrationDryRun } from "./verifier/postgresDryRun.js";
import { runSmokeCanary } from "./verifier/smokeCanary.js";

interface CliOpts {
  repo: string;
  base: string;
  head: string;
  url: string;
  siteUrl?: string;
  baseUrl?: string;
  out: string;
  routes: string[];
  healthPaths: string[];
  loginEmail?: string;
  loginUrl?: string;
  secondLoginEmail?: string;
  secondLoginUrl?: string;
  configPath?: string;
  emitPlaywright?: string;
  stormThreshold?: number;
  skipBrowser: boolean;
  skipSupplyChain: boolean;
  mutate: boolean;
  strict: boolean;
  testCommand?: string;
  pgUrl?: string;
  postPrComment: boolean;
  githubRepo?: string;
  prNumber?: number;
  prTitle?: string;
  artifactUrl?: string;
  upload: boolean;
  cloudUrl?: string;
  token?: string;
  slackWebhook?: string;
  format: "human" | "agent-json";
  force: boolean;
  installHook: boolean;
  // `pin` & `record` options
  title?: string;
  pattern?: string;
  glob?: string;
  severity?: "blocker" | "warning";
  kind?: "forbid-regex" | "require-regex";
  detail?: string;
  list: boolean;
  removeId?: string;
  name?: string;
  stepsJson?: string;
}

function printHelp(): void {
  console.log(`ProofGate — Autonomous Safety Net for Shipping Agent-Written Code

Commands:
  proofgate init [--repo <path>] [--hook] [--force]
      Initialize proofgate.json, .github/workflows/proofgate.yml, and optional .githooks/pre-push

  proofgate check --url http://127.0.0.1:4400 [options]
      Run Anti-Cheat guards, pinned invariants, Living Money Paths, AST/SQL gates, and live Chromium + API proofs

  proofgate mcp
      Start the zero-dep JSON-RPC 2.0 stdio MCP server for Claude Code, Codex, Cursor, and Antigravity

  proofgate smoke --url https://app.example.com [--site-url https://example.com] [--slack-webhook <url>]
      Run a 10-second post-deploy production canary (/healthz, /readyz, TLS/HSTS, live Chromium routes & assets)

  proofgate pin --title "..." --pattern "<regex>" [--glob "web/**"] [--severity blocker|warning]
      Lock a permanent "Never Regress Twice" invariant into .proofgate/invariants.json (also --list, --remove <id>)

  proofgate record --name "Checkout flow" --steps '[{"action":"goto","url":"/billing"},...]'
      Save a declarative Living Money Path into proofgate.json

Options (check):
  --repo <path>                Git repository path (default: cwd)
  --base <ref>                 Base git ref (default: HEAD~1)
  --head <ref>                 Head git ref or WORKTREE (default: HEAD)
  --url <url>                  Live head/preview URL to verify
  --base-url <url>             Optional base URL for Before-vs-After pixel diffing
  --routes <r1,r2>             Explicit routes to verify (otherwise traced via AST import graph)
  --format human|agent-json    Output compact 4-signal triage or structured agent-json
  --mutate                     Run Differential Changed-Line Mutation Gate against project test suite
  --test-cmd <cmd>             Explicit test command for --mutate (auto-detected if omitted)
  --pg-url <dsn>               Postgres DSN for live disposable-schema migration dry-run
  --upload                     Upload Proof Packet to ProofGate Cloud (uses PROOFGATE_TOKEN)
  --strict                     Exit with code 3 when verdict is UNVERIFIED (0 runtime checks ran)
  --skip-browser               Run Anti-Cheat / AST / SQL / Pinned Invariants only
  --skip-supply-chain          Skip live npm/PyPI/Go proxy slopsquatting check

Exit Codes:
  0  PASS or WARN (or UNVERIFIED without --strict)
  1  BLOCK (blocker finding, failed route/probe/money-path, surviving mutant, or failed PG dry-run)
  2  CLI usage or runtime error
  3  UNVERIFIED (only when --strict is set)`);
}

function parseArgs(argv: string[]): { cmd: string; opts: CliOpts } {
  const first = argv[0];
  const cmd = first && !first.startsWith("-") ? first : "check";
  const start = first === cmd ? 1 : 0;
  const opts: CliOpts = {
    repo: process.cwd(),
    base: "HEAD~1",
    head: "HEAD",
    url: "",
    out: path.join(process.cwd(), "proofgate-report"),
    routes: [],
    healthPaths: [],
    skipBrowser: false,
    skipSupplyChain: false,
    mutate: false,
    strict: false,
    postPrComment: false,
    upload: false,
    format: "human",
    force: false,
    installHook: false,
    list: false,
  };

  for (let i = start; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i] ?? "";
    if (a === "--repo") opts.repo = path.resolve(next());
    else if (a === "--base") opts.base = next();
    else if (a === "--head") opts.head = next();
    else if (a === "--url") opts.url = next();
    else if (a === "--site-url") opts.siteUrl = next();
    else if (a === "--base-url") opts.baseUrl = next();
    else if (a === "--out") opts.out = path.resolve(next());
    else if (a === "--routes") opts.routes = next().split(",").map((s) => s.trim()).filter(Boolean);
    else if (a === "--health") opts.healthPaths = next().split(",").map((s) => s.trim()).filter(Boolean);
    else if (a === "--login-email") opts.loginEmail = next();
    else if (a === "--login-url") opts.loginUrl = next();
    else if (a === "--second-login-email") opts.secondLoginEmail = next();
    else if (a === "--second-login-url") opts.secondLoginUrl = next();
    else if (a === "--storm-threshold") opts.stormThreshold = Number(next()) || undefined;
    else if (a === "--config") opts.configPath = path.resolve(next());
    else if (a === "--emit-playwright") opts.emitPlaywright = path.resolve(next());
    else if (a === "--skip-browser") opts.skipBrowser = true;
    else if (a === "--skip-supply-chain") opts.skipSupplyChain = true;
    else if (a === "--mutate") opts.mutate = true;
    else if (a === "--strict") opts.strict = true;
    else if (a === "--test-cmd") opts.testCommand = next();
    else if (a === "--pg-url") opts.pgUrl = next();
    else if (a === "--post-pr-comment") opts.postPrComment = true;
    else if (a === "--github-repo") opts.githubRepo = next();
    else if (a === "--pr-number") opts.prNumber = Number(next()) || undefined;
    else if (a === "--pr-title") opts.prTitle = next();
    else if (a === "--artifact-url") opts.artifactUrl = next();
    else if (a === "--upload") opts.upload = true;
    else if (a === "--cloud-url") opts.cloudUrl = next();
    else if (a === "--token") opts.token = next();
    else if (a === "--slack-webhook") opts.slackWebhook = next();
    else if (a === "--format") opts.format = next() === "agent-json" ? "agent-json" : "human";
    else if (a === "--force") opts.force = true;
    else if (a === "--hook") opts.installHook = true;
    else if (a === "--title") opts.title = next();
    else if (a === "--pattern") opts.pattern = next();
    else if (a === "--glob") opts.glob = next();
    else if (a === "--severity") opts.severity = next() === "warning" ? "warning" : "blocker";
    else if (a === "--kind") opts.kind = next() === "require-regex" ? "require-regex" : "forbid-regex";
    else if (a === "--detail") opts.detail = next();
    else if (a === "--list") opts.list = true;
    else if (a === "--remove") opts.removeId = next();
    else if (a === "--name") opts.name = next();
    else if (a === "--steps") opts.stepsJson = next();
    else if (a === "--help" || a === "-h") {
      printHelp();
      process.exit(0);
    } else if (a.startsWith("-")) {
      throw new Error(`Unknown flag "${a}". Run: proofgate --help`);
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

function detectPrNumberFromEnv(): number | undefined {
  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (!eventPath || !fs.existsSync(eventPath)) return undefined;
  try {
    const evt = JSON.parse(fs.readFileSync(eventPath, "utf8")) as {
      pull_request?: { number?: number };
      number?: number;
    };
    return evt.pull_request?.number ?? evt.number;
  } catch {
    return undefined;
  }
}

export async function runProofGate(argv: string[]): Promise<ProofPacket | null> {
  const startedAt = Date.now();
  const { cmd, opts } = parseArgs(argv);

  if (cmd === "mcp") {
    startMcpStdioServer();
    return null;
  }

  if (cmd === "init") {
    const res = runInitWizard(opts.repo, { force: opts.force, installHook: opts.installHook });
    console.log(`ProofGate initialized for ${opts.repo}`);
    console.log(`  Detected stack:  ${res.detection.stack.join(", ")}`);
    console.log(`  Detected routes: ${res.detection.detectedRoutes.join(", ")}`);
    console.log(`  Config:          ${res.configPath} (${res.configWritten ? "created" : "kept existing — use --force to overwrite"})`);
    console.log(`  GitHub Action:   ${res.workflowPath} (${res.workflowWritten ? "created" : "kept existing — use --force to overwrite"})`);
    if (opts.installHook) {
      const hookStatus = res.hookActivated
        ? "installed & activated (git config core.hooksPath .githooks)"
        : res.hookWritten
        ? "installed — activate with: git config core.hooksPath .githooks"
        : "kept existing";
      console.log(`  Pre-push hook:   ${res.hookPath} (${hookStatus})`);
    }
    console.log(`\nAutonomous Agent Loop:`);
    console.log(`  1. Register MCP server (Claude Code):  claude mcp add proofgate -- npx @useproofgate/cli mcp`);
    console.log(`  2. Run pre-push check locally:         npx @useproofgate/cli check --url http://127.0.0.1:${res.detection.defaultPort} --head WORKTREE`);
    console.log(`  3. Deeper checks (optional):           npx @useproofgate/cli check --head WORKTREE --mutate --pg-url "$PROOFGATE_DRY_RUN_DB_URL"`);
    return null;
  }

  if (cmd === "pin") {
    if (opts.list) {
      const list = loadPinnedInvariants(opts.repo);
      if (opts.format === "agent-json") {
        console.log(JSON.stringify({ invariants: list }, null, 2));
      } else if (list.length === 0) {
        console.log("No pinned invariants yet. Run: proofgate pin --title \"...\" --pattern \"...\"");
      } else {
        for (const inv of list) {
          console.log(`  ${inv.id}  [${inv.severity.toUpperCase()} · ${inv.kind}]  ${inv.title}  /${inv.pattern}/${inv.fileGlob ? ` (${inv.fileGlob})` : ""}`);
        }
      }
      return null;
    }
    if (opts.removeId) {
      const removed = removePinnedInvariant(opts.repo, opts.removeId);
      if (!removed) throw new Error(`Invariant ${opts.removeId} not found.`);
      console.log(`Removed pinned invariant ${opts.removeId}`);
      return null;
    }
    if (!opts.title || !opts.pattern) {
      throw new Error("proofgate pin requires --title and --pattern (or --list / --remove <id>)");
    }
    const { invariant, filePath } = pinInvariant(opts.repo, {
      title: opts.title,
      pattern: opts.pattern,
      severity: opts.severity,
      kind: opts.kind,
      fileGlob: opts.glob,
      detail: opts.detail,
    });
    console.log(`Pinned permanent invariant "${invariant.title}" (${invariant.id}) -> ${filePath}`);
    return null;
  }

  if (cmd === "record") {
    if (!opts.name) {
      throw new Error("proofgate record requires --name \"<Money path name>\" and --steps '<JSON array>' (or --routes /a,/b)");
    }
    let steps: MoneyPathStep[];
    if (opts.stepsJson) {
      steps = JSON.parse(opts.stepsJson) as MoneyPathStep[];
    } else if (opts.routes.length > 0) {
      steps = opts.routes.map((r) => ({ action: "goto", url: r }));
    } else {
      steps = [{ action: "goto", url: "/" }, { action: "reload" }];
    }
    const saved = saveMoneyPathToConfig(opts.repo, { name: opts.name, steps });
    console.log(`Saved Living Money Path "${opts.name}" (${steps.length} step(s)) -> ${saved.configPath} (${saved.totalPaths} total path(s))`);
    return null;
  }

  if (cmd === "smoke") {
    const config = loadConfig(opts.repo, opts.configPath);
    const targetUrl = opts.url;
    if (!targetUrl) throw new Error("proofgate smoke requires --url https://app.yourproduct.com");
    const canary = await runSmokeCanary({
      targetUrl,
      siteUrl: opts.siteUrl || config.smoke?.siteUrl,
      routes: opts.routes.length > 0 ? opts.routes : config.smoke?.routes,
      healthPaths: opts.healthPaths.length > 0 ? opts.healthPaths : config.smoke?.healthPaths,
      slackWebhookUrl: opts.slackWebhook || process.env.PROOFGATE_SLACK_WEBHOOK,
      skipBrowser: opts.skipBrowser,
    });
    if (opts.format === "agent-json") {
      console.log(JSON.stringify(canary, null, 2));
    } else {
      console.log(`\nProofGate Production Canary: ${canary.verdict}`);
      console.log(`  ${canary.summary}`);
      for (const h of canary.healthChecks) {
        console.log(`  [${h.passed ? "PASS" : "FAIL"}] ${h.path} -> HTTP ${h.status} (${h.latencyMs}ms)`);
      }
      if (canary.tlsCheck) {
        console.log(`  [${canary.tlsCheck.httpsEnforced ? "PASS" : "FAIL"}] TLS: ${canary.tlsCheck.note}`);
      }
      for (const r of canary.routes) {
        console.log(
          `  [${r.passed ? "PASS" : "FAIL"}] ${r.url} -> HTTP ${r.status} (${r.latencyMs}ms, ${r.consoleErrors.length} console err, ${r.failedAssets.length} broken assets)`
        );
      }
    }
    const token = opts.token || process.env.PROOFGATE_TOKEN || "";
    if (opts.upload) {
      if (!token) {
        throw new Error("--upload requires --token or PROOFGATE_TOKEN");
      }
      const cloudUrl = opts.cloudUrl || process.env.PROOFGATE_CLOUD_URL || "https://app.useproofgate.dev";
      const up = await uploadCanaryToCloud(canary, { cloudUrl, token });
      console.log(`  Uploaded canary ${up.canary_id} (${up.verdict}) to ${cloudUrl}`);
    }
    if (canary.verdict === "BLOCK") {
      throw new Error(canary.summary);
    }
    return null;
  }

  if (cmd !== "check") {
    throw new Error(`Unknown command "${cmd}". Run: proofgate --help`);
  }

  // Anchor policy to baseRef (never let HEAD proofgate.json silently override base-SHA rules!)
  const cliOverrides: ProofGateConfig = {};
  if (opts.configPath) {
    Object.assign(cliOverrides, loadConfig(opts.repo, opts.configPath));
  }
  const basePolicy = loadTrustedBasePolicy(opts.repo, opts.base, opts.head, cliOverrides);
  const config: ProofGateConfig = { ...basePolicy.trustedConfig };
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

  const token = opts.token || process.env.PROOFGATE_TOKEN || "";
  const cloudUrl = opts.cloudUrl || process.env.PROOFGATE_CLOUD_URL || "https://app.useproofgate.dev";
  const cloudInvariants = token ? await fetchCloudInvariants({ cloudUrl, token }) : [];

  if (opts.format !== "agent-json") {
    console.log(`Building AST Semantic Change Graph (${opts.base}..${opts.head}) in ${opts.repo}...`);
  }
  const diff = analyzeSemanticRepoDiff(opts.repo, opts.base, opts.head, cliOverrides, cloudInvariants);
  const unifiedDiff = getRepoUnifiedDiff(opts.repo, opts.base, opts.head);

  // Live Dependency & Slopsquatting Supply-Chain Verifier (npm / PyPI / Go proxy)
  if (!opts.skipSupplyChain) {
    const sc = await verifyAddedDependencies(unifiedDiff);
    if (sc.findings.length > 0) {
      diff.findings.push(...sc.findings);
    }
  }

  // Optional Disposable Postgres Migration Dry-Run (when .sql migrations changed & PG DSN provided)
  const changedSqlFiles = diff.files
    .filter((f) => f.status !== "D" && /\.sql$/i.test(f.path))
    .map((f) => f.path);
  let migrationDryRuns: ProofPacket["migrationDryRuns"] = [];
  const effectivePgUrl = opts.pgUrl || process.env.PROOFGATE_DRY_RUN_DB_URL;
  if (effectivePgUrl) {
    if (changedSqlFiles.length === 0) {
      if (opts.format !== "agent-json") {
        console.log(`  Postgres Dry-Run: skipped (0 changed .sql files in ${opts.base}..${opts.head})`);
      }
    } else {
      if (opts.format !== "agent-json") {
        console.log(`Running Disposable Postgres Migration Dry-Run on ${changedSqlFiles.length} SQL file(s)...`);
      }
      const dryRun = runPostgresMigrationDryRun({
        repoPath: opts.repo,
        baseRef: opts.base,
        headRef: opts.head,
        changedSqlFiles,
        pgUrl: effectivePgUrl,
      });
      migrationDryRuns = dryRun.results;
      if (dryRun.findings.length > 0) {
        diff.findings.push(...dryRun.findings);
      }
      if (opts.format !== "agent-json") {
        for (const r of dryRun.results) {
          const compatLabel =
            r.backwardCompatStatus === "not_run"
              ? "not run"
              : r.backwardCompatPassed
              ? "OK"
              : "FAILED";
          console.log(
            `  Postgres Dry-Run [${r.passed ? "PASS" : "FAIL"}]: ${r.file} (seeded ${r.rowsSeeded} table(s), backward-compat: ${compatLabel}${r.error ? ` — ${r.error}` : ""})`
          );
        }
      }
    }
  }

  // Optional Differential Changed-Line Mutation Gate (--mutate or config.mutationCheck)
  let mutations: ProofPacket["mutations"];
  if (opts.mutate || config.mutationCheck) {
    const { addedLinesByFile } = parseUnifiedDiffHunks(unifiedDiff, diff.files, config);
    if (opts.format !== "agent-json") {
      console.log(`Running Differential Changed-Line Mutation Gate...`);
    }
    const mutOut = runChangedLineMutationGate({
      repoPath: opts.repo,
      addedLinesByFile,
      testCommand: opts.testCommand || config.testCommand,
      headRef: opts.head,
    });
    mutations = mutOut.result;
    if (mutOut.findings.length > 0) {
      diff.findings.push(...mutOut.findings);
    }
    if (opts.format !== "agent-json") {
      if (mutations.mutantsGenerated === 0) {
        console.log(`  Mutation Gate: 0 mutants generated (${mutations.skippedReason || "no mutable changed lines"})`);
      } else {
        console.log(
          `  Mutation Gate [${mutations.passed ? "PASS" : "BLOCK"}]: ${mutations.mutantsKilled}/${mutations.mutantsGenerated} killed, ${mutations.mutantsSurvived} survived${mutations.mutantsErrored ? `, ${mutations.mutantsErrored} errored` : ""} (${mutations.killRatePct}%) via "${mutations.testCommand}"`
        );
      }
    }
  }

  if (opts.format !== "agent-json") {
    console.log(
      `  ${diff.files.length} files (+${diff.totalAdded}/-${diff.totalRemoved}), ${diff.findings.length} AST/Anti-Cheat/SQL finding(s), ${diff.changedApiRoutes.length} API route(s), ${diff.routeImpacts.length} AST-traced UI route(s)`
    );
  }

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
  let moneyPaths: ProofPacket["moneyPaths"] = [];
  let routes: ProofPacket["routes"] = [];

  if (!opts.skipBrowser && opts.url) {
    if (opts.format !== "agent-json") {
      console.log(
        `Auditing ${routeTargets.length} route(s)${config.moneyPaths?.length ? ` + ${config.moneyPaths.length} money path(s)` : ""} in headless Chromium${compareBaseUrl ? ` (with Before/After visual diff vs ${compareBaseUrl})` : ""}...`
      );
    }
    const browserOut = await verifyRoutesWithBrowserEngine(
      opts.url,
      routeTargets,
      opts.out,
      config,
      compareBaseUrl
    );
    routes = browserOut.routes;
    moneyPaths = browserOut.moneyPaths;

    const protectedCount = diff.changedApiRoutes.filter((r) => r.likelyProtected).length;
    if (opts.format !== "agent-json") {
      console.log(`Running API Boundary Proofs (${protectedCount} auth probe(s) + malformed-input 500 fuzzer)...`);
    }
    authProbes = await probeUnauthenticatedApiRoutes(opts.url, diff.changedApiRoutes, config);
    fuzzProbes = await probeMalformedInputs(opts.url, diff.changedApiRoutes, browserOut.ownerCookieHeader);
    if (config.idorProbes && config.idorProbes.length > 0 && browserOut.secondUserCookieHeader) {
      if (opts.format !== "agent-json") {
        console.log(`Running ${config.idorProbes.length} cross-tenant IDOR isolation probe(s)...`);
      }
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
    moneyPaths,
    mutations,
    migrationDryRuns,
    supplyChainSkipped: opts.skipSupplyChain,
    routes,
  };
  const { verdict, summary, ledger } = computeVerdict(partial);
  const packet: ProofPacket = { ...partial, verdict, summary, ledger };

  if (opts.emitPlaywright) {
    packet.emittedSpecPath = emitPlaywrightSpec(opts.emitPlaywright, packet);
  }

  const out = writeProofPacket(opts.out, packet);
  if (opts.format === "agent-json") {
    console.log(JSON.stringify(formatAgentJson(packet), null, 2));
  } else {
    console.log(renderTriageSummary(packet, { uploadPending: opts.upload }));
    console.log(`\nProofGate Verdict: ${verdict}`);
    console.log(`  ${summary}`);
    console.log(`  Markdown Report:     ${out.markdownPath}`);
    console.log(`  Visual Proof Packet: ${out.htmlPath}`);
    if (packet.emittedSpecPath) {
      console.log(`  Playwright Spec:     ${packet.emittedSpecPath}`);
    }
  }

  let hostedSection = "";
  if (opts.upload) {
    if (!token) {
      throw new Error("--upload requires --token or PROOFGATE_TOKEN");
    }
    const prNumber = opts.prNumber || detectPrNumberFromEnv();
    const uploaded = await uploadProofPacketToCloud(packet, {
      cloudUrl,
      token,
      prNumber,
      prTitle: opts.prTitle,
    });
    if (opts.format !== "agent-json") {
      console.log(`  Cloud Review URL:    ${uploaded.review_url} (verdict: ${uploaded.verdict})`);
      if (uploaded.receipt_url) {
        console.log(`  Shareable Receipt:   ${uploaded.receipt_url}`);
      }
    }
    hostedSection = renderHostedThumbnailsMarkdown(uploaded);
    if (uploaded.verdict === "BLOCK") {
      packet.verdict = "BLOCK";
    }
  }

  if (opts.postPrComment) {
    const ghToken = process.env.GITHUB_TOKEN;
    const repository = opts.githubRepo || process.env.GITHUB_REPOSITORY;
    const prNumber = opts.prNumber || detectPrNumberFromEnv();
    if (!ghToken || !repository || !prNumber) {
      throw new Error(
        "--post-pr-comment requires GITHUB_TOKEN, --github-repo (or GITHUB_REPOSITORY), and --pr-number (or GITHUB_EVENT_PATH)"
      );
    }
    const res = await upsertGitHubPrComment({
      repository,
      prNumber,
      token: ghToken,
      markdownBody: renderMarkdownReport(packet) + hostedSection,
      artifactUrl: opts.artifactUrl,
    });
    console.log(`  GitHub PR comment:   ${res.action} (#${res.commentId}) ${res.htmlUrl}`);
  }

  return packet;
}

function isDirectCliInvocation(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fs.realpathSync(entry) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return entry.endsWith("/cli.js") || entry.endsWith("/cli.ts");
  }
}

if (isDirectCliInvocation()) {
  if (process.argv[2] === "mcp") {
    startMcpStdioServer();
  } else {
    const strictFlag = process.argv.includes("--strict");
    runProofGate(process.argv.slice(2))
      .then((packet) => {
        if (packet && packet.verdict === "BLOCK") process.exit(1);
        if (strictFlag && packet && packet.verdict === "UNVERIFIED") process.exit(3);
        process.exit(0);
      })
      .catch((err) => {
        console.error("ProofGate error:", err instanceof Error ? err.message : err);
        process.exit(2);
      });
  }
}
