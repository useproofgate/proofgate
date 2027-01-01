import fs from "node:fs";
import { redactSecrets } from "../graph/redact.js";
import type { PinnedInvariant, ProofPacket, SmokeCanaryResult } from "../types.js";

export interface CloudUploadOptions {
  cloudUrl: string;
  token: string;
  prNumber?: number;
  prTitle?: string;
}

export interface CloudRouteImage {
  route: string;
  visual_status: string;
  diff_pct: number;
  before_url: string;
  after_url: string;
  diff_url: string;
  trace_url: string;
}

export interface CloudUploadResult {
  run_id: string;
  verdict: string;
  summary: string;
  content_hash?: string;
  review_url: string;
  receipt_url?: string;
  route_images: CloudRouteImage[];
}

function validateCloudHttpUrl(cloudUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(cloudUrl);
  } catch {
    throw new Error(`Invalid ProofGate Cloud URL: "${cloudUrl}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported ProofGate Cloud URL protocol "${parsed.protocol}" (only http/https allowed)`);
  }
  return cloudUrl.replace(/\/+$/, "");
}

/**
 * Pulls team-shared Permanent Bug Memory invariants from ProofGate Cloud
 * (`GET /api/v1/ingest/invariants` via Bearer pg_tok_) so Cloud pins are enforced locally.
 */
export async function fetchCloudInvariants(opts: {
  cloudUrl: string;
  token: string;
}): Promise<PinnedInvariant[]> {
  if (!opts.token) return [];
  try {
    const base = validateCloudHttpUrl(opts.cloudUrl);
    const res = await fetch(`${base}/api/v1/ingest/invariants`, {
      method: "GET",
      headers: { Authorization: `Bearer ${opts.token}` },
      redirect: "manual",
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as {
      invariants?: Array<{
        id: string;
        title: string;
        severity: string;
        kind: string;
        pattern: string;
        file_glob?: string;
        detail?: string;
        created_at?: string;
      }>;
    };
    return (data.invariants ?? []).map((inv) => ({
      id: inv.id,
      title: inv.title,
      severity: inv.severity === "warning" ? "warning" : "blocker",
      kind: inv.kind === "require-regex" ? "require-regex" : "forbid-regex",
      pattern: inv.pattern,
      fileGlob: inv.file_glob || undefined,
      detail: inv.detail || undefined,
      createdAt: inv.created_at || "",
    }));
  } catch {
    return [];
  }
}

function readFileAsBase64(filePath?: string): string {
  if (!filePath || !fs.existsSync(filePath)) return "";
  try {
    return fs.readFileSync(filePath).toString("base64");
  } catch {
    return "";
  }
}

/**
 * Uploads a completed ProofPacket (including Desktop/Mobile PNG screenshots and
 * failure Playwright .zip traces) to ProofGate Cloud's `POST /api/v1/ingest/runs`.
 */
export async function uploadProofPacketToCloud(
  packet: ProofPacket,
  opts: CloudUploadOptions
): Promise<CloudUploadResult> {
  const base = validateCloudHttpUrl(opts.cloudUrl);
  const payload = {
    branch: packet.diff.branchName,
    base_ref: packet.diff.baseRef,
    head_commit: packet.diff.headCommit,
    pr_number: opts.prNumber ?? 0,
    pr_title: opts.prTitle ?? "",
    target_url: redactSecrets(packet.baseUrl),
    verdict: packet.verdict,
    summary: redactSecrets(packet.summary),
    duration_ms: packet.durationMs,
    files_changed: packet.diff.files.length,
    lines_added: packet.diff.totalAdded,
    lines_removed: packet.diff.totalRemoved,
    unverified_files: packet.diff.unverifiedFiles ?? [],
    money_paths: (packet.moneyPaths ?? []).map((m) => ({
      name: m.name,
      passed: m.passed,
      duration_ms: m.durationMs,
      failed_step: m.failedStep?.target ?? "",
      error: redactSecrets(m.failedStep?.error ?? ""),
      steps_total: m.steps.length,
      steps_passed: m.steps.filter((s) => s.passed).length,
    })),
    mutations: packet.mutations
      ? {
          test_command: redactSecrets(packet.mutations.testCommand),
          mutants_generated: packet.mutations.mutantsGenerated,
          mutants_killed: packet.mutations.mutantsKilled,
          mutants_survived: packet.mutations.mutantsSurvived,
          mutants_errored: packet.mutations.mutantsErrored ?? 0,
          kill_rate_pct: packet.mutations.killRatePct,
          passed: packet.mutations.passed,
        }
      : undefined,
    migration_dry_runs: (packet.migrationDryRuns ?? []).map((m) => ({
      file: m.file,
      base_applied: m.baseApplied,
      rows_seeded: m.rowsSeeded,
      head_applied: m.headApplied,
      backward_compat_passed: m.backwardCompatPassed,
      passed: m.passed,
      error: redactSecrets(m.error ?? ""),
      duration_ms: m.durationMs,
    })),
    routes: packet.routes.map((r) => ({
      route: r.route,
      source: r.source,
      impact_chains: r.impactChains,
      desktop_passed: r.desktop.passed,
      mobile_passed: r.mobile.passed,
      desktop_overflow_px: r.desktop.horizontalOverflowPx,
      mobile_overflow_px: r.mobile.horizontalOverflowPx,
      console_errors: [...r.desktop.consoleErrors, ...r.mobile.consoleErrors].map((e) => redactSecrets(e)),
      network_issues: [...r.desktop.networkIssues, ...r.mobile.networkIssues].map((n) => ({
        ...n,
        url: redactSecrets(n.url),
        bodyPreview: n.bodyPreview ? redactSecrets(n.bodyPreview) : undefined,
      })),
      network_storms: [...r.desktop.networkStorms, ...r.mobile.networkStorms].map((s) => ({
        method: s.method,
        pathname: s.pathname,
        count: s.count,
        window_ms: s.windowMs,
      })),
      head_desktop_base64: readFileAsBase64(r.desktop.screenshotPath),
      head_mobile_base64: readFileAsBase64(r.mobile.screenshotPath),
      trace_zip_base64: readFileAsBase64(r.tracePath),
    })),
    probes: [
      ...packet.authProbes.map((p) => ({
        kind: "auth",
        method: p.method,
        path: p.path,
        framework: "auto",
        status: p.status,
        passed: p.passed,
        note: redactSecrets(p.note),
        curl_repro: redactSecrets(p.curlRepro ?? ""),
      })),
      ...packet.fuzzProbes.map((f) => ({
        kind: "fuzz",
        method: f.method,
        path: f.path,
        payload_label: f.payloadLabel,
        status: f.status,
        passed: f.passed,
        leaked_stack_trace: f.leakedStackTrace,
        note: redactSecrets(f.note),
        curl_repro: redactSecrets(f.curlRepro ?? ""),
      })),
      ...packet.idorProbes.map((p) => ({
        kind: "idor",
        method: p.method,
        path: p.path,
        status: p.ownerStatus,
        second_status: p.secondUserStatus,
        passed: p.passed,
        note: redactSecrets(p.note),
        curl_repro: redactSecrets(p.curlRepro ?? ""),
      })),
    ],
    findings: packet.diff.findings.map((f) => ({
      severity: f.severity,
      category: f.category,
      file: f.file,
      line: f.line ?? 0,
      title: redactSecrets(f.title),
      detail: redactSecrets(f.detail),
      snippet: redactSecrets(f.snippet ?? ""),
    })),
  };

  const res = await fetch(`${base}/api/v1/ingest/runs`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${opts.token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
    redirect: "manual",
    signal: AbortSignal.timeout(30_000),
  });

  if (!res.ok) {
    const errText = (await res.text()).slice(0, 240);
    throw new Error(`ProofGate Cloud upload failed (HTTP ${res.status}): ${errText}`);
  }
  return (await res.json()) as CloudUploadResult;
}

export function renderHostedThumbnailsMarkdown(upload: CloudUploadResult): string {
  const visualRows = upload.route_images.filter((r) => r.after_url);
  const targetLink = upload.receipt_url || upload.review_url;
  const lines: string[] = [
    "",
    `🔍 **[Open Shareable Proof Receipt, Optical Diff & Trace Viewer](${targetLink})**`,
  ];
  if (visualRows.length > 0) {
    lines.push("", "| Route | Visual Δ vs `main` | Before (`main`) | After (PR) |", "|---|---|---|---|");
    for (const r of visualRows.slice(0, 4)) {
      const beforeCell = r.before_url ? `![Before ${r.route}](${r.before_url})` : "_New baseline_";
      const afterImg = r.diff_url || r.after_url;
      lines.push(`| \`${r.route}\` | **${r.diff_pct}%** (${r.visual_status}) | ${beforeCell} | ![After ${r.route}](${afterImg}) |`);
    }
  }
  return lines.join("\n");
}

export async function uploadCanaryToCloud(
  canary: SmokeCanaryResult,
  opts: { cloudUrl: string; token: string }
): Promise<{ canary_id: string; verdict: string }> {
  const base = validateCloudHttpUrl(opts.cloudUrl);
  const res = await fetch(`${base}/api/v1/ingest/canary`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${opts.token}`,
      "Content-Type": "application/json",
    },
    redirect: "manual",
    signal: AbortSignal.timeout(30_000),
    body: JSON.stringify({
      target_url: redactSecrets(canary.targetUrl),
      site_url: redactSecrets(canary.siteUrl ?? ""),
      verdict: canary.verdict,
      summary: redactSecrets(canary.summary),
      duration_ms: canary.durationMs,
      tls_check: canary.tlsCheck
        ? {
            https_enforced: canary.tlsCheck.httpsEnforced,
            hsts_present: canary.tlsCheck.hstsPresent,
            note: redactSecrets(canary.tlsCheck.note),
          }
        : undefined,
      health_checks: canary.healthChecks.map((h) => ({
        path: h.path,
        status: h.status,
        latency_ms: h.latencyMs,
        passed: h.passed,
        note: redactSecrets(h.note),
      })),
      routes: canary.routes.map((r) => ({
        url: redactSecrets(r.url),
        status: r.status,
        latency_ms: r.latencyMs,
        console_errors: r.consoleErrors.map((e) => redactSecrets(e)),
        page_errors: r.pageErrors.map((e) => redactSecrets(e)),
        failed_assets: r.failedAssets.map((a) => ({ ...a, url: redactSecrets(a.url) })),
        horizontal_overflow_px: r.horizontalOverflowPx,
        passed: r.passed,
      })),
    }),
  });
  if (!res.ok) {
    const errText = (await res.text()).slice(0, 240);
    throw new Error(`ProofGate Cloud canary upload failed (HTTP ${res.status}): ${errText}`);
  }
  return (await res.json()) as { canary_id: string; verdict: string };
}
