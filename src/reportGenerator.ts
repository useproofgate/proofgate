import fs from "node:fs";
import path from "node:path";
import { redactSecrets } from "./graph/redact.js";
import type { ProofPacket, Verdict, VerificationLedger } from "./types.js";

function escHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function buildVerificationLedger(
  packet: Omit<ProofPacket, "verdict" | "summary">
): VerificationLedger {
  if (packet.ledger) return packet.ledger;

  const requiredChecks: string[] = ["static-ast-anticheat"];
  const executedChecks: string[] = ["static-ast-anticheat"];
  const skippedChecks: Array<{ check: string; reason: string }> = [];
  const unverifiedReasons: string[] = [];

  const isStaticOnly = !packet.baseUrl || packet.baseUrl === "(static-only)";
  const hasUiRoutes = packet.routes.length > 0;
  const hasApiProbes =
    packet.authProbes.length > 0 ||
    packet.fuzzProbes.length > 0 ||
    packet.idorProbes.length > 0;
  const hasMoneyPaths = (packet.moneyPaths ?? []).length > 0;
  const hasMutations = Boolean(packet.mutations && packet.mutations.mutantsGenerated > 0);
  const hasMigrationDryRun = (packet.migrationDryRuns ?? []).length > 0;

  if (hasUiRoutes) {
    requiredChecks.push("browser-routes");
    executedChecks.push("browser-routes");
  } else if (isStaticOnly) {
    skippedChecks.push({ check: "browser-routes", reason: "No live --url supplied (static-only mode)" });
    unverifiedReasons.push("0 live browser routes verified (run with --url)");
  }

  if (hasApiProbes) {
    requiredChecks.push("api-boundary-probes");
    executedChecks.push("api-boundary-probes");
  } else if (packet.diff.changedApiRoutes.length > 0 && isStaticOnly) {
    skippedChecks.push({
      check: "api-boundary-probes",
      reason: `${packet.diff.changedApiRoutes.length} changed API route(s) not probed without --url`,
    });
    unverifiedReasons.push(`${packet.diff.changedApiRoutes.length} API route(s) unprobed`);
  }

  if (hasMoneyPaths) {
    requiredChecks.push("living-money-paths");
    executedChecks.push("living-money-paths");
  }

  if (hasMutations) {
    requiredChecks.push("changed-line-mutation-gate");
    executedChecks.push("changed-line-mutation-gate");
  }

  if (hasMigrationDryRun) {
    requiredChecks.push("postgres-migration-dry-run");
    executedChecks.push("postgres-migration-dry-run");
  }

  const baselineCompared = packet.routes.some(
    (r) => Boolean(r.desktop.visualDiff || r.mobile.visualDiff)
  );

  return {
    requiredChecks,
    executedChecks,
    skippedChecks,
    unverifiedReasons,
    baselineCompared,
  };
}

export function computeVerdict(packet: Omit<ProofPacket, "verdict" | "summary">): {
  verdict: Verdict;
  summary: string;
  ledger: VerificationLedger;
} {
  const ledger = buildVerificationLedger(packet);
  const blockers = packet.diff.findings.filter((f) => f.severity === "blocker").length;
  const warnings = packet.diff.findings.filter((f) => f.severity === "warning").length;
  const failedAuthProbes = packet.authProbes.filter((p) => !p.passed).length;
  const failedFuzzProbes = packet.fuzzProbes.filter((p) => !p.passed).length;
  const failedIdorProbes = packet.idorProbes.filter((p) => !p.passed).length;
  const failedMoneyPaths = (packet.moneyPaths ?? []).filter((m) => !m.passed).length;
  const failedRoutes = packet.routes.filter((r) => !r.passed).length;
  const failedMutations =
    packet.mutations && !packet.mutations.passed
      ? Math.max(1, packet.mutations.mutantsSurvived + (packet.mutations.mutantsErrored ?? 0))
      : 0;
  const failedMigrations = (packet.migrationDryRuns ?? []).filter((m) => !m.passed).length;
  const modalWarnings = packet.routes.reduce(
    (sum, r) => sum + r.desktop.modalsTested.filter((m) => m.issues.length > 0).length,
    0
  );
  const mobileTapWarnings = packet.routes.reduce(
    (sum, r) => sum + (r.mobile.smallTapTargets > 0 ? 1 : 0),
    0
  );
  const softA11yWarnings = packet.routes.reduce(
    (sum, r) =>
      sum +
      (r.desktop.unlabeledIconButtons > 0 || r.mobile.unlabeledIconButtons > 0 ? 1 : 0) +
      (r.desktop.mailtoLinks > 0 || r.mobile.mailtoLinks > 0 ? 1 : 0),
    0
  );

  if (
    blockers > 0 ||
    failedAuthProbes > 0 ||
    failedFuzzProbes > 0 ||
    failedIdorProbes > 0 ||
    failedMoneyPaths > 0 ||
    failedRoutes > 0 ||
    failedMutations > 0 ||
    failedMigrations > 0
  ) {
    const parts: string[] = [];
    if (blockers > 0) parts.push(`${blockers} static/AST/anti-cheat blocker(s)`);
    if (failedMoneyPaths > 0) parts.push(`${failedMoneyPaths} living money path(s) regressed`);
    if (failedAuthProbes > 0) parts.push(`${failedAuthProbes} unauthenticated API auth leak(s)`);
    if (failedFuzzProbes > 0) parts.push(`${failedFuzzProbes} API 500-crash/stack-leak failure(s)`);
    if (failedIdorProbes > 0) parts.push(`${failedIdorProbes} cross-tenant IDOR leak(s)`);
    if (failedRoutes > 0) parts.push(`${failedRoutes}/${packet.routes.length} route(s) failed browser verification`);
    if (failedMutations > 0) parts.push(`${failedMutations} surviving changed-line mutant(s) (weak test coverage)`);
    if (failedMigrations > 0) parts.push(`${failedMigrations} Postgres migration dry-run failure(s)`);
    return {
      verdict: "BLOCK",
      summary: `Blocked: ${parts.join(", ")}. Fix before shipping.`,
      ledger,
    };
  }

  const totalWarns = warnings + modalWarnings + mobileTapWarnings + softA11yWarnings;
  const runtimeChecksExecuted =
    packet.routes.length +
    packet.authProbes.length +
    packet.fuzzProbes.length +
    packet.idorProbes.length +
    (packet.moneyPaths ?? []).length +
    (packet.mutations?.mutantsGenerated ?? 0) +
    (packet.migrationDryRuns ?? []).length;

  // Never falsely report PASS when zero runtime checks actually executed!
  if (runtimeChecksExecuted === 0) {
    const warnNote = totalWarns > 0 ? ` (${totalWarns} static warning(s))` : "";
    return {
      verdict: "UNVERIFIED",
      summary: `Static checks passed with 0 blockers${warnNote}, but 0 live runtime checks executed (pass --url, --mutate, or --pg-url for runtime proof).`,
      ledger,
    };
  }

  const passedParts: string[] = [];
  if (packet.routes.length > 0) passedParts.push(`${packet.routes.length} route(s)`);
  if ((packet.moneyPaths ?? []).length > 0) passedParts.push(`${(packet.moneyPaths ?? []).length} money path(s)`);
  if (packet.authProbes.length > 0) passedParts.push(`${packet.authProbes.length} auth probe(s)`);
  if (packet.fuzzProbes.length > 0) passedParts.push(`${packet.fuzzProbes.length} fuzz probe(s)`);
  if (packet.idorProbes.length > 0) passedParts.push(`${packet.idorProbes.length} IDOR probe(s)`);
  if (packet.mutations && packet.mutations.mutantsGenerated > 0) {
    passedParts.push(`${packet.mutations.mutantsKilled}/${packet.mutations.mutantsGenerated} changed-line mutant(s) killed`);
  }
  if ((packet.migrationDryRuns ?? []).length > 0) {
    passedParts.push(`${(packet.migrationDryRuns ?? []).length} Postgres migration dry-run(s)`);
  }

  if (totalWarns > 0) {
    return {
      verdict: "WARN",
      summary: `Verified ${passedParts.join(", ")} with 0 blockers and ${totalWarns} warning(s).`,
      ledger,
    };
  }

  return {
    verdict: "PASS",
    summary: `Verified ${passedParts.join(", ")} and anti-cheat/AST invariants passed.`,
    ledger,
  };
}

/**
 * 10-Second "Safe to Ship?" Triage View (4 blunt signals for high-velocity shipping).
 * Strictly honest: never claims screens matched baseline if no baseline was compared,
 * and never claims runtime checks passed if 0 runtime checks ran.
 */
export function renderTriageSummary(
  packet: ProofPacket,
  opts: { uploadPending?: boolean } = {}
): string {
  const brokenCount =
    packet.routes.filter((r) => !r.passed).length +
    (packet.moneyPaths ?? []).filter((m) => !m.passed).length +
    packet.authProbes.filter((p) => !p.passed).length +
    packet.fuzzProbes.filter((p) => !p.passed).length +
    packet.idorProbes.filter((p) => !p.passed).length +
    (packet.migrationDryRuns ?? []).filter((m) => !m.passed).length +
    (packet.mutations && !packet.mutations.passed ? packet.mutations.mutantsSurvived : 0);

  const runtimeExecuted =
    packet.routes.length +
    (packet.moneyPaths ?? []).length +
    packet.authProbes.length +
    packet.fuzzProbes.length +
    packet.idorProbes.length +
    (packet.migrationDryRuns ?? []).length +
    (packet.mutations?.mutantsGenerated ?? 0);

  const cheatyFindings = packet.diff.findings.filter(
    (f) =>
      f.severity === "blocker" ||
      f.category === "anticheat" ||
      f.category === "invariant" ||
      f.category === "security" ||
      f.category === "auth" ||
      f.category === "supply-chain" ||
      f.category === "mutation"
  );
  const anyBaselineCompared = packet.routes.some((r) => Boolean(r.desktop.visualDiff || r.mobile.visualDiff));
  const changedScreens = packet.routes
    .filter((r) => r.desktop.visualDiff?.changed)
    .map((r) => `${r.route} (${r.desktop.visualDiff?.diffPercent.toFixed(2)}%)`);
  const blindSpots = packet.diff.unverifiedFiles ?? [];

  let signal1: string;
  if (brokenCount > 0) {
    signal1 = `YES — ${brokenCount} failure(s)`;
  } else if (runtimeExecuted === 0) {
    signal1 = "UNVERIFIED — 0 live browser/API/money-path checks executed";
  } else {
    signal1 = `NO — ${runtimeExecuted} runtime check(s) green`;
  }

  let signal3: string;
  if (packet.routes.length === 0) {
    signal3 = "SKIPPED — no browser routes captured";
  } else if (!anyBaselineCompared) {
    signal3 = opts.uploadPending
      ? `UPLOADING — ${packet.routes.length} route(s) captured (diffing vs main in Cloud)`
      : `NO BASELINE — ${packet.routes.length} route(s) captured (pass --base-url or --upload to diff vs main)`;
  } else if (changedScreens.length === 0) {
    signal3 = "NONE — all verified screens matched baseline";
  } else {
    signal3 = changedScreens.join(", ");
  }

  const signal2Clean = packet.supplyChainSkipped
    ? "NO — 0 anti-cheat, env-drift, SQL, or invariant violations (supply-chain check skipped)"
    : "NO — 0 anti-cheat, supply-chain, env-drift, SQL, or invariant violations";

  const lines = [
    `\nSafe to Ship?  ${packet.verdict}`,
    `  1. Anything broken?         ${signal1}`,
    `  2. Cheaty / risky changes?  ${cheatyFindings.length === 0 ? signal2Clean : `YES — ${cheatyFindings.length} finding(s): ${cheatyFindings.slice(0, 2).map((f) => f.title).join("; ")}`}`,
    `  3. Visually changed screens ${signal3}`,
    `  4. Blind spots (0 hits)     ${blindSpots.length === 0 ? "NONE" : `${blindSpots.length} file(s): ${blindSpots.slice(0, 3).map((b) => b.path).join(", ")}`}`,
  ];
  return lines.join("\n");
}

export function renderMarkdownReport(packet: ProofPacket): string {
  const icon =
    packet.verdict === "PASS"
      ? "✅"
      : packet.verdict === "WARN"
      ? "⚠️"
      : packet.verdict === "UNVERIFIED"
      ? "⚪"
      : "🚫";
  const lines: string[] = [
    `# ${icon} ProofGate Verdict: **${packet.verdict}**`,
    "",
    `> ${redactSecrets(packet.summary)}`,
    "",
    `- **Branch / Commit:** \`${packet.diff.branchName}\` (\`${packet.diff.headCommit}\` vs \`${packet.diff.baseRef}\`)`,
    `- **Diff Blast Radius:** ${packet.diff.files.length} files (\`+${packet.diff.totalAdded}\` / \`-${packet.diff.totalRemoved}\`)`,
    `- **Target URL:** \`${redactSecrets(packet.baseUrl)}\`${packet.compareBaseUrl ? ` vs Base \`${redactSecrets(packet.compareBaseUrl)}\`` : ""} · **Duration:** ${(packet.durationMs / 1000).toFixed(1)}s`,
    "",
  ];

  lines.push("## 1. Live Browser Verification (Desktop 1440×900 & Mobile 390×844)", "");
  if (packet.routes.length === 0) {
    lines.push("_No UI routes verified._", "");
  } else {
    lines.push(
      "| Route | Provenance (AST Impact) | Desktop | Mobile | Visual Δ | Errs / ≥400 / Storms | Interactive |",
      "|---|---|---|---|---|---|---|"
    );
    for (const r of packet.routes) {
      const dStatus = r.desktop.passed ? "✅ Pass" : `🚫 Fail`;
      const mStatus = r.mobile.passed ? "✅ Pass" : `🚫 Fail`;
      const errs =
        r.desktop.consoleErrors.length +
        r.desktop.pageErrors.length +
        r.mobile.consoleErrors.length +
        r.mobile.pageErrors.length;
      const net = r.desktop.networkIssues.length + r.mobile.networkIssues.length;
      const storms = r.desktop.networkStorms.length + r.mobile.networkStorms.length;
      const vdiff = r.desktop.visualDiff
        ? `${r.desktop.visualDiff.diffPercent}%`
        : "—";
      const prov =
        r.impactChains.length > 0
          ? `\`${r.impactChains[0].slice(0, -1).map((p) => path.basename(p)).join(" → ")}\``
          : r.source;
      const probed =
        [
          r.desktop.tabsTested.length > 0 ? `${r.desktop.tabsTested.length} tab(s)` : "",
          r.desktop.modalsTested.length > 0 ? `${r.desktop.modalsTested.length} modal(s)` : "",
        ]
          .filter(Boolean)
          .join(", ") || "—";
      lines.push(`| \`${r.route}\` | ${prov} | ${dStatus} | ${mStatus} | ${vdiff} | ${errs} / ${net} / ${storms} | ${probed} |`);
    }
    lines.push("");

    const browserNotes: string[] = [];
    for (const r of packet.routes) {
      if (r.mobile.smallTapTargets > 0) {
        browserNotes.push(`- ⚠️ \`${r.route}\` (mobile): ${r.mobile.smallTapTargets} visible button(s) under 30px tall`);
      }
      for (const m of r.desktop.modalsTested) {
        for (const mi of m.issues) browserNotes.push(`- ⚠️ \`${r.route}\` modal "${m.triggerLabel}": ${mi}`);
      }
      for (const vp of [r.desktop, r.mobile]) {
        if (vp.horizontalOverflowPx > 0) {
          browserNotes.push(`- 🚫 \`${r.route}\` (${vp.viewport}): ${vp.horizontalOverflowPx}px horizontal overflow`);
        }
        for (const s of vp.networkStorms) {
          browserNotes.push(`- 🚫 \`${r.route}\` (${vp.viewport}) NETWORK STORM: \`${s.method} ${s.pathname}\` fired ${s.count}× in ${s.windowMs}ms`);
        }
        for (const e of vp.consoleErrors) browserNotes.push(`- 🚫 \`${r.route}\` (${vp.viewport}) console.error: \`${redactSecrets(e)}\``);
        for (const e of vp.pageErrors) browserNotes.push(`- 🚫 \`${r.route}\` (${vp.viewport}) pageerror: \`${redactSecrets(e)}\``);
        for (const n of vp.networkIssues) {
          const preview = n.bodyPreview ? ` — \`${redactSecrets(n.bodyPreview)}\`` : "";
          browserNotes.push(`- 🚫 \`${r.route}\` (${vp.viewport}) HTTP ${n.status} ${n.method} \`${redactSecrets(n.url)}\`${preview}`);
        }
      }
      if (r.tracePath) {
        browserNotes.push(`- 🔍 Replayable Playwright trace saved: \`${r.tracePath}\``);
      }
    }
    if (browserNotes.length > 0) {
      lines.push("**Browser Findings & Repro Traces:**", "", ...browserNotes, "");
    }
  }

  lines.push("## 2. Live API Boundary Proofs (Auth · 500-Fuzz · Cross-Tenant IDOR)", "");
  if (packet.authProbes.length === 0 && packet.fuzzProbes.length === 0 && packet.idorProbes.length === 0) {
    lines.push("_No protected or mutating API routes changed in this diff._", "");
  } else {
    if (packet.authProbes.length > 0) {
      lines.push("### Unauthenticated Boundary Probes", "", "| Endpoint | Status | Result |", "|---|---|---|");
      for (const p of packet.authProbes) {
        lines.push(`| \`${p.method} ${p.path}\` | \`${p.status}\` | ${p.passed ? "✅" : "🚫"} ${redactSecrets(p.note)} |`);
      }
      lines.push("");
    }
    if (packet.fuzzProbes.length > 0) {
      const failed = packet.fuzzProbes.filter((f) => !f.passed);
      if (failed.length === 0) {
        lines.push(
          `### Malformed-Input / 500-Panic Fuzz Probes`,
          "",
          `✅ All **${packet.fuzzProbes.length}** malformed-JSON and wrong-type probes returned clean non-5xx responses with zero stack traces.`,
          ""
        );
      } else {
        lines.push("### Malformed-Input / 500-Panic Fuzz Probes", "", "| Endpoint | Payload | Status | Result |", "|---|---|---|---|");
        for (const f of packet.fuzzProbes) {
          lines.push(`| \`${f.method} ${f.path}\` | \`${f.payloadLabel}\` | \`${f.status}\` | ${f.passed ? "✅" : "🚫"} ${redactSecrets(f.note)} |`);
        }
        lines.push("");
      }
    }
    if (packet.idorProbes.length > 0) {
      lines.push("### Cross-Tenant IDOR Probes", "", "| Resource | Owner HTTP | User B HTTP | Result |", "|---|---|---|---|");
      for (const p of packet.idorProbes) {
        lines.push(`| \`${p.method} ${p.path}\` | \`${p.ownerStatus}\` | \`${p.secondUserStatus}\` | ${p.passed ? "✅" : "🚫"} ${redactSecrets(p.note)} |`);
      }
      lines.push("");
    }

    const repros = [
      ...packet.authProbes.filter((p) => !p.passed && p.curlRepro).map((p) => redactSecrets(p.curlRepro!)),
      ...packet.fuzzProbes.filter((f) => !f.passed && f.curlRepro).map((f) => redactSecrets(f.curlRepro!)),
      ...packet.idorProbes.filter((p) => !p.passed && p.curlRepro).map((p) => redactSecrets(p.curlRepro!)),
    ];
    if (repros.length > 0) {
      lines.push("**One-Shot Repro Commands:**", "", "```bash", ...repros, "```", "");
    }
  }

  lines.push("## 3. AST & Deterministic Static Invariants", "");
  if (packet.diff.findings.length === 0) {
    lines.push("✅ Zero security, auth-removal, secret, or suppression regressions detected in diff.", "");
  } else {
    lines.push("| Severity | Category | Location | Finding |", "|---|---|---|---|");
    for (const f of packet.diff.findings) {
      const badge = f.severity === "blocker" ? "🚫 BLOCKER" : "⚠️ WARN";
      const loc = f.line ? `\`${f.file}:${f.line}\`` : `\`${f.file}\``;
      lines.push(`| ${badge} | ${f.category} | ${loc} | **${redactSecrets(f.title)}** — ${redactSecrets(f.detail)} |`);
    }
    lines.push("");
  }

  if (packet.migrationDryRuns && packet.migrationDryRuns.length > 0) {
    lines.push("### Postgres Migration Dry-Runs", "", "| Migration | Rows Seeded | Backward-Compat | Result |", "|---|---|---|---|");
    for (const m of packet.migrationDryRuns) {
      const errNote = m.error ? ` — ${redactSecrets(m.error)}` : "";
      lines.push(
        `| \`${m.file}\` | ${m.rowsSeeded} | ${m.backwardCompatStatus ?? (m.backwardCompatPassed ? "passed" : "failed")} | ${m.passed ? "✅ PASS" : "🚫 FAIL"}${errNote} |`
      );
    }
    lines.push("");
  }

  if (packet.diff.unverifiedFiles && packet.diff.unverifiedFiles.length > 0) {
    lines.push("## 4. Unverified Surface (Needs Human Eyes)", "");
    lines.push(
      `> ${packet.diff.unverifiedFiles.length} changed source file(s) had **0 live browser or API probe hits**. Focus manual code review here:`,
      "",
      "| File | Diff | Why Unverified |",
      "|---|---|---|"
    );
    for (const u of packet.diff.unverifiedFiles.slice(0, 20)) {
      lines.push(`| \`${u.path}\` | \`+${u.added}/-${u.removed}\` | ${u.reason} |`);
    }
    lines.push("");
  }

  if (packet.emittedSpecPath) {
    lines.push(`---`, `Generated portable Playwright regression spec: \`${packet.emittedSpecPath}\``, "");
  }
  return lines.join("\n");
}

export function renderHtmlReport(packet: ProofPacket): string {
  const verdictColor =
    packet.verdict === "PASS"
      ? "#15803D"
      : packet.verdict === "WARN"
      ? "#B45309"
      : packet.verdict === "UNVERIFIED"
      ? "#475569"
      : "#B91C1C";
  const verdictBg =
    packet.verdict === "PASS"
      ? "rgba(21,128,61,0.11)"
      : packet.verdict === "WARN"
      ? "rgba(180,83,9,0.12)"
      : packet.verdict === "UNVERIFIED"
      ? "rgba(71,85,105,0.12)"
      : "rgba(185,28,28,0.11)";

  const routeCards = packet.routes
    .map((r, routeIdx) => {
      const issues: string[] = [];
      for (const vp of [r.desktop, r.mobile]) {
        if (vp.horizontalOverflowPx > 0) issues.push(`${vp.viewport}: ${vp.horizontalOverflowPx}px horizontal overflow`);
        if (vp.brokenImages > 0) issues.push(`${vp.viewport}: ${vp.brokenImages} broken image(s)`);
        if (vp.nestedInteractive > 0) issues.push(`${vp.viewport}: ${vp.nestedInteractive} nested interactive element(s)`);
        if (vp.unlabeledIconButtons > 0) issues.push(`${vp.viewport}: ${vp.unlabeledIconButtons} unlabeled icon button(s)`);
        for (const s of vp.networkStorms) issues.push(`${vp.viewport} NETWORK STORM: ${s.method} ${s.pathname} fired ${s.count}× in ${s.windowMs}ms`);
        for (const e of vp.consoleErrors) issues.push(`${vp.viewport} console.error: ${redactSecrets(e)}`);
        for (const e of vp.pageErrors) issues.push(`${vp.viewport} pageerror: ${redactSecrets(e)}`);
        for (const n of vp.networkIssues) {
          const preview = n.bodyPreview ? ` (${redactSecrets(n.bodyPreview)})` : "";
          issues.push(`${vp.viewport} HTTP ${n.status} ${n.method} ${redactSecrets(n.url)}${preview}`);
        }
      }
      for (const m of r.desktop.modalsTested) {
        for (const mi of m.issues) issues.push(`modal "${m.triggerLabel}": ${mi}`);
      }
      if (r.mobile.smallTapTargets > 0) {
        issues.push(`mobile warning: ${r.mobile.smallTapTargets} button(s) under 30px tall`);
      }

      const chainHtml =
        r.impactChains.length > 0
          ? `<div class="chain-strip"><strong>AST Impact Graph:</strong> ${r.impactChains
              .slice(0, 2)
              .map((c) => `<code>${escHtml(c.join(" → "))}</code>`)
              .join(" · ")}</div>`
          : "";

      const vd = r.desktop.visualDiff;
      const desktopFigHtml = vd
        ? `
          <figure>
            <figcaption class="fig-head">
              <span>Desktop (1440×900) · <strong class="${vd.changed ? "warn-txt" : "ok-txt"}">${vd.diffPercent}% visual Δ</strong></span>
              <span class="diff-tabs" data-target="shot-d-${routeIdx}">
                <button type="button" class="dtab active" data-src="after">After (Head)</button>
                <button type="button" class="dtab" data-src="before">Before (Base)</button>
                <button type="button" class="dtab" data-src="diff">Diff Mask</button>
              </span>
            </figcaption>
            <img id="shot-d-${routeIdx}"
              src="${r.desktop.screenshotDataUrl}"
              data-after="${r.desktop.screenshotDataUrl}"
              data-before="${vd.baseScreenshotDataUrl || ""}"
              data-diff="${vd.diffScreenshotDataUrl || ""}"
              alt="Desktop screenshot of ${escHtml(r.route)}" />
          </figure>`
        : `
          <figure>
            <figcaption>Desktop (1440×900) · <code>${escHtml(redactSecrets(r.desktop.finalUrl))}</code></figcaption>
            <img src="${r.desktop.screenshotDataUrl}" alt="Desktop screenshot of ${escHtml(r.route)}" />
          </figure>`;

      return `
      <section class="card">
        <div class="card-head">
          <div>
            <span class="mono route-title">${escHtml(r.route)}</span>
            <span class="pill">${escHtml(r.source)}</span>
            ${r.tracePath ? `<span class="pill err-pill">trace: ${escHtml(path.basename(r.tracePath))}</span>` : ""}
          </div>
          <span class="badge ${r.passed ? "ok" : "err"}">${r.passed ? "VERIFIED" : "FAILED"}</span>
        </div>
        ${chainHtml}
        ${
          issues.length > 0
            ? `<div class="issue-box">${issues.map((i) => `<div>• ${escHtml(i)}</div>`).join("")}</div>`
            : `<div class="ok-strip">Zero console errors · Zero HTTP ≥400 · Zero network storms · 0px overflow${
                r.desktop.tabsTested.length ? ` · Tabs: ${escHtml(r.desktop.tabsTested.join(", "))}` : ""
              }${
                r.desktop.modalsTested.length
                  ? ` · Modal: ${escHtml(r.desktop.modalsTested.map((m) => m.triggerLabel).join(", "))}`
                  : ""
              }</div>`
        }
        <div class="shots">
          ${desktopFigHtml}
          <figure class="mobile-fig">
            <figcaption>Mobile (390×844)${r.mobile.visualDiff ? ` · ${r.mobile.visualDiff.diffPercent}% Δ` : ""}</figcaption>
            <img src="${r.mobile.screenshotDataUrl}" alt="Mobile screenshot of ${escHtml(r.route)}" />
          </figure>
          ${r.desktop.modalsTested
            .filter((m) => m.screenshotDataUrl)
            .map(
              (m) => `
            <figure>
              <figcaption>Modal / Drawer: ${escHtml(m.triggerLabel)} (${m.issues.length === 0 ? "fits above fold, footer aligned" : escHtml(m.issues.join("; "))})</figcaption>
              <img src="${m.screenshotDataUrl}" alt="Modal screenshot" />
            </figure>`
            )
            .join("")}
        </div>
      </section>`;
    })
    .join("\n");

  const apiRows = [
    ...packet.authProbes.map(
      (p) =>
        `<tr><td><span class="pill">AUTH</span></td><td class="mono">${escHtml(p.method)} ${escHtml(p.path)}</td><td class="mono">${p.status}</td><td><span class="badge ${p.passed ? "ok" : "err"}">${p.passed ? "PASS" : "FAIL"}</span> ${escHtml(redactSecrets(p.note))}${p.curlRepro ? `<pre class="mono">${escHtml(redactSecrets(p.curlRepro))}</pre>` : ""}</td></tr>`
    ),
    ...packet.fuzzProbes.map(
      (f) =>
        `<tr><td><span class="pill">FUZZ · ${escHtml(f.payloadLabel)}</span></td><td class="mono">${escHtml(f.method)} ${escHtml(f.path)}</td><td class="mono">${f.status}</td><td><span class="badge ${f.passed ? "ok" : "err"}">${f.passed ? "PASS" : "FAIL"}</span> ${escHtml(redactSecrets(f.note))}${f.curlRepro ? `<pre class="mono">${escHtml(redactSecrets(f.curlRepro))}</pre>` : ""}</td></tr>`
    ),
    ...packet.idorProbes.map(
      (p) =>
        `<tr><td><span class="pill">IDOR</span></td><td class="mono">${escHtml(p.method)} ${escHtml(p.path)}</td><td class="mono">${p.ownerStatus} / ${p.secondUserStatus}</td><td><span class="badge ${p.passed ? "ok" : "err"}">${p.passed ? "PASS" : "FAIL"}</span> ${escHtml(redactSecrets(p.note))}${p.curlRepro ? `<pre class="mono">${escHtml(redactSecrets(p.curlRepro))}</pre>` : ""}</td></tr>`
    ),
  ];

  const probesHtml =
    apiRows.length === 0
      ? `<div class="muted">No newly modified protected or mutating API routes detected in diff.</div>`
      : `<table><thead><tr><th>Check</th><th>Endpoint</th><th>Status</th><th>Result</th></tr></thead><tbody>${apiRows.join("")}</tbody></table>`;

  const findingsHtml =
    packet.diff.findings.length === 0
      ? `<div class="ok-strip">Zero AST security, auth-removal, secret, or suppression regressions found across ${packet.diff.files.length} changed files.</div>`
      : packet.diff.findings
          .map(
            (f) => `
          <div class="finding ${f.severity}">
            <div class="finding-top">
              <strong>${escHtml(redactSecrets(f.title))}</strong>
              <span class="mono">${escHtml(f.file)}${f.line ? `:${f.line}` : ""}</span>
            </div>
            <div class="finding-detail">${escHtml(redactSecrets(f.detail))}</div>
            ${f.snippet ? `<pre class="mono">${escHtml(redactSecrets(f.snippet))}</pre>` : ""}
          </div>`
          )
          .join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>ProofGate Packet — ${escHtml(packet.diff.branchName)} (${escHtml(packet.verdict)})</title>
<style>
  :root {
    --bg: #FAF9F7; --surface: #FFFFFF; --surface-2: #F4F2EE; --border: rgba(24,24,27,.1);
    --border-soft: rgba(24,24,27,.07); --text: #141413; --muted: #575550; --subtle: #8A867E;
    --accent: #0F6A4A; --btn-active-bg: #141413; --btn-active-fg: #FFFFFF;
  }
  [data-theme="dark"] {
    --bg: #0E1013; --surface: #15171C; --surface-2: #1C1F26; --border: rgba(255,255,255,.1);
    --border-soft: rgba(255,255,255,.06); --text: #F2F0EC; --muted: #B4B0A8; --subtle: #7C7870;
    --accent: #22C55E; --btn-active-bg: #F2F0EC; --btn-active-fg: #0E1013;
  }
  body { margin:0; font-family:Inter,-apple-system,BlinkMacSystemFont,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
  .wrap { max-width:1180px; margin:0 auto; padding:28px 24px 64px; }
  .mono, code { font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace; }
  .hero { background:var(--surface); border:1px solid var(--border); border-radius:18px; padding:22px 24px; display:flex; flex-wrap:wrap; justify-content:space-between; gap:16px; align-items:center; margin-bottom:22px; }
  .hero-right { display:flex; align-items:center; gap:10px; }
  .theme-btn { font-size:12px; border:1px solid var(--border); background:var(--surface-2); color:var(--text); padding:6px 12px; border-radius:999px; cursor:pointer; }
  .verdict { font-size:13px; font-weight:700; padding:6px 14px; border-radius:999px; color:${verdictColor}; background:${verdictBg}; letter-spacing:.04em; }
  .meta { font-size:12.5px; color:var(--muted); margin-top:6px; }
  h2 { font-size:16px; margin:26px 0 12px; letter-spacing:-0.015em; }
  .card { background:var(--surface); border:1px solid var(--border); border-radius:16px; overflow:hidden; margin-bottom:18px; }
  .card-head { padding:14px 18px; border-bottom:1px solid var(--border-soft); display:flex; justify-content:space-between; align-items:center; gap:12px; }
  .route-title { font-size:14px; font-weight:700; }
  .pill { font-size:11px; background:var(--surface-2); color:var(--muted); padding:2px 8px; border-radius:999px; margin-left:6px; }
  .err-pill { background:rgba(185,28,28,.12); color:#DC2626; }
  .badge { font-size:11px; font-weight:700; padding:3px 9px; border-radius:999px; }
  .badge.ok { background:rgba(21,128,61,.14); color:#16A34A; }
  .badge.err { background:rgba(185,28,28,.14); color:#DC2626; }
  .chain-strip { background:var(--surface-2); color:var(--muted); padding:8px 18px; font-size:11.5px; border-bottom:1px solid var(--border-soft); }
  .chain-strip code { font-size:11px; color:var(--text); }
  .ok-strip { background:rgba(21,128,61,.09); color:#16A34A; padding:10px 18px; font-size:12.5px; font-weight:500; border-bottom:1px solid var(--border-soft); }
  .issue-box { background:rgba(185,28,28,.09); color:#DC2626; padding:12px 18px; font-size:12px; font-family:"JetBrains Mono",monospace; border-bottom:1px solid rgba(185,28,28,.2); }
  .shots { display:grid; grid-template-columns:minmax(0,2.2fr) minmax(0,1fr); gap:16px; padding:18px; align-items:start; }
  figure { margin:0; }
  figcaption { font-size:11.5px; color:var(--muted); margin-bottom:6px; }
  .fig-head { display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap; }
  .diff-tabs { display:inline-flex; gap:4px; }
  .dtab { font-size:11px; border:1px solid var(--border); background:var(--surface); color:var(--muted); padding:2px 8px; border-radius:6px; cursor:pointer; }
  .dtab.active { background:var(--btn-active-bg); color:var(--btn-active-fg); border-color:var(--btn-active-bg); }
  .warn-txt { color:#D97706; }
  .ok-txt { color:#16A34A; }
  img { width:100%; border-radius:10px; border:1px solid var(--border); display:block; }
  .finding { padding:12px 16px; border-bottom:1px solid var(--border-soft); font-size:13px; }
  .finding:last-child { border-bottom:none; }
  .finding.blocker { border-left:4px solid #DC2626; background:rgba(185,28,28,.05); }
  .finding.warning { border-left:4px solid #D97706; background:rgba(180,83,9,.05); }
  .finding-top { display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap; }
  .finding-detail { font-size:12px; color:var(--muted); margin-top:3px; }
  pre { background:#111318; color:#EAE8E3; padding:10px 12px; border-radius:8px; font-size:11.5px; overflow-x:auto; margin:8px 0 0; }
  table { width:100%; border-collapse:collapse; font-size:12.5px; }
  th, td { text-align:left; padding:10px 16px; border-bottom:1px solid var(--border-soft); vertical-align:top; }
  th { font-size:11px; text-transform:uppercase; letter-spacing:.06em; color:var(--subtle); background:var(--surface-2); }
  .muted { padding:14px 18px; font-size:12.5px; color:var(--subtle); }
  @media (max-width:860px) { .shots { grid-template-columns:1fr; } }
</style>
</head>
<body>
  <div class="wrap">
    <header class="hero">
      <div>
        <div style="font-size:20px;font-weight:700;letter-spacing:-0.02em">ProofGate PR Proof Packet</div>
        <div style="font-size:13.5px;margin-top:4px">${escHtml(redactSecrets(packet.summary))}</div>
        <div class="meta">
          Branch <strong class="mono">${escHtml(packet.diff.branchName)}</strong> (<span class="mono">${escHtml(packet.diff.headCommit)}</span> vs <span class="mono">${escHtml(packet.diff.baseRef)}</span>)
          · ${packet.diff.files.length} files (+${packet.diff.totalAdded} / -${packet.diff.totalRemoved})
          · Verified in ${(packet.durationMs / 1000).toFixed(1)}s
        </div>
      </div>
      <div class="hero-right">
        <button id="pg-theme-toggle" type="button" class="theme-btn">Dark</button>
        <div class="verdict">${escHtml(packet.verdict)}</div>
      </div>
    </header>

    <h2>1. Live Browser Proof (AST Impact Graph · Before/After Visual Diff · Network Storms)</h2>
    ${routeCards || `<div class="card"><div class="muted">No UI routes audited.</div></div>`}

    <h2>2. Live API Boundary Proofs (Auth · 500-Panic Fuzz · Cross-Tenant IDOR)</h2>
    <div class="card">${probesHtml}</div>

    <h2>3. AST, SQL Migration &amp; Deterministic Static Invariants</h2>
    <div class="card">${findingsHtml}</div>

    ${
      packet.diff.unverifiedFiles && packet.diff.unverifiedFiles.length > 0
        ? `<h2>4. Unverified Surface (Needs Human Eyes)</h2>
    <div class="card">
      <table>
        <thead><tr><th>File</th><th>Diff</th><th>Why Unverified</th></tr></thead>
        <tbody>
          ${packet.diff.unverifiedFiles
            .slice(0, 20)
            .map(
              (u) =>
                `<tr><td class="mono">${escHtml(u.path)}</td><td class="mono">+${u.added}/-${u.removed}</td><td>${escHtml(u.reason)}</td></tr>`
            )
            .join("")}
        </tbody>
      </table>
    </div>`
        : ""
    }
  </div>
  <script>
    const themeBtn = document.getElementById('pg-theme-toggle');
    const applyTheme = (t) => {
      document.documentElement.setAttribute('data-theme', t);
      if (themeBtn) themeBtn.textContent = t === 'dark' ? 'Light' : 'Dark';
    };
    try { applyTheme(localStorage.getItem('proofgate-theme') || 'light'); } catch { applyTheme('light'); }
    if (themeBtn) {
      themeBtn.addEventListener('click', () => {
        const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        applyTheme(next);
        try { localStorage.setItem('proofgate-theme', next); } catch {}
      });
    }
    document.querySelectorAll('.diff-tabs').forEach(group => {
      const img = document.getElementById(group.dataset.target);
      if (!img) return;
      group.querySelectorAll('.dtab').forEach(btn => {
        btn.addEventListener('click', () => {
          const nextSrc = img.dataset[btn.dataset.src];
          if (!nextSrc) return;
          img.src = nextSrc;
          group.querySelectorAll('.dtab').forEach(b => b.classList.remove('active'));
          btn.classList.add('active');
        });
      });
    });
  </script>
</body>
</html>`;
}

export function writeProofPacket(outDir: string, packet: ProofPacket): {
  markdownPath: string;
  htmlPath: string;
  jsonPath: string;
} {
  fs.mkdirSync(outDir, { recursive: true });
  const markdownPath = path.join(outDir, "PROOF_PACKET.md");
  const htmlPath = path.join(outDir, "proof-packet.html");
  const jsonPath = path.join(outDir, "proof-packet.json");

  fs.writeFileSync(markdownPath, renderMarkdownReport(packet), "utf8");
  fs.writeFileSync(htmlPath, renderHtmlReport(packet), "utf8");
  fs.writeFileSync(
    jsonPath,
    JSON.stringify(
      {
        ...packet,
        baseUrl: redactSecrets(packet.baseUrl),
        compareBaseUrl: packet.compareBaseUrl ? redactSecrets(packet.compareBaseUrl) : undefined,
        summary: redactSecrets(packet.summary),
        diff: {
          ...packet.diff,
          findings: packet.diff.findings.map((f) => ({
            ...f,
            title: redactSecrets(f.title),
            detail: redactSecrets(f.detail),
            snippet: f.snippet ? redactSecrets(f.snippet) : undefined,
          })),
        },
        authProbes: packet.authProbes.map((p) => ({
          ...p,
          url: redactSecrets(p.url),
          note: redactSecrets(p.note),
          curlRepro: p.curlRepro ? redactSecrets(p.curlRepro) : undefined,
        })),
        fuzzProbes: packet.fuzzProbes.map((f) => ({
          ...f,
          url: redactSecrets(f.url),
          note: redactSecrets(f.note),
          curlRepro: f.curlRepro ? redactSecrets(f.curlRepro) : undefined,
        })),
        idorProbes: packet.idorProbes.map((p) => ({
          ...p,
          url: redactSecrets(p.url),
          note: redactSecrets(p.note),
          curlRepro: p.curlRepro ? redactSecrets(p.curlRepro) : undefined,
        })),
        moneyPaths: packet.moneyPaths?.map((m) => ({
          ...m,
          failedStep: m.failedStep
            ? { ...m.failedStep, error: m.failedStep.error ? redactSecrets(m.failedStep.error) : undefined }
            : undefined,
          steps: m.steps.map((s) => ({ ...s, error: s.error ? redactSecrets(s.error) : undefined })),
        })),
        migrationDryRuns: packet.migrationDryRuns?.map((m) => ({
          ...m,
          error: m.error ? redactSecrets(m.error) : undefined,
        })),
        routes: packet.routes.map((r) => ({
          ...r,
          desktop: {
            ...r.desktop,
            finalUrl: redactSecrets(r.desktop.finalUrl),
            consoleErrors: r.desktop.consoleErrors.map((e) => redactSecrets(e)),
            pageErrors: r.desktop.pageErrors.map((e) => redactSecrets(e)),
            networkIssues: r.desktop.networkIssues.map((n) => ({
              ...n,
              url: redactSecrets(n.url),
              bodyPreview: n.bodyPreview ? redactSecrets(n.bodyPreview) : undefined,
            })),
            screenshotDataUrl: undefined,
            visualDiff: r.desktop.visualDiff
              ? {
                  ...r.desktop.visualDiff,
                  baseScreenshotDataUrl: undefined,
                  diffScreenshotDataUrl: undefined,
                }
              : undefined,
            modalsTested: r.desktop.modalsTested.map((m) => ({
              ...m,
              screenshotDataUrl: undefined,
            })),
          },
          mobile: {
            ...r.mobile,
            finalUrl: redactSecrets(r.mobile.finalUrl),
            consoleErrors: r.mobile.consoleErrors.map((e) => redactSecrets(e)),
            pageErrors: r.mobile.pageErrors.map((e) => redactSecrets(e)),
            networkIssues: r.mobile.networkIssues.map((n) => ({
              ...n,
              url: redactSecrets(n.url),
              bodyPreview: n.bodyPreview ? redactSecrets(n.bodyPreview) : undefined,
            })),
            screenshotDataUrl: undefined,
            visualDiff: r.mobile.visualDiff
              ? {
                  ...r.mobile.visualDiff,
                  baseScreenshotDataUrl: undefined,
                  diffScreenshotDataUrl: undefined,
                }
              : undefined,
          },
        })),
      },
      null,
      2
    ),
    "utf8"
  );

  return { markdownPath, htmlPath, jsonPath };
}
