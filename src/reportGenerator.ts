import fs from "node:fs";
import path from "node:path";
import type { ProofPacket, Verdict } from "./types.js";

function escHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function computeVerdict(packet: Omit<ProofPacket, "verdict" | "summary">): {
  verdict: Verdict;
  summary: string;
} {
  const blockers = packet.diff.findings.filter((f) => f.severity === "blocker").length;
  const warnings = packet.diff.findings.filter((f) => f.severity === "warning").length;
  const failedAuthProbes = packet.authProbes.filter((p) => !p.passed).length;
  const failedRoutes = packet.routes.filter((r) => !r.passed).length;
  const modalWarnings = packet.routes.reduce(
    (sum, r) =>
      sum +
      r.desktop.modalsTested.filter((m) => m.issues.length > 0).length,
    0
  );
  const mobileTapWarnings = packet.routes.reduce(
    (sum, r) => sum + (r.mobile.smallTapTargets > 0 ? 1 : 0),
    0
  );

  if (blockers > 0 || failedAuthProbes > 0 || failedRoutes > 0) {
    const parts: string[] = [];
    if (blockers > 0) parts.push(`${blockers} static blocker(s)`);
    if (failedAuthProbes > 0) parts.push(`${failedAuthProbes} unauthenticated API auth failure(s)`);
    if (failedRoutes > 0) parts.push(`${failedRoutes}/${packet.routes.length} route(s) failed browser verification`);
    return {
      verdict: "BLOCK",
      summary: `Blocked: ${parts.join(", ")}. Fix before merging.`,
    };
  }

  const totalWarns = warnings + modalWarnings + mobileTapWarnings;
  if (totalWarns > 0) {
    return {
      verdict: "WARN",
      summary: `Verified ${packet.routes.length} route(s) live across Desktop & Mobile with 0 blockers and ${totalWarns} warning(s) to review.`,
    };
  }

  return {
    verdict: "PASS",
    summary: `All ${packet.routes.length} route(s), ${packet.authProbes.length} auth boundary probe(s), and static invariants passed with zero errors.`,
  };
}

export function renderMarkdownReport(packet: ProofPacket): string {
  const icon = packet.verdict === "PASS" ? "✅" : packet.verdict === "WARN" ? "⚠️" : "🚫";
  const lines: string[] = [
    `# ${icon} ProofGate Verdict: **${packet.verdict}**`,
    "",
    `> ${packet.summary}`,
    "",
    `- **Branch / Commit:** \`${packet.diff.branchName}\` (\`${packet.diff.headCommit}\` vs \`${packet.diff.baseRef}\`)`,
    `- **Diff Blast Radius:** ${packet.diff.files.length} files (\`+${packet.diff.totalAdded}\` / \`-${packet.diff.totalRemoved}\`)`,
    `- **Target URL:** \`${packet.baseUrl}\` · **Duration:** ${(packet.durationMs / 1000).toFixed(1)}s`,
    "",
  ];

  lines.push("## 1. Live Browser Verification (Desktop 1440×900 & Mobile 390×844)", "");
  if (packet.routes.length === 0) {
    lines.push("_No UI routes verified._", "");
  } else {
    lines.push(
      "| Route | Source | Desktop | Mobile | Console / Page Errs | HTTP ≥400 | Interactive Probed |",
      "|---|---|---|---|---|---|---|"
    );
    for (const r of packet.routes) {
      const dStatus = r.desktop.passed ? "✅ Pass" : `🚫 Fail (${r.desktop.horizontalOverflowPx}px ovf)`;
      const mStatus = r.mobile.passed ? "✅ Pass" : `🚫 Fail (${r.mobile.horizontalOverflowPx}px ovf)`;
      const errs =
        r.desktop.consoleErrors.length +
        r.desktop.pageErrors.length +
        r.mobile.consoleErrors.length +
        r.mobile.pageErrors.length;
      const net = r.desktop.networkIssues.length + r.mobile.networkIssues.length;
      const probed = [
        r.desktop.tabsTested.length > 0 ? `${r.desktop.tabsTested.length} tab(s)` : "",
        r.desktop.modalsTested.length > 0 ? `${r.desktop.modalsTested.length} modal(s)` : "",
      ]
        .filter(Boolean)
        .join(", ") || "—";
      lines.push(`| \`${r.route}\` | ${r.source} | ${dStatus} | ${mStatus} | ${errs} | ${net} | ${probed} |`);
    }
    lines.push("");

    const browserNotes: string[] = [];
    for (const r of packet.routes) {
      if (r.mobile.smallTapTargets > 0) {
        browserNotes.push(`- ⚠️ \`${r.route}\` (mobile): ${r.mobile.smallTapTargets} visible button(s) under 30px tall`);
      }
      for (const m of r.desktop.modalsTested) {
        for (const mi of m.issues) {
          browserNotes.push(`- ⚠️ \`${r.route}\` modal "${m.triggerLabel}": ${mi}`);
        }
      }
      for (const vp of [r.desktop, r.mobile]) {
        for (const e of vp.consoleErrors) browserNotes.push(`- 🚫 \`${r.route}\` (${vp.viewport}) console.error: \`${e}\``);
        for (const e of vp.pageErrors) browserNotes.push(`- 🚫 \`${r.route}\` (${vp.viewport}) pageerror: \`${e}\``);
        for (const n of vp.networkIssues) browserNotes.push(`- 🚫 \`${r.route}\` (${vp.viewport}) HTTP ${n.status} ${n.method} \`${n.url}\``);
      }
    }
    if (browserNotes.length > 0) {
      lines.push("**Browser Findings:**", "", ...browserNotes, "");
    }
  }

  lines.push("## 2. Live Unauthenticated Auth Boundary Probes", "");
  if (packet.authProbes.length === 0) {
    lines.push("_No protected API routes changed in this diff._", "");
  } else {
    lines.push("| Endpoint | Unauthenticated HTTP | Result |", "|---|---|---|");
    for (const p of packet.authProbes) {
      lines.push(`| \`${p.method} ${p.path}\` | \`${p.status}\` | ${p.passed ? "✅" : "🚫"} ${p.note} |`);
    }
    lines.push("");
  }

  lines.push("## 3. Deterministic Static & Security Invariants", "");
  if (packet.diff.findings.length === 0) {
    lines.push("✅ Zero security, auth-removal, secret, or suppression regressions detected in diff.", "");
  } else {
    lines.push("| Severity | Category | Location | Finding |", "|---|---|---|---|");
    for (const f of packet.diff.findings) {
      const badge = f.severity === "blocker" ? "🚫 BLOCKER" : "⚠️ WARN";
      const loc = f.line ? `\`${f.file}:${f.line}\`` : `\`${f.file}\``;
      lines.push(`| ${badge} | ${f.category} | ${loc} | **${f.title}** — ${f.detail} |`);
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
    packet.verdict === "PASS" ? "#15803D" : packet.verdict === "WARN" ? "#B45309" : "#B91C1C";
  const verdictBg =
    packet.verdict === "PASS"
      ? "rgba(21,128,61,0.11)"
      : packet.verdict === "WARN"
      ? "rgba(180,83,9,0.12)"
      : "rgba(185,28,28,0.11)";

  const routeCards = packet.routes
    .map((r) => {
      const issues: string[] = [];
      for (const vp of [r.desktop, r.mobile]) {
        if (vp.horizontalOverflowPx > 0) issues.push(`${vp.viewport}: ${vp.horizontalOverflowPx}px horizontal overflow`);
        if (vp.brokenImages > 0) issues.push(`${vp.viewport}: ${vp.brokenImages} broken image(s)`);
        if (vp.nestedInteractive > 0) issues.push(`${vp.viewport}: ${vp.nestedInteractive} nested interactive element(s)`);
        if (vp.unlabeledIconButtons > 0) issues.push(`${vp.viewport}: ${vp.unlabeledIconButtons} unlabeled icon button(s)`);
        for (const e of vp.consoleErrors) issues.push(`${vp.viewport} console.error: ${e}`);
        for (const e of vp.pageErrors) issues.push(`${vp.viewport} pageerror: ${e}`);
        for (const n of vp.networkIssues) issues.push(`${vp.viewport} HTTP ${n.status} ${n.method} ${n.url}`);
      }
      for (const m of r.desktop.modalsTested) {
        for (const mi of m.issues) issues.push(`modal "${m.triggerLabel}": ${mi}`);
      }
      if (r.mobile.smallTapTargets > 0) {
        issues.push(`mobile warning: ${r.mobile.smallTapTargets} button(s) under 30px tall`);
      }

      return `
      <section class="card">
        <div class="card-head">
          <div>
            <span class="mono route-title">${escHtml(r.route)}</span>
            <span class="pill">${escHtml(r.source)}</span>
          </div>
          <span class="badge ${r.passed ? "ok" : "err"}">${r.passed ? "VERIFIED" : "FAILED"}</span>
        </div>
        ${
          issues.length > 0
            ? `<div class="issue-box">${issues.map((i) => `<div>• ${escHtml(i)}</div>`).join("")}</div>`
            : `<div class="ok-strip">Zero console errors · Zero HTTP ≥400 · 0px overflow on Desktop &amp; Mobile${
                r.desktop.tabsTested.length ? ` · Tabs clicked: ${escHtml(r.desktop.tabsTested.join(", "))}` : ""
              }${
                r.desktop.modalsTested.length
                  ? ` · Modal verified: ${escHtml(r.desktop.modalsTested.map((m) => m.triggerLabel).join(", "))}`
                  : ""
              }</div>`
        }
        <div class="shots">
          <figure>
            <figcaption>Desktop (1440×900) · <code>${escHtml(r.desktop.finalUrl)}</code></figcaption>
            <img src="${r.desktop.screenshotDataUrl}" alt="Desktop screenshot of ${escHtml(r.route)}" />
          </figure>
          <figure class="mobile-fig">
            <figcaption>Mobile (390×844)</figcaption>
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

  const findingsHtml =
    packet.diff.findings.length === 0
      ? `<div class="ok-strip">Zero static security, auth-removal, secret, or suppression issues found across ${packet.diff.files.length} changed files.</div>`
      : packet.diff.findings
          .map(
            (f) => `
          <div class="finding ${f.severity}">
            <div class="finding-top">
              <strong>${escHtml(f.title)}</strong>
              <span class="mono">${escHtml(f.file)}${f.line ? `:${f.line}` : ""}</span>
            </div>
            <div class="finding-detail">${escHtml(f.detail)}</div>
            ${f.snippet ? `<pre class="mono">${escHtml(f.snippet)}</pre>` : ""}
          </div>`
          )
          .join("");

  const probesHtml =
    packet.authProbes.length === 0
      ? `<div class="muted">No newly modified protected API routes detected in diff.</div>`
      : `<table><thead><tr><th>Endpoint</th><th>Unauth Status</th><th>Result</th></tr></thead><tbody>${packet.authProbes
          .map(
            (p) =>
              `<tr><td class="mono">${escHtml(p.method)} ${escHtml(p.path)}</td><td class="mono">${p.status}</td><td><span class="badge ${p.passed ? "ok" : "err"}">${p.passed ? "PASS" : "FAIL"}</span> ${escHtml(p.note)}</td></tr>`
          )
          .join("")}</tbody></table>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>ProofGate Packet — ${escHtml(packet.diff.branchName)} (${escHtml(packet.verdict)})</title>
<style>
  body { margin:0; font-family:Inter,-apple-system,BlinkMacSystemFont,sans-serif; background:#FAF9F7; color:#141413; line-height:1.5; }
  .wrap { max-width:1160px; margin:0 auto; padding:28px 24px 64px; }
  .mono { font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace; }
  .hero { background:#fff; border:1px solid rgba(24,24,27,.1); border-radius:18px; padding:22px 24px; display:flex; flex-wrap:wrap; justify-content:space-between; gap:16px; align-items:center; margin-bottom:22px; }
  .verdict { font-size:13px; font-weight:700; padding:6px 14px; border-radius:999px; color:${verdictColor}; background:${verdictBg}; letter-spacing:.04em; }
  .meta { font-size:12.5px; color:#575550; margin-top:6px; }
  h2 { font-size:16px; margin:26px 0 12px; letter-spacing:-0.015em; }
  .card { background:#fff; border:1px solid rgba(24,24,27,.1); border-radius:16px; overflow:hidden; margin-bottom:18px; }
  .card-head { padding:14px 18px; border-bottom:1px solid rgba(24,24,27,.08); display:flex; justify-content:space-between; align-items:center; gap:12px; }
  .route-title { font-size:14px; font-weight:700; }
  .pill { font-size:11px; background:#F4F2EE; color:#575550; padding:2px 8px; border-radius:999px; margin-left:8px; }
  .badge { font-size:11px; font-weight:700; padding:3px 9px; border-radius:999px; }
  .badge.ok { background:rgba(21,128,61,.11); color:#15803D; }
  .badge.err { background:rgba(185,28,28,.11); color:#B91C1C; }
  .ok-strip { background:rgba(21,128,61,.07); color:#15803D; padding:10px 18px; font-size:12.5px; font-weight:500; border-bottom:1px solid rgba(24,24,27,.06); }
  .issue-box { background:rgba(185,28,28,.08); color:#B91C1C; padding:12px 18px; font-size:12px; font-family:"JetBrains Mono",monospace; border-bottom:1px solid rgba(185,28,28,.18); }
  .shots { display:grid; grid-template-columns:minmax(0,2.2fr) minmax(0,1fr); gap:16px; padding:18px; align-items:start; }
  figure { margin:0; }
  figcaption { font-size:11.5px; color:#575550; margin-bottom:6px; }
  img { width:100%; border-radius:10px; border:1px solid rgba(24,24,27,.12); display:block; }
  .finding { padding:12px 16px; border-bottom:1px solid rgba(24,24,27,.08); font-size:13px; }
  .finding:last-child { border-bottom:none; }
  .finding.blocker { border-left:4px solid #B91C1C; background:rgba(185,28,28,.04); }
  .finding.warning { border-left:4px solid #B45309; background:rgba(180,83,9,.04); }
  .finding-top { display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap; }
  .finding-detail { font-size:12px; color:#575550; margin-top:3px; }
  pre { background:#15171C; color:#EAE8E3; padding:10px 12px; border-radius:8px; font-size:11.5px; overflow-x:auto; margin:8px 0 0; }
  table { width:100%; border-collapse:collapse; font-size:12.5px; }
  th, td { text-align:left; padding:10px 16px; border-bottom:1px solid rgba(24,24,27,.08); }
  th { font-size:11px; text-transform:uppercase; letter-spacing:.06em; color:#8A867E; background:#FAF9F7; }
  .muted { padding:14px 18px; font-size:12.5px; color:#8A867E; }
  @media (max-width:860px) { .shots { grid-template-columns:1fr; } }
</style>
</head>
<body>
  <div class="wrap">
    <header class="hero">
      <div>
        <div style="font-size:20px;font-weight:700;letter-spacing:-0.02em">ProofGate PR Proof Packet</div>
        <div style="font-size:13.5px;margin-top:4px">${escHtml(packet.summary)}</div>
        <div class="meta">
          Branch <strong class="mono">${escHtml(packet.diff.branchName)}</strong> (<span class="mono">${escHtml(packet.diff.headCommit)}</span> vs <span class="mono">${escHtml(packet.diff.baseRef)}</span>)
          · ${packet.diff.files.length} files (+${packet.diff.totalAdded} / -${packet.diff.totalRemoved})
          · Verified in ${(packet.durationMs / 1000).toFixed(1)}s
        </div>
      </div>
      <div class="verdict">${escHtml(packet.verdict)}</div>
    </header>

    <h2>1. Live Browser Proof (Desktop &amp; Mobile Screenshots)</h2>
    ${routeCards || `<div class="card"><div class="muted">No UI routes audited.</div></div>`}

    <h2>2. Live Unauthenticated Auth Boundary Probes</h2>
    <div class="card">${probesHtml}</div>

    <h2>3. Deterministic Static &amp; Security Invariants</h2>
    <div class="card">${findingsHtml}</div>
  </div>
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
        routes: packet.routes.map((r) => ({
          ...r,
          desktop: {
            ...r.desktop,
            screenshotDataUrl: undefined,
            modalsTested: r.desktop.modalsTested.map((m) => ({
              ...m,
              screenshotDataUrl: undefined,
            })),
          },
          mobile: { ...r.mobile, screenshotDataUrl: undefined },
        })),
      },
      null,
      2
    ),
    "utf8"
  );

  return { markdownPath, htmlPath, jsonPath };
}
