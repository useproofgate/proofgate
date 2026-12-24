import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { analyzeUnifiedDiff, inferUiRoutesFromFiles } from "./diffAnalyzer.js";
import { computeVerdict, renderHtmlReport, renderMarkdownReport } from "./reportGenerator.js";
import { emitPlaywrightSpec } from "./specEmitter.js";
import type { DiffFileStat, ProofPacket } from "./types.js";

describe("inferUiRoutesFromFiles", () => {
  it("infers Next.js App Router and React screen routes while ignoring auth/hosted screens", () => {
    const files: DiffFileStat[] = [
      { path: "app/(dashboard)/billing/page.tsx", added: 10, removed: 2, status: "M" },
      { path: "web/src/screens/DatasetsScreen.tsx", added: 20, removed: 5, status: "M" },
      { path: "web/src/screens/customers/SyncsTab.tsx", added: 30, removed: 1, status: "M" },
      { path: "web/src/screens/LoginScreen.tsx", added: 5, removed: 0, status: "M" },
      { path: "web/src/screens/HostedConnectScreen.tsx", added: 5, removed: 0, status: "A" },
      { path: "web/src/App.tsx", added: 3, removed: 1, status: "M" },
    ];
    expect(inferUiRoutesFromFiles(files)).toEqual(["/", "/billing", "/customers", "/datasets"]);
  });
});

describe("analyzeUnifiedDiff", () => {
  it("flags removed auth guards, hardcoded secrets, XSS eval, ts-ignore, mailto, and discovers API routes", () => {
    const diff = [
      "diff --git a/api/server.go b/api/server.go",
      "@@ -10,5 +10,8 @@ func buildRouter() {",
      "-  r.Use(s.authMiddleware)",
      "+  r.Post(\"/api/v1/datasets/{id}/export\", s.handleExport)",
      "+  r.Post(\"/api/v1/public/contact\", s.handleContact)",
      "+  key := \"sk_live_1234567890abcdef\"",
      "diff --git a/web/src/Card.tsx b/web/src/Card.tsx",
      "@@ -1,2 +1,5 @@",
      "+// @ts-ignore",
      "+<div dangerouslySetInnerHTML={{ __html: userInput }} />",
      "+<a href=\"mailto:help@example.com\">Email</a>",
      "diff --git a/api/server_test.go b/api/server_test.go",
      "@@ -1,1 +1,2 @@",
      "+const testKey = \"sk_live_9999999999abcdef\"",
    ].join("\n");

    const files: DiffFileStat[] = [
      { path: "api/server.go", added: 4, removed: 1, status: "M" },
      { path: "web/src/Card.tsx", added: 3, removed: 0, status: "M" },
      { path: "api/server_test.go", added: 1, removed: 0, status: "M" },
    ];

    const { findings, changedApiRoutes } = analyzeUnifiedDiff(diff, files);

    // Blockers: removed auth, hardcoded secret (test file ignored), dangerouslySetInnerHTML
    const blockers = findings.filter((f) => f.severity === "blocker");
    expect(blockers.map((b) => b.category).sort()).toEqual(["auth", "security", "security"]);

    // Warnings: @ts-ignore, mailto:
    const warnings = findings.filter((f) => f.severity === "warning");
    expect(warnings.map((w) => w.category)).toEqual(["hygiene", "hygiene"]);

    // Discovered routes: export is protected, contact is public
    expect(changedApiRoutes).toHaveLength(2);
    expect(changedApiRoutes[0]).toMatchObject({
      method: "POST",
      path: "/api/v1/datasets/{id}/export",
      likelyProtected: true,
    });
    expect(changedApiRoutes[1]).toMatchObject({
      method: "POST",
      path: "/api/v1/public/contact",
      likelyProtected: false,
    });
  });

  it("does not flag auth removal when an equivalent guard is added in the same hunk", () => {
    const diff = [
      "diff --git a/api/server.go b/api/server.go",
      "@@ -10,3 +10,3 @@ func buildRouter() {",
      "-  r.Use(s.authMiddleware)",
      "+  r.Use(s.requireAuth)",
    ].join("\n");
    const { findings } = analyzeUnifiedDiff(diff, [{ path: "api/server.go", added: 1, removed: 1, status: "M" }]);
    expect(findings).toHaveLength(0);
  });

  it("emits a large-PR scope warning when non-lockfile additions exceed maxPrLines", () => {
    const { findings } = analyzeUnifiedDiff(
      "",
      [
        { path: "web/src/App.tsx", added: 900, removed: 10, status: "M" },
        { path: "package-lock.json", added: 5000, removed: 0, status: "M" },
      ],
      { maxPrLines: 800 }
    );
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe("scope:large-pr");
    expect(findings[0].severity).toBe("warning");
  });
});

describe("reportGenerator & specEmitter", () => {
  const samplePacketBase: Omit<ProofPacket, "verdict" | "summary"> = {
    generatedAt: "2026-12-24T00:00:00.000Z",
    baseUrl: "http://127.0.0.1:4499",
    durationMs: 2400,
    diff: {
      repoPath: "/tmp/repo",
      baseRef: "main",
      headRef: "HEAD",
      branchName: "feat/exports",
      headCommit: "abc1234",
      files: [{ path: "web/src/screens/DatasetsScreen.tsx", added: 42, removed: 5, status: "M" }],
      totalAdded: 42,
      totalRemoved: 5,
      inferredUiRoutes: ["/datasets"],
      changedApiRoutes: [],
      findings: [],
    },
    authProbes: [
      {
        method: "POST",
        path: "/api/v1/models",
        url: "http://127.0.0.1:4499/api/v1/models",
        status: 401,
        passed: true,
        note: "Correctly rejected unauthenticated POST with HTTP 401",
      },
      {
        method: "GET",
        path: "/api/v1/models",
        url: "http://127.0.0.1:4499/api/v1/models",
        status: 401,
        passed: true,
        note: "Correctly rejected unauthenticated GET with HTTP 401",
      },
    ],
    routes: [
      {
        route: "/datasets",
        source: "diff-inferred",
        passed: true,
        desktop: {
          viewport: "desktop",
          width: 1440,
          height: 900,
          finalUrl: "http://127.0.0.1:4499/datasets",
          horizontalOverflowPx: 0,
          brokenImages: 0,
          nestedInteractive: 0,
          unlabeledIconButtons: 0,
          mailtoLinks: 0,
          smallTapTargets: 0,
          consoleErrors: [],
          pageErrors: [],
          networkIssues: [],
          tabsTested: [],
          modalsTested: [],
          screenshotPath: "/tmp/datasets_desktop.png",
          screenshotDataUrl: "data:image/png;base64,AAAA",
          passed: true,
        },
        mobile: {
          viewport: "mobile",
          width: 390,
          height: 844,
          finalUrl: "http://127.0.0.1:4499/datasets",
          horizontalOverflowPx: 0,
          brokenImages: 0,
          nestedInteractive: 0,
          unlabeledIconButtons: 0,
          mailtoLinks: 0,
          smallTapTargets: 0,
          consoleErrors: [],
          pageErrors: [],
          networkIssues: [],
          tabsTested: [],
          modalsTested: [],
          screenshotPath: "/tmp/datasets_mobile.png",
          screenshotDataUrl: "data:image/png;base64,BBBB",
          passed: true,
        },
      },
    ],
  };

  it("computes PASS, WARN, and BLOCK verdicts deterministically", () => {
    expect(computeVerdict(samplePacketBase).verdict).toBe("PASS");

    const withFailedProbe = {
      ...samplePacketBase,
      authProbes: [{ ...samplePacketBase.authProbes[0], status: 200, passed: false }],
    };
    expect(computeVerdict(withFailedProbe).verdict).toBe("BLOCK");

    const withWarning = {
      ...samplePacketBase,
      diff: {
        ...samplePacketBase.diff,
        findings: [
          {
            id: "w1",
            severity: "warning" as const,
            category: "hygiene" as const,
            file: "a.tsx",
            title: "Warn",
            detail: "Detail",
          },
        ],
      },
    };
    expect(computeVerdict(withWarning).verdict).toBe("WARN");
  });

  it("renders markdown, self-contained HTML, and valid Playwright spec with unique variable names", () => {
    const packet: ProofPacket = { ...samplePacketBase, ...computeVerdict(samplePacketBase) };
    const md = renderMarkdownReport(packet);
    expect(md).toContain("ProofGate Verdict: **PASS**");
    expect(md).toContain("POST /api/v1/models");

    const html = renderHtmlReport(packet);
    expect(html).toContain("ProofGate PR Proof Packet");
    expect(html).toContain("data:image/png;base64,AAAA");

    const tmpFile = path.join(os.tmpdir(), `proofgate-test-${Date.now()}.spec.ts`);
    emitPlaywrightSpec(tmpFile, packet);
    const spec = fs.readFileSync(tmpFile, "utf8");
    expect(spec).toContain("res_0_post__api_v1_models");
    expect(spec).toContain("res_1_get__api_v1_models");
    fs.unlinkSync(tmpFile);
  });
});
