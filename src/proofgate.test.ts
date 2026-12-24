import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parseGoRouterSource } from "./graph/goRouter.js";
import { buildTsSemanticGraph } from "./graph/tsGraph.js";
import { parseUnifiedDiffHunks } from "./graph/index.js";
import { computeVerdict, renderHtmlReport, renderMarkdownReport } from "./reportGenerator.js";
import { emitPlaywrightSpec } from "./specEmitter.js";
import type { DiffFileStat, ProofPacket } from "./types.js";

describe("parseGoRouterSource (brace-scoped chi parser)", () => {
  it("resolves nested r.Route prefixes and accurately tracks auth middleware scope", () => {
    const goCode = `package api
func (s *Server) buildRouter() {
	r := chi.NewRouter()
	r.Group(func(pr chi.Router) {
		pr.Use(s.authMiddleware)
		pr.Route("/api/v1", func(vr chi.Router) {
			vr.Post("/datasets/{id}/sync", s.handleSync)
			vr.Patch("/destinations/{id}", s.handlePatch)
		})
	})
	r.Route("/api/v1/portal", func(pr chi.Router) {
		pr.Patch("/destinations/{id}", s.handlePortalPatch)
	})
	// Oops: accidentally added outside auth group
	r.Post("/api/v1/admin/export", s.handleAdminExport)
}`;

    const res = parseGoRouterSource(goCode, "api/server.go");
    expect(res.fileUsesAuthMiddleware).toBe(true);
    expect(res.routes).toHaveLength(4);

    expect(res.routes[0]).toMatchObject({
      method: "POST",
      path: "/api/v1/datasets/{id}/sync",
      authMiddlewareInScope: true,
    });
    expect(res.routes[1]).toMatchObject({
      method: "PATCH",
      path: "/api/v1/destinations/{id}",
      authMiddlewareInScope: true,
    });
    expect(res.routes[2]).toMatchObject({
      method: "PATCH",
      path: "/api/v1/portal/destinations/{id}",
      authMiddlewareInScope: false,
    });
    expect(res.routes[3]).toMatchObject({
      method: "POST",
      path: "/api/v1/admin/export",
      authMiddlewareInScope: false,
      likelyProtected: true,
    });
  });
});

describe("buildTsSemanticGraph (TypeScript Compiler API reverse import graph + AST checks)", () => {
  it("traces leaf component edits across monorepo packages up to owning routes and catches AST security issues", () => {
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-tsgraph-"));
    try {
      fs.mkdirSync(path.join(tmpRepo, "portal/src"), { recursive: true });
      fs.mkdirSync(path.join(tmpRepo, "web/src/screens/customers"), { recursive: true });
      fs.writeFileSync(
        path.join(tmpRepo, "portal/package.json"),
        JSON.stringify({ name: "@acme/portal", main: "src/index.ts" })
      );
      fs.writeFileSync(
        path.join(tmpRepo, "portal/src/SetupGuideCard.tsx"),
        `export function SetupGuideCard() {\n  const leak = "sk_live_1234567890abcdef";\n  return <a href="mailto:bad@example.com">{leak}</a>;\n}\n`
      );
      fs.writeFileSync(
        path.join(tmpRepo, "portal/src/index.ts"),
        `export { SetupGuideCard } from "./SetupGuideCard";\n`
      );
      fs.writeFileSync(
        path.join(tmpRepo, "web/src/screens/customers/WidgetTab.tsx"),
        `import { SetupGuideCard } from "@acme/portal";\nexport function WidgetTab() { return <SetupGuideCard />; }\n`
      );
      fs.writeFileSync(
        path.join(tmpRepo, "web/src/screens/CustomersScreen.tsx"),
        `import { WidgetTab } from "./customers/WidgetTab";\nexport function CustomersScreen() { return <WidgetTab />; }\n`
      );

      const addedLines = new Map<string, Set<number>>([
        ["portal/src/SetupGuideCard.tsx", new Set([2, 3])],
      ]);

      const graph = buildTsSemanticGraph(tmpRepo, ["portal/src/SetupGuideCard.tsx"], addedLines, false);

      // Should trace cross-package from portal/src/SetupGuideCard.tsx -> /customers!
      expect(graph.routeImpacts).toHaveLength(1);
      expect(graph.routeImpacts[0].route).toBe("/customers");
      expect(graph.routeImpacts[0].impactChains[0]).toEqual([
        "portal/src/SetupGuideCard.tsx",
        "portal/src/index.ts",
        "web/src/screens/customers/WidgetTab.tsx",
        "/customers",
      ]);

      // AST findings: hardcoded secret (blocker) + mailto (warning)
      expect(graph.astFindings.some((f) => f.id.startsWith("ast-secret:") && f.severity === "blocker")).toBe(true);
      expect(graph.astFindings.some((f) => f.id.startsWith("ast-mailto:") && f.severity === "warning")).toBe(true);
    } finally {
      fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
  });
});

describe("parseUnifiedDiffHunks", () => {
  it("flags removed auth guards unless replaced in the same hunk, and flags large PRs", () => {
    const diff = [
      "diff --git a/api/server.go b/api/server.go",
      "@@ -10,3 +10,2 @@ func buildRouter() {",
      "-  r.Use(s.authMiddleware)",
      "+  r.Post(\"/api/v1/export\", s.handleExport)",
    ].join("\n");

    const files: DiffFileStat[] = [{ path: "api/server.go", added: 900, removed: 1, status: "M" }];
    const res = parseUnifiedDiffHunks(diff, files, { maxPrLines: 800 });

    expect(res.findings.some((f) => f.category === "auth" && f.severity === "blocker")).toBe(true);
    expect(res.findings.some((f) => f.id === "scope:large-pr" && f.severity === "warning")).toBe(true);
  });
});

describe("reportGenerator & specEmitter", () => {
  const basePacket: Omit<ProofPacket, "verdict" | "summary"> = {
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
      routeImpacts: [],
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
        note: "Rejected unauthenticated POST with HTTP 401",
      },
    ],
    fuzzProbes: [
      {
        method: "POST",
        path: "/api/v1/models",
        url: "http://127.0.0.1:4499/api/v1/models",
        payloadLabel: "malformed-json",
        status: 400,
        passed: true,
        leakedStackTrace: false,
        note: "Handled malformed-json cleanly with HTTP 400",
      },
    ],
    idorProbes: [],
    routes: [],
  };

  it("blocks on auth leaks, 500 fuzz crashes, or cross-tenant IDOR leaks", () => {
    expect(computeVerdict(basePacket).verdict).toBe("PASS");

    expect(
      computeVerdict({
        ...basePacket,
        fuzzProbes: [{ ...basePacket.fuzzProbes[0], status: 500, passed: false, leakedStackTrace: true }],
      }).verdict
    ).toBe("BLOCK");

    expect(
      computeVerdict({
        ...basePacket,
        idorProbes: [
          {
            method: "GET",
            path: "/api/v1/orders/ord_1",
            url: "http://127.0.0.1:4499/api/v1/orders/ord_1",
            ownerStatus: 200,
            secondUserStatus: 200,
            passed: false,
            note: "CROSS-TENANT IDOR LEAK",
          },
        ],
      }).verdict
    ).toBe("BLOCK");
  });

  it("renders markdown, self-contained HTML, and valid Playwright spec", () => {
    const packet: ProofPacket = { ...basePacket, ...computeVerdict(basePacket) };
    expect(renderMarkdownReport(packet)).toContain("ProofGate Verdict: **PASS**");
    expect(renderHtmlReport(packet)).toContain("ProofGate PR Proof Packet");

    const tmpFile = path.join(os.tmpdir(), `proofgate-test-${Date.now()}.spec.ts`);
    emitPlaywrightSpec(tmpFile, packet);
    const spec = fs.readFileSync(tmpFile, "utf8");
    expect(spec).toContain("res_0_post__api_v1_models");
    fs.unlinkSync(tmpFile);
  });
});
