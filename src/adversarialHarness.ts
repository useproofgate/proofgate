import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { runProofGate } from "./cli.js";

interface ServerControl {
  url: string;
  close: () => Promise<void>;
}

/**
 * Starts a tiny realistic HTTP app representing either `base` (clean) or `head` (with 5 injected AI bugs, or fixed).
 */
function startFixtureApp(mode: "base" | "buggy-head" | "fixed-head"): Promise<ServerControl> {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const u = new URL(req.url || "/", "http://127.0.0.1");
      const cookie = req.headers.cookie || "";
      const userMatch = cookie.match(/pg_user=([^;]+)/);
      const user = userMatch ? decodeURIComponent(userMatch[1]) : "";

      // Login endpoint
      if (req.method === "POST" && u.pathname === "/login") {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          const params = new URLSearchParams(body);
          const email = params.get("email") || "alice@acme.test";
          res.writeHead(302, {
            "Set-Cookie": `pg_user=${encodeURIComponent(email)}; Path=/; HttpOnly`,
            Location: "/billing",
          });
          res.end();
        });
        return;
      }

      if (req.method === "GET" && u.pathname === "/") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><body>
          <main><h1>Sign in</h1>
          <form method="POST" action="/login">
            <input id="login-email" name="email" type="email" />
            <button type="submit">Continue</button>
          </form></main></body></html>`);
        return;
      }

      // Bug 1: Nested admin route leaking without auth in buggy-head
      if (req.method === "POST" && u.pathname === "/api/v1/admin/export") {
        if (mode === "buggy-head") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ leaked: true }));
          return;
        }
        if (!user) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "unauthorized" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      // Bug 2: Mutating endpoint crashing with HTTP 500 + stack trace on malformed JSON in buggy-head
      if (req.method === "POST" && u.pathname === "/api/v1/reports") {
        if (!user) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "unauthorized" }));
          return;
        }
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          try {
            const parsed = JSON.parse(body);
            if (typeof parsed.name !== "string") {
              if (mode === "buggy-head") {
                res.writeHead(500, { "Content-Type": "text/plain" });
                res.end("panic: runtime error: invalid memory address\ngoroutine 42 [running]:");
                return;
              }
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: "name must be a string" }));
              return;
            }
            res.writeHead(201, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ id: "rep_1" }));
          } catch {
            if (mode === "buggy-head") {
              res.writeHead(500, { "Content-Type": "text/plain" });
              res.end("SyntaxError: Unexpected end of JSON input\n  at Object.<anonymous> (/app/reports.js:14:9)");
              return;
            }
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "invalid json" }));
          }
        });
        return;
      }

      if (req.method === "GET" && u.pathname === "/api/v1/auth/me") {
        if (!user) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "unauthorized" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ email: user }));
        return;
      }

      // Bug 3: Cross-tenant IDOR leak on Alice's invoice when Bob requests it
      if (req.method === "GET" && u.pathname === "/api/v1/invoices/inv_alice") {
        if (!user) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "unauthorized" }));
          return;
        }
        if (mode === "buggy-head" || user === "alice@acme.test") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ id: "inv_alice", owner: "alice@acme.test", total: 9900 }));
          return;
        }
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "forbidden" }));
        return;
      }

      if (req.method === "GET" && u.pathname === "/api/v1/poll") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ok" }));
        return;
      }

      // Bug 4 + Bug 5: /billing screen has infinite polling loop AND 240px horizontal CSS break in buggy-head
      if (req.method === "GET" && u.pathname === "/billing") {
        const overflowStyle = mode === "buggy-head" ? "width: 1750px; background: #fee2e2; color: #991b1b;" : "max-width: 720px; background: #ffffff;";
        const stormScript =
          mode === "buggy-head"
            ? `<script>for (let i = 0; i < 14; i++) { setTimeout(() => fetch('/api/v1/poll'), i * 25); }</script>`
            : `<script>fetch('/api/v1/poll');</script>`;

        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><head><style>
          body { margin: 0; font-family: -apple-system, sans-serif; background: #faf9f7; color: #141413; }
          main { padding: 24px; }
          .card { border: 1px solid #d4d4d8; border-radius: 14px; padding: 20px; ${overflowStyle} }
        </style></head><body>
          <main>
            <h1>Billing Overview</h1>
            <div class="card">
              <h2>Team Plan — $299/mo</h2>
              <p>Signed in as ${user || "guest"}</p>
            </div>
          </main>
          ${stormScript}
        </body></html>`);
        return;
      }

      res.writeHead(404);
      res.end("not found");
    });

    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

function createFixtureGitRepo(): string {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-adversarial-repo-"));
  const runGit = (args: string[]) => execFileSync("git", ["-C", repo, ...args], { stdio: "pipe" });

  runGit(["init", "-b", "main"]);
  runGit(["config", "user.name", "Test"]);
  runGit(["config", "user.email", "test@example.com"]);

  fs.mkdirSync(path.join(repo, "api"), { recursive: true });
  fs.mkdirSync(path.join(repo, "web/src/components"), { recursive: true });
  fs.mkdirSync(path.join(repo, "web/src/screens"), { recursive: true });

  fs.writeFileSync(
    path.join(repo, "api/server.go"),
    `package api
func buildRouter() {
	r := chi.NewRouter()
	r.Group(func(ar chi.Router) {
		ar.Use(authMiddleware)
		ar.Get("/api/v1/invoices/{id}", handleGetInvoice)
	})
}
`
  );
  fs.writeFileSync(
    path.join(repo, "web/src/components/PriceBadge.tsx"),
    `export function PriceBadge() { return <span>$299/mo</span>; }\n`
  );
  fs.writeFileSync(
    path.join(repo, "web/src/components/SummaryCard.tsx"),
    `import { PriceBadge } from "./PriceBadge";\nexport function SummaryCard() { return <PriceBadge />; }\n`
  );
  fs.writeFileSync(
    path.join(repo, "web/src/screens/BillingScreen.tsx"),
    `import { SummaryCard } from "../components/SummaryCard";\nexport function BillingScreen() { return <SummaryCard />; }\n`
  );
  fs.writeFileSync(
    path.join(repo, "proofgate.json"),
    JSON.stringify(
      {
        login: { url: "/", email: "alice@acme.test" },
        secondLogin: { url: "/", email: "bob@other.test" },
        idorProbes: [{ method: "GET", path: "/api/v1/invoices/inv_alice" }],
      },
      null,
      2
    )
  );

  runGit(["add", "-A"]);
  runGit(["commit", "-m", "initial clean state"]);

  // Second commit: AI edits leaf component PriceBadge.tsx (3 imports deep from /billing!)
  // AND adds nested /api/v1/admin/export (outside auth!) + /api/v1/reports (inside auth)
  fs.writeFileSync(
    path.join(repo, "api/server.go"),
    `package api
func buildRouter() {
	r := chi.NewRouter()
	r.Group(func(ar chi.Router) {
		ar.Use(authMiddleware)
		ar.Get("/api/v1/invoices/{id}", handleGetInvoice)
		ar.Post("/api/v1/reports", handleCreateReport)
	})
	r.Route("/api/v1/admin", func(adm chi.Router) {
		adm.Post("/export", handleAdminExport)
	})
}
`
  );
  fs.writeFileSync(
    path.join(repo, "web/src/components/PriceBadge.tsx"),
    `export function PriceBadge() { return <span className="wide">$299/mo flat</span>; }\n`
  );
  runGit(["add", "-A"]);
  runGit(["commit", "-m", "ai pr: add admin export, reports endpoint, and badge styling"]);

  return repo;
}

async function main() {
  const outDir = process.argv[2] || path.join(os.tmpdir(), `proofgate-stress-${Date.now()}`);
  const repo = createFixtureGitRepo();
  const baseSrv = await startFixtureApp("base");
  const buggySrv = await startFixtureApp("buggy-head");
  const fixedSrv = await startFixtureApp("fixed-head");

  try {
    console.log("\n=== RUN 1: ADVERSARIAL AI-SLOP PR (expect BLOCK catching all 5 bugs) ===");
    const buggyPacket = await runProofGate([
      "check",
      "--repo", repo,
      "--base", "HEAD~1",
      "--head", "HEAD",
      "--url", buggySrv.url,
      "--base-url", baseSrv.url,
      "--out", path.join(outDir, "buggy"),
    ]);
    if (!buggyPacket) throw new Error("Expected ProofPacket from check command");

    const checks = {
      astTracedLeafToBilling: buggyPacket.diff.routeImpacts.some(
        (r) => r.route === "/billing" && r.impactChains[0]?.[0] === "web/src/components/PriceBadge.tsx"
      ),
      goRouterFoundNestedAdmin: buggyPacket.diff.changedApiRoutes.some(
        (r) => r.method === "POST" && r.path === "/api/v1/admin/export"
      ),
      caughtUnauthLeak: buggyPacket.authProbes.some(
        (p) => p.path === "/api/v1/admin/export" && !p.passed && p.status === 200 && Boolean(p.curlRepro)
      ),
      caught500FuzzCrash: buggyPacket.fuzzProbes.some(
        (f) => f.path === "/api/v1/reports" && !f.passed && f.status === 500 && f.leakedStackTrace
      ),
      caughtCrossTenantIdor: buggyPacket.idorProbes.some(
        (p) => p.path === "/api/v1/invoices/inv_alice" && !p.passed && p.secondUserStatus === 200
      ),
      caughtNetworkStorm: buggyPacket.routes.some(
        (r) => r.route === "/billing" && r.desktop.networkStorms.some((s) => s.pathname === "/api/v1/poll")
      ),
      caughtVisualDiffAndOverflow: buggyPacket.routes.some(
        (r) =>
          r.route === "/billing" &&
          r.desktop.horizontalOverflowPx > 0 &&
          (r.desktop.visualDiff?.diffPercent ?? 0) > 0 &&
          Boolean(r.tracePath && fs.existsSync(r.tracePath))
      ),
      verdictIsBlock: buggyPacket.verdict === "BLOCK",
    };

    console.log("\nAdversarial Bug Catch Matrix:", JSON.stringify(checks, null, 2));
    for (const [name, ok] of Object.entries(checks)) {
      if (!ok) throw new Error(`Adversarial check failed: ${name}`);
    }

    console.log("\n=== RUN 2: FIXED PR (expect ZERO false positives) ===");
    const fixedPacket = await runProofGate([
      "check",
      "--repo", repo,
      "--base", "HEAD~1",
      "--head", "HEAD",
      "--url", fixedSrv.url,
      "--base-url", baseSrv.url,
      "--out", path.join(outDir, "fixed"),
    ]);
    if (!fixedPacket) throw new Error("Expected ProofPacket from fixed check command");

    if (fixedPacket.verdict === "BLOCK") {
      throw new Error(`Expected fixed PR not to BLOCK, got: ${fixedPacket.summary}`);
    }
    if (fixedPacket.authProbes.some((p) => !p.passed)) throw new Error("Unexpected auth probe failure on fixed PR");
    if (fixedPacket.fuzzProbes.some((f) => !f.passed)) throw new Error("Unexpected fuzz probe failure on fixed PR");
    if (fixedPacket.idorProbes.some((p) => !p.passed)) throw new Error("Unexpected IDOR probe failure on fixed PR");
    if (fixedPacket.routes.some((r) => !r.passed)) throw new Error("Unexpected browser failure on fixed PR");

    console.log("\n✅ ALL 5 ADVERSARIAL BUGS CAUGHT + FIXED PR VERIFIED CLEAN WITH 0 FALSE POSITIVES!");
  } finally {
    await baseSrv.close();
    await buggySrv.close();
    await fixedSrv.close();
    fs.rmSync(repo, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
