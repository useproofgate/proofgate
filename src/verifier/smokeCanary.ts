import { launchChromium } from "./browserEngine.js";
import type { SmokeCanaryResult, SmokeRouteCheck } from "../types.js";

const STATIC_ASSET_RE = /\.(js|mjs|css|png|jpg|jpeg|svg|gif|webp|ico|woff|woff2|ttf)(\?|$)/i;

export interface SmokeCanaryOpts {
  targetUrl: string;
  siteUrl?: string;
  routes?: string[];
  healthPaths?: string[];
  slackWebhookUrl?: string;
  skipBrowser?: boolean;
}

/**
 * Runs a 10-second post-deploy production canary (`proofgate smoke`):
 *  1. Checks /healthz & /readyz HTTP 200 + latency
 *  2. Verifies HTTPS & HSTS header on live production URLs
 *  3. Loads key routes in headless Chromium checking 0 console/page errors,
 *     0 broken JS/CSS asset chunks (4xx/5xx), and 0 horizontal overflow
 *  4. Optionally pings Slack immediately when a deploy went out broken
 */
export async function runSmokeCanary(opts: SmokeCanaryOpts): Promise<SmokeCanaryResult> {
  const startedAt = Date.now();
  const base = opts.targetUrl.replace(/\/+$/, "");
  const healthPaths = opts.healthPaths && opts.healthPaths.length > 0 ? opts.healthPaths : ["/healthz", "/readyz"];
  const routePaths = opts.routes && opts.routes.length > 0 ? opts.routes : ["/"];

  const healthChecks: SmokeCanaryResult["healthChecks"] = [];
  for (const hp of healthPaths) {
    const hStart = Date.now();
    const url = `${base}${hp.startsWith("/") ? hp : "/" + hp}`;
    try {
      const res = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(8000) });
      const passed = res.status >= 200 && res.status < 300;
      healthChecks.push({
        path: hp,
        status: res.status,
        latencyMs: Date.now() - hStart,
        passed,
        note: passed ? `HTTP ${res.status} OK` : `Expected 2xx, got HTTP ${res.status}`,
      });
    } catch (err) {
      healthChecks.push({
        path: hp,
        status: 0,
        latencyMs: Date.now() - hStart,
        passed: false,
        note: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // TLS & HSTS check for non-localhost production targets
  let tlsCheck: SmokeCanaryResult["tlsCheck"];
  try {
    const u = new URL(base);
    if (u.hostname !== "127.0.0.1" && u.hostname !== "localhost") {
      const res = await fetch(base, { redirect: "follow", signal: AbortSignal.timeout(8000) });
      const httpsEnforced = res.url.startsWith("https://");
      const hstsPresent = Boolean(res.headers.get("strict-transport-security"));
      tlsCheck = {
        httpsEnforced,
        hstsPresent,
        note: httpsEnforced
          ? hstsPresent
            ? "HTTPS + HSTS verified"
            : "HTTPS active (HSTS header missing)"
          : "Production target is not enforcing HTTPS",
      };
    }
  } catch {
    // ignore TLS probe failure if route check will report it
  }

  const routes: SmokeRouteCheck[] = [];
  if (!opts.skipBrowser) {
    const browser = await launchChromium();
    try {
      const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const targets: string[] = routePaths.map((r) =>
        r.startsWith("http") ? r : `${base}${r.startsWith("/") ? r : "/" + r}`
      );
      if (opts.siteUrl) {
        targets.push(opts.siteUrl.replace(/\/+$/, "") + "/");
      }

      for (const fullUrl of targets) {
        const page = await ctx.newPage();
        const rStart = Date.now();
        const consoleErrors: string[] = [];
        const pageErrors: string[] = [];
        const failedAssets: Array<{ method: string; url: string; status: number }> = [];

        page.on("console", (msg) => {
          if (msg.type() === "error") consoleErrors.push(msg.text().slice(0, 220));
        });
        page.on("pageerror", (err) => {
          pageErrors.push(err.message.slice(0, 220));
        });
        page.on("response", (res) => {
          const st = res.status();
          const u = res.url();
          if (st >= 500 || (st >= 400 && STATIC_ASSET_RE.test(u))) {
            failedAssets.push({ method: res.request().method(), url: u, status: st });
          }
        });

        let status = 0;
        let horizontalOverflowPx = 0;
        try {
          const resp = await page.goto(fullUrl, { waitUntil: "domcontentloaded", timeout: 15_000 });
          await page.waitForLoadState("networkidle", { timeout: 4500 }).catch(() => {});
          status = resp?.status() ?? 0;
          await page.waitForTimeout(250);
          horizontalOverflowPx = await page.evaluate(() =>
            Math.max(0, document.documentElement.scrollWidth - window.innerWidth)
          );
        } catch (err) {
          pageErrors.push(err instanceof Error ? err.message : String(err));
        } finally {
          await page.close();
        }

        const passed =
          status >= 200 &&
          status < 400 &&
          consoleErrors.length === 0 &&
          pageErrors.length === 0 &&
          failedAssets.length === 0 &&
          horizontalOverflowPx === 0;

        routes.push({
          url: fullUrl,
          status,
          latencyMs: Date.now() - rStart,
          consoleErrors,
          pageErrors,
          failedAssets,
          horizontalOverflowPx,
          passed,
        });
      }
      await ctx.close();
    } finally {
      await browser.close();
    }
  }

  const failedHealth = healthChecks.filter((h) => !h.passed);
  const failedRoutes = routes.filter((r) => !r.passed);
  const tlsFailed = tlsCheck ? !tlsCheck.httpsEnforced : false;
  const ok = failedHealth.length === 0 && failedRoutes.length === 0 && !tlsFailed;

  const summary = ok
    ? `Production canary PASS: ${healthChecks.length} health check(s) and ${routes.length} live route(s) verified clean.`
    : `Production canary BLOCK: ${failedHealth.length} health failure(s), ${failedRoutes.length} broken route(s)${tlsFailed ? ", HTTPS not enforced" : ""}.`;

  const result: SmokeCanaryResult = {
    generatedAt: new Date().toISOString(),
    targetUrl: base,
    siteUrl: opts.siteUrl,
    verdict: ok ? "PASS" : "BLOCK",
    summary,
    durationMs: Date.now() - startedAt,
    healthChecks,
    tlsCheck,
    routes,
  };

  if (!ok && opts.slackWebhookUrl) {
    await sendSlackCanaryAlert(opts.slackWebhookUrl, result).catch(() => {});
  }

  return result;
}

const ALLOWED_SLACK_HOSTS = new Set(["hooks.slack.com", "hooks.slack-gov.com"]);

export function isAllowedSlackWebhookUrl(webhookUrl: string): boolean {
  try {
    const parsed = new URL(webhookUrl);
    return (
      parsed.protocol === "https:" &&
      ALLOWED_SLACK_HOSTS.has(parsed.hostname) &&
      parsed.port === "" &&
      !parsed.username &&
      !parsed.password
    );
  } catch {
    return false;
  }
}

async function sendSlackCanaryAlert(webhookUrl: string, result: SmokeCanaryResult): Promise<void> {
  if (!isAllowedSlackWebhookUrl(webhookUrl)) {
    throw new Error(
      `Refusing to send Slack alert to untrusted webhook URL (must be https://hooks.slack.com/ or https://hooks.slack-gov.com/)`
    );
  }
  await fetch(webhookUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      text: `🚨 ProofGate Production Canary FAILED for ${result.targetUrl}\n${result.summary}`,
    }),
    redirect: "manual",
    signal: AbortSignal.timeout(5000),
  });
}
