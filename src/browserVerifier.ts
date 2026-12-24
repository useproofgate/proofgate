import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium, type Browser, type BrowserContext, type Page } from "playwright";
import type {
  AuthProbeResult,
  DiscoveredApiRoute,
  ModalCheckResult,
  NetworkIssue,
  ProofGateConfig,
  RouteVerification,
  ViewportAuditResult,
} from "./types.js";

const DESTRUCTIVE_LABEL_RE =
  /\b(delete|remove|revoke|disconnect|cancel|clear|sign\s*out|log\s*out|reset|destroy|drop|backfill|pause|sync\s*now)\b/i;

function sanitizeRouteName(route: string): string {
  const clean = route.replace(/^\/+|\/+$/g, "").replace(/[^a-zA-Z0-9_-]+/g, "_");
  return clean || "home";
}

function isAllowedHttpError(
  status: number,
  url: string,
  allowList: Array<{ status: number; pathContains: string }> = []
): boolean {
  return allowList.some((rule) => rule.status === status && url.includes(rule.pathContains));
}

export async function probeUnauthenticatedApiRoutes(
  baseUrl: string,
  discovered: DiscoveredApiRoute[],
  config: ProofGateConfig = {}
): Promise<AuthProbeResult[]> {
  const results: AuthProbeResult[] = [];
  const seen = new Set<string>();
  const base = baseUrl.replace(/\/+$/, "");

  const probes: Array<{ method: string; path: string; expectStatus?: number }> = [];
  for (const r of discovered) {
    if (!r.likelyProtected) continue;
    const concrete = r.path.replace(/\{[^}]+\}|:[a-zA-Z0-9_]+/g, "proofgate_probe_id");
    const key = `${r.method} ${concrete}`;
    if (!seen.has(key)) {
      seen.add(key);
      probes.push({ method: r.method, path: concrete });
    }
  }
  for (const p of config.unauthenticatedProbes ?? []) {
    const method = (p.method || "GET").toUpperCase();
    const key = `${method} ${p.path}`;
    if (!seen.has(key)) {
      seen.add(key);
      probes.push({ method, path: p.path, expectStatus: p.expectStatus });
    }
  }

  for (const probe of probes.slice(0, 12)) {
    const url = `${base}${probe.path.startsWith("/") ? probe.path : "/" + probe.path}`;
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(url, {
        method: probe.method,
        headers: probe.method !== "GET" ? { "Content-Type": "application/json" } : undefined,
        body: probe.method !== "GET" && probe.method !== "DELETE" ? "{}" : undefined,
        signal: controller.signal,
      });
      clearTimeout(timer);

      const expected = probe.expectStatus;
      const passed = expected
        ? res.status === expected
        : res.status === 401 || res.status === 403;
      results.push({
        method: probe.method,
        path: probe.path,
        url,
        status: res.status,
        passed,
        note: passed
          ? `Correctly rejected unauthenticated ${probe.method} with HTTP ${res.status}`
          : `Expected HTTP ${expected ?? "401/403"} without auth, got HTTP ${res.status}`,
      });
    } catch (err) {
      results.push({
        method: probe.method,
        path: probe.path,
        url,
        status: 0,
        passed: false,
        note: `Probe request failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }

  return results;
}

async function runDomAudit(page: Page, isMobile: boolean) {
  return page.evaluate((mobile) => {
    const html = document.documentElement;
    const horizontalOverflowPx = Math.max(0, Math.round(html.scrollWidth - html.clientWidth));
    const imgs = Array.from(document.querySelectorAll("img"));
    const brokenImages = imgs.filter(
      (img) => img.offsetParent !== null && (!img.complete || img.naturalWidth === 0)
    ).length;

    const nestedInteractive = document.querySelectorAll(
      "button button, a button, button a, a a"
    ).length;

    const buttons = Array.from(document.querySelectorAll("button")).filter(
      (b) => b.offsetParent !== null
    );
    const unlabeledIconButtons = buttons.filter((b) => {
      const text = (b.textContent || "").trim();
      const aria = (b.getAttribute("aria-label") || b.getAttribute("title") || "").trim();
      return !text && !aria;
    }).length;

    const mailtoLinks = document.querySelectorAll('a[href^="mailto:"]').length;

    const smallTapTargets = mobile
      ? buttons.filter((b) => {
          const rect = b.getBoundingClientRect();
          return rect.width > 0 && rect.height > 0 && rect.height < 30;
        }).length
      : 0;

    return {
      horizontalOverflowPx,
      brokenImages,
      nestedInteractive,
      unlabeledIconButtons,
      mailtoLinks,
      smallTapTargets,
    };
  }, isMobile);
}

async function auditOpenDialog(
  page: Page,
  triggerLabel: string,
  outDir: string,
  filePrefix: string
): Promise<ModalCheckResult | null> {
  const dialog = page.locator('[role="dialog"], [role="alertdialog"]').first();
  if (!(await dialog.isVisible().catch(() => false))) return null;

  await page.waitForTimeout(220);
  const metrics = await dialog.evaluate((el) => {
    const rect = el.getBoundingClientRect();
    const fitsAboveFold = rect.top >= -2 && rect.bottom <= window.innerHeight + 2;
    const hasInternalScroll = el.scrollHeight > el.clientHeight + 4;

    const btns = Array.from(el.querySelectorAll("button")).filter((b) => {
      const r = b.getBoundingClientRect();
      return r.width > 20 && r.height > 20 && b.getAttribute("aria-label") !== "Close";
    });
    let footerAlignedRight = true;
    if (btns.length >= 2) {
      const last = btns[btns.length - 1].getBoundingClientRect();
      const prev = btns[btns.length - 2].getBoundingClientRect();
      const sameRow = Math.abs(last.top - prev.top) <= 12;
      const rightGap = rect.right - last.right;
      footerAlignedRight = sameRow && rightGap <= 48;
    }
    return { fitsAboveFold, hasInternalScroll, footerAlignedRight };
  });

  const issues: string[] = [];
  if (!metrics.fitsAboveFold) issues.push("Dialog overflows viewport height");
  if (metrics.hasInternalScroll) issues.push("Dialog requires awkward internal scrolling");
  if (!metrics.footerAlignedRight) issues.push("Action buttons not right-aligned on a single row");

  const shotPath = path.join(outDir, `${filePrefix}_modal.png`);
  const buf = await page.screenshot({ path: shotPath, fullPage: false });

  await page.keyboard.press("Escape").catch(() => {});
  await page.waitForTimeout(180);

  return {
    triggerLabel,
    fitsAboveFold: metrics.fitsAboveFold,
    hasInternalScroll: metrics.hasInternalScroll,
    footerAlignedRight: metrics.footerAlignedRight,
    issues,
    screenshotPath: shotPath,
    screenshotDataUrl: `data:image/png;base64,${buf.toString("base64")}`,
  };
}

async function auditViewport(
  ctx: BrowserContext,
  baseUrl: string,
  route: string,
  viewport: "desktop" | "mobile",
  screenshotsDir: string,
  config: ProofGateConfig
): Promise<ViewportAuditResult> {
  const width = viewport === "desktop" ? 1440 : 390;
  const height = viewport === "desktop" ? 900 : 844;
  const page = await ctx.newPage();
  await page.setViewportSize({ width, height });

  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const networkIssues: NetworkIssue[] = [];

  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });
  page.on("response", async (res) => {
    if (res.status() >= 400) {
      const url = res.url();
      if (isAllowedHttpError(res.status(), url, config.allowHttpErrors)) return;
      let bodyPreview = "";
      try {
        bodyPreview = (await res.text()).slice(0, 180);
      } catch {
        // ignore unreadable body
      }
      networkIssues.push({
        method: res.request().method(),
        url,
        status: res.status(),
        bodyPreview,
      });
    }
  });

  const targetUrl = `${baseUrl.replace(/\/+$/, "")}${route.startsWith("/") ? route : "/" + route}`;
  await page.goto(targetUrl, { waitUntil: "networkidle", timeout: 25_000 });
  await page.waitForTimeout(250);

  const dom = await runDomAudit(page, viewport === "mobile");
  const slug = sanitizeRouteName(route);
  const screenshotPath = path.join(screenshotsDir, `${slug}_${viewport}.png`);
  const shotBuf = await page.screenshot({ path: screenshotPath, fullPage: false });

  const tabsTested: string[] = [];
  const modalsTested: ModalCheckResult[] = [];

  // Interactive smoke probes on desktop: click safe tabs and inspect 1 safe modal/drawer trigger
  if (viewport === "desktop") {
    const tabs = page.locator('[role="tab"]');
    const tabCount = Math.min(await tabs.count(), 4);
    for (let i = 0; i < tabCount; i++) {
      const tab = tabs.nth(i);
      const label = ((await tab.textContent()) || "").trim();
      const selected = await tab.getAttribute("aria-selected");
      if (label && selected !== "true" && (await tab.isVisible())) {
        await tab.click().catch(() => {});
        await page.waitForTimeout(200);
        tabsTested.push(label);
      }
    }

    // Try opening at most 1 safe modal/drawer button on the page (e.g. New / Add / Invite / Contact)
    const candidateButtons = page.locator("main button");
    const btnCount = Math.min(await candidateButtons.count(), 15);
    for (let i = 0; i < btnCount && modalsTested.length < 1; i++) {
      const btn = candidateButtons.nth(i);
      if (!(await btn.isVisible()) || (await btn.isDisabled())) continue;
      const label = ((await btn.textContent()) || "").trim();
      if (!label || DESTRUCTIVE_LABEL_RE.test(label)) continue;
      if (!/\b(new|add|invite|contact|edit|send\s+setup)\b/i.test(label)) continue;

      await btn.click().catch(() => {});
      await page.waitForTimeout(260);
      const modalRes = await auditOpenDialog(page, label, screenshotsDir, slug);
      if (modalRes) {
        modalsTested.push(modalRes);
      }
    }
  }

  const finalUrl = page.url();
  await page.close();

  const mailtoFail = !config.allowMailto && dom.mailtoLinks > 0;
  const passed =
    dom.horizontalOverflowPx === 0 &&
    dom.brokenImages === 0 &&
    dom.nestedInteractive === 0 &&
    dom.unlabeledIconButtons === 0 &&
    !mailtoFail &&
    consoleErrors.length === 0 &&
    pageErrors.length === 0 &&
    networkIssues.length === 0;

  return {
    viewport,
    width,
    height,
    finalUrl,
    ...dom,
    consoleErrors,
    pageErrors,
    networkIssues,
    tabsTested,
    modalsTested,
    screenshotPath,
    screenshotDataUrl: `data:image/png;base64,${shotBuf.toString("base64")}`,
    passed,
  };
}

function findCachedChromiumExecutable(): string | undefined {
  const cacheDirs = [
    path.join(os.homedir(), "Library", "Caches", "ms-playwright"),
    path.join(os.homedir(), ".cache", "ms-playwright"),
  ];
  for (const dir of cacheDirs) {
    if (!fs.existsSync(dir)) continue;
    const entries = fs
      .readdirSync(dir)
      .filter((e) => e.startsWith("chromium_headless_shell-") || e.startsWith("chromium-"))
      .sort()
      .reverse();
    for (const entry of entries) {
      const base = path.join(dir, entry);
      const candidates = [
        path.join(base, "chrome-headless-shell-mac-arm64", "chrome-headless-shell"),
        path.join(base, "chrome-headless-shell-mac-x64", "chrome-headless-shell"),
        path.join(base, "chrome-headless-shell-linux", "chrome-headless-shell"),
        path.join(base, "chrome-linux", "chrome"),
      ];
      for (const c of candidates) {
        if (fs.existsSync(c)) return c;
      }
    }
  }
  return undefined;
}

async function launchChromium(): Promise<Browser> {
  try {
    return await chromium.launch({ headless: true });
  } catch (err) {
    const cached = findCachedChromiumExecutable();
    if (cached) {
      return await chromium.launch({ headless: true, executablePath: cached });
    }
    try {
      return await chromium.launch({ headless: true, channel: "chrome" });
    } catch {
      throw err;
    }
  }
}

export async function verifyRoutesInBrowser(
  baseUrl: string,
  routes: Array<{ route: string; source: "diff-inferred" | "config" | "default" }>,
  outDir: string,
  config: ProofGateConfig = {}
): Promise<RouteVerification[]> {
  const screenshotsDir = path.join(outDir, "screenshots");
  fs.mkdirSync(screenshotsDir, { recursive: true });

  const browser = await launchChromium();
  try {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });

    // Optional login bootstrap so authenticated app routes can be verified end-to-end
    if (config.login?.email) {
      const loginPage = await ctx.newPage();
      const loginUrl = `${baseUrl.replace(/\/+$/, "")}${config.login.url || "/"}`;
      await loginPage.goto(loginUrl, { waitUntil: "networkidle", timeout: 25_000 });
      const emailSel =
        config.login.emailSelector || '#login-email, input[type="email"], input[name="email"]';
      const emailInput = loginPage.locator(emailSel).first();
      if (await emailInput.isVisible({ timeout: 4000 }).catch(() => false)) {
        await emailInput.fill(config.login.email);
        if (config.login.password && config.login.passwordSelector) {
          await loginPage.locator(config.login.passwordSelector).first().fill(config.login.password);
        }
        const submitBtn = config.login.submitLabel
          ? loginPage.getByRole("button", { name: new RegExp(config.login.submitLabel, "i") }).first()
          : loginPage.locator('button[type="submit"]').first();
        await submitBtn.click();
        if (config.login.waitForSelector) {
          await loginPage.locator(config.login.waitForSelector).first().waitFor({ timeout: 10_000 });
        } else {
          await loginPage.waitForLoadState("networkidle");
          await loginPage.waitForTimeout(500);
        }
      }
      await loginPage.close();
    }

    const results: RouteVerification[] = [];
    for (const item of routes) {
      const desktop = await auditViewport(
        ctx,
        baseUrl,
        item.route,
        "desktop",
        screenshotsDir,
        config
      );
      const mobile = await auditViewport(
        ctx,
        baseUrl,
        item.route,
        "mobile",
        screenshotsDir,
        config
      );
      results.push({
        route: item.route,
        source: item.source,
        desktop,
        mobile,
        passed: desktop.passed && mobile.passed,
      });
    }

    await ctx.close();
    return results;
  } finally {
    await browser.close();
  }
}
