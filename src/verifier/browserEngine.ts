import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium, type Browser, type BrowserContext, type Page } from "playwright";
import type {
  LoginConfig,
  ModalCheckResult,
  MoneyPathResult,
  NetworkIssue,
  NetworkStormIssue,
  ProofGateConfig,
  RouteImpact,
  RouteVerification,
  ViewportAuditResult,
} from "../types.js";
import { runMoneyPaths } from "./moneyPaths.js";
import { computeVisualDiff } from "./visualDiff.js";

const DESTRUCTIVE_LABEL_RE =
  /\b(delete|remove|revoke|disconnect|cancel|clear|sign\s*out|log\s*out|reset|destroy|drop|backfill|pause|sync\s*now)\b/i;

const STATIC_ASSET_RE = /\.(js|mjs|css|png|jpg|jpeg|svg|gif|webp|ico|woff|woff2|ttf|map)(\?|$)/i;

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

export async function launchChromium(): Promise<Browser> {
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

export async function bootstrapAuthenticatedContext(
  browser: Browser,
  baseUrl: string,
  login?: LoginConfig
): Promise<{ ctx: BrowserContext; cookieHeader?: string }> {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  if (!login?.email) {
    return { ctx };
  }

  const loginPage = await ctx.newPage();
  const loginUrl = `${baseUrl.replace(/\/+$/, "")}${login.url || "/"}`;
  await loginPage.goto(loginUrl, { waitUntil: "networkidle", timeout: 25_000 });
  const emailSel = login.emailSelector || '#login-email, input[type="email"], input[name="email"]';
  const emailInput = loginPage.locator(emailSel).first();
  if (await emailInput.isVisible({ timeout: 4000 }).catch(() => false)) {
    await emailInput.fill(login.email);
    if (login.password && login.passwordSelector) {
      await loginPage.locator(login.passwordSelector).first().fill(login.password);
    }
    const submitBtn = login.submitLabel
      ? loginPage.getByRole("button", { name: new RegExp(login.submitLabel, "i") }).first()
      : loginPage.locator('button[type="submit"]').first();
    await submitBtn.click();
    if (login.waitForSelector) {
      await loginPage.locator(login.waitForSelector).first().waitFor({ timeout: 10_000 });
    } else {
      await loginPage.waitForLoadState("networkidle");
      await loginPage.waitForTimeout(450);
    }
  }
  await loginPage.close();

  const cookies = await ctx.cookies(baseUrl);
  const cookieHeader = cookies.length > 0 ? cookies.map((c) => `${c.name}=${c.value}`).join("; ") : undefined;
  return { ctx, cookieHeader };
}

function detectNetworkStorms(
  requests: Array<{ key: string; method: string; pathname: string; ts: number }>,
  threshold: number,
  windowMs = 3000
): NetworkStormIssue[] {
  const byKey = new Map<string, { method: string; pathname: string; timestamps: number[] }>();
  for (const r of requests) {
    const entry = byKey.get(r.key) ?? { method: r.method, pathname: r.pathname, timestamps: [] };
    entry.timestamps.push(r.ts);
    byKey.set(r.key, entry);
  }

  const storms: NetworkStormIssue[] = [];
  for (const entry of byKey.values()) {
    const ts = entry.timestamps.sort((a, b) => a - b);
    let maxInWindow = 0;
    let left = 0;
    for (let right = 0; right < ts.length; right++) {
      while (ts[right] - ts[left] > windowMs) left++;
      maxInWindow = Math.max(maxInWindow, right - left + 1);
    }
    if (maxInWindow >= threshold) {
      storms.push({
        method: entry.method,
        pathname: entry.pathname,
        count: maxInWindow,
        windowMs,
      });
    }
  }
  return storms;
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

async function captureBaseScreenshot(
  baseCtx: BrowserContext,
  compareBaseUrl: string,
  route: string,
  width: number,
  height: number
): Promise<Buffer | null> {
  const page = await baseCtx.newPage();
  try {
    await page.setViewportSize({ width, height });
    const targetUrl = `${compareBaseUrl.replace(/\/+$/, "")}${route.startsWith("/") ? route : "/" + route}`;
    await page.goto(targetUrl, { waitUntil: "domcontentloaded", timeout: 20_000 });
    await page.waitForLoadState("networkidle", { timeout: 6_000 }).catch(() => {});
    await page.waitForTimeout(300);
    return await page.screenshot({ fullPage: false });
  } catch {
    return null;
  } finally {
    await page.close();
  }
}

async function auditViewport(
  ctx: BrowserContext,
  baseCtx: BrowserContext | null,
  headUrl: string,
  compareBaseUrl: string | undefined,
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
  const recordedRequests: Array<{ key: string; method: string; pathname: string; ts: number }> = [];

  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });
  page.on("request", (req) => {
    const u = req.url();
    if (STATIC_ASSET_RE.test(u)) return;
    try {
      const parsed = new URL(u);
      const pathname = parsed.pathname;
      const method = req.method();
      recordedRequests.push({ key: `${method} ${pathname}`, method, pathname, ts: Date.now() });
    } catch {
      // ignore non-HTTP requests
    }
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

  const targetUrl = `${headUrl.replace(/\/+$/, "")}${route.startsWith("/") ? route : "/" + route}`;
  // Use domcontentloaded + bounded networkidle wait so an infinite polling storm doesn't hang page.goto forever!
  await page.goto(targetUrl, { waitUntil: "domcontentloaded", timeout: 25_000 });
  await page.waitForLoadState("networkidle", { timeout: 4_500 }).catch(() => {});
  // Brief settle window to catch runaway polling storms & render layout
  await page.waitForTimeout(750);

  const dom = await runDomAudit(page, viewport === "mobile");
  const slug = sanitizeRouteName(route);
  const screenshotPath = path.join(screenshotsDir, `${slug}_${viewport}.png`);
  const shotBuf = await page.screenshot({ path: screenshotPath, fullPage: false });

  // Optional Before-vs-After Differential Pixel Comparison against compareBaseUrl
  let visualDiff: ViewportAuditResult["visualDiff"];
  if (baseCtx && compareBaseUrl) {
    const baseBuf = await captureBaseScreenshot(baseCtx, compareBaseUrl, route, width, height);
    if (baseBuf) {
      visualDiff = computeVisualDiff(baseBuf, shotBuf, screenshotsDir, `${slug}_${viewport}`);
    }
  }

  const tabsTested: string[] = [];
  const modalsTested: ModalCheckResult[] = [];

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
      if (modalRes) modalsTested.push(modalRes);
    }
  }

  const finalUrl = page.url();
  await page.close();

  const stormThreshold = config.stormThreshold ?? 10;
  const networkStorms = detectNetworkStorms(recordedRequests, stormThreshold, 3000);

  // Never hard-BLOCK on unlabeled icon buttons or mailto: links (downgraded to WARN
  // so first-time teams don't get blocked on cosmetic accessibility/copy items on PR #1).
  const passed =
    dom.horizontalOverflowPx === 0 &&
    dom.brokenImages === 0 &&
    dom.nestedInteractive === 0 &&
    consoleErrors.length === 0 &&
    pageErrors.length === 0 &&
    networkIssues.length === 0 &&
    networkStorms.length === 0;

  return {
    viewport,
    width,
    height,
    finalUrl,
    ...dom,
    consoleErrors,
    pageErrors,
    networkIssues,
    networkStorms,
    tabsTested,
    modalsTested,
    screenshotPath,
    screenshotDataUrl: `data:image/png;base64,${shotBuf.toString("base64")}`,
    visualDiff,
    passed,
  };
}

export interface BrowserRunOutput {
  routes: RouteVerification[];
  moneyPaths: MoneyPathResult[];
  ownerCookieHeader?: string;
  secondUserCookieHeader?: string;
}

export async function verifyRoutesWithBrowserEngine(
  headUrl: string,
  routeImpacts: RouteImpact[],
  outDir: string,
  config: ProofGateConfig = {},
  compareBaseUrl?: string
): Promise<BrowserRunOutput> {
  const screenshotsDir = path.join(outDir, "screenshots");
  const tracesDir = path.join(outDir, "traces");
  fs.mkdirSync(screenshotsDir, { recursive: true });

  const browser = await launchChromium();
  try {
    const { ctx, cookieHeader: ownerCookieHeader } = await bootstrapAuthenticatedContext(
      browser,
      headUrl,
      config.login
    );

    let secondUserCookieHeader: string | undefined;
    if (config.secondLogin?.email) {
      const sec = await bootstrapAuthenticatedContext(browser, headUrl, config.secondLogin);
      secondUserCookieHeader = sec.cookieHeader;
      await sec.ctx.close();
    }

    let baseCtx: BrowserContext | null = null;
    if (compareBaseUrl) {
      const baseBoot = await bootstrapAuthenticatedContext(browser, compareBaseUrl, config.login);
      baseCtx = baseBoot.ctx;
    }

    const results: RouteVerification[] = [];
    for (const item of routeImpacts) {
      await ctx.tracing.start({ screenshots: true, snapshots: true });
      const desktop = await auditViewport(
        ctx,
        baseCtx,
        headUrl,
        compareBaseUrl,
        item.route,
        "desktop",
        screenshotsDir,
        config
      );
      const mobile = await auditViewport(
        ctx,
        baseCtx,
        headUrl,
        compareBaseUrl,
        item.route,
        "mobile",
        screenshotsDir,
        config
      );
      const passed = desktop.passed && mobile.passed;
      let tracePath: string | undefined;
      if (!passed) {
        fs.mkdirSync(tracesDir, { recursive: true });
        tracePath = path.join(tracesDir, `${sanitizeRouteName(item.route)}.zip`);
        await ctx.tracing.stop({ path: tracePath });
      } else {
        await ctx.tracing.stop();
      }

      results.push({
        route: item.route,
        source: item.source,
        impactChains: item.impactChains,
        desktop,
        mobile,
        tracePath,
        passed,
      });
    }

    const moneyPaths =
      config.moneyPaths && config.moneyPaths.length > 0
        ? await runMoneyPaths(ctx, headUrl, config.moneyPaths, outDir)
        : [];

    if (baseCtx) await baseCtx.close();
    await ctx.close();
    return { routes: results, moneyPaths, ownerCookieHeader, secondUserCookieHeader };
  } finally {
    await browser.close();
  }
}
