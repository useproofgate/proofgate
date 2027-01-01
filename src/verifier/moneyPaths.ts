import fs from "node:fs";
import path from "node:path";
import type { BrowserContext, Page } from "playwright";
import type {
  MoneyPathResult,
  MoneyPathSpec,
  MoneyPathStep,
  MoneyPathStepResult,
  ProofGateConfig,
} from "../types.js";

function stepTargetLabel(step: MoneyPathStep): string {
  return step.url || step.selector || step.label || step.text || step.action;
}

/**
 * Resolves a money-path step URL against baseUrl and enforces strict same-origin isolation
 * so untrusted money-path specs cannot perform SSRF (e.g. http://169.254.169.254/... or //evil.host).
 */
export function resolveSameOriginUrl(baseUrl: string, stepUrl?: string): string {
  let base: URL;
  try {
    base = new URL(baseUrl);
  } catch {
    throw new Error(`Invalid baseUrl for money path: "${baseUrl}"`);
  }
  if (base.protocol !== "http:" && base.protocol !== "https:") {
    throw new Error(`Unsupported baseUrl protocol "${base.protocol}" (only http/https allowed)`);
  }
  let resolved: URL;
  try {
    resolved = new URL(stepUrl || "/", base);
  } catch {
    throw new Error(`Invalid money path step URL: "${stepUrl}"`);
  }
  if ((resolved.protocol !== "http:" && resolved.protocol !== "https:") || resolved.origin !== base.origin) {
    throw new Error(
      `Cross-origin money path URL rejected (SSRF protection): "${stepUrl}" resolves to ${resolved.origin}, expected ${base.origin}`
    );
  }
  return resolved.toString();
}

function getJsonPathValue(obj: unknown, keyPath: string): unknown {
  let cur: unknown = obj;
  for (const part of keyPath.split(".")) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

async function assertJsonPayload(
  bodyText: string,
  expectKey?: string,
  expectValue?: string | number | boolean
): Promise<void> {
  if (!expectKey) return;
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new Error(`Expected JSON response containing "${expectKey}", but body was not valid JSON`);
  }
  const actual = getJsonPathValue(parsed, expectKey);
  if (actual === undefined) {
    throw new Error(`Expected JSON key "${expectKey}" in backend response, but it was missing`);
  }
  if (expectValue !== undefined && actual !== expectValue) {
    throw new Error(
      `Expected JSON "${expectKey}" === ${JSON.stringify(expectValue)}, got ${JSON.stringify(actual)}`
    );
  }
}

async function runSingleStep(page: Page, baseUrl: string, step: MoneyPathStep): Promise<void> {
  const timeout = 10_000;
  switch (step.action) {
    case "goto": {
      const target = resolveSameOriginUrl(baseUrl, step.url || "/");
      await page.goto(target, { waitUntil: "domcontentloaded", timeout });
      await page.waitForLoadState("networkidle", { timeout: 4500 }).catch(() => {});
      return;
    }
    case "fill": {
      const val = step.value ?? "";
      if (step.selector) {
        await page.locator(step.selector).first().fill(val, { timeout });
      } else if (step.label) {
        await page.getByLabel(step.label).first().fill(val, { timeout });
      } else {
        throw new Error("fill step requires selector or label");
      }
      return;
    }
    case "click": {
      if (step.selector) {
        await page.locator(step.selector).first().click({ timeout });
      } else if (step.label) {
        await page.getByRole("button", { name: new RegExp(step.label, "i") }).or(
          page.getByRole("link", { name: new RegExp(step.label, "i") })
        ).first().click({ timeout });
      } else if (step.text) {
        await page.getByText(step.text).first().click({ timeout });
      } else {
        throw new Error("click step requires selector, label, or text");
      }
      return;
    }
    case "expectText": {
      const needle = step.text || "";
      if (!needle) throw new Error("expectText step requires text");
      await page.getByText(needle).first().waitFor({ state: "visible", timeout });
      return;
    }
    case "expectHidden": {
      const needle = step.text || "";
      if (!needle) throw new Error("expectHidden step requires text");
      await page.getByText(needle).first().waitFor({ state: "hidden", timeout });
      return;
    }
    case "reload": {
      await page.reload({ waitUntil: "domcontentloaded", timeout });
      await page.waitForLoadState("networkidle", { timeout: 4500 }).catch(() => {});
      return;
    }
    case "apiRequest": {
      if (!step.url) throw new Error("apiRequest step requires url");
      const target = resolveSameOriginUrl(baseUrl, step.url);
      const method = (step.method || "GET").toUpperCase();
      const res = await page.request.fetch(target, {
        method,
        data: step.body,
        timeout,
      });
      const expectedStatus = step.expectStatus ?? 200;
      if (res.status() !== expectedStatus) {
        throw new Error(`apiRequest ${method} ${step.url} expected HTTP ${expectedStatus}, got HTTP ${res.status()}`);
      }
      await assertJsonPayload(await res.text(), step.expectJsonKey, step.expectJsonValue);
      return;
    }
    case "expectResponse": {
      if (!step.url) throw new Error("expectResponse step requires url substring");
      const respPromise = page.waitForResponse(
        (res) =>
          res.url().includes(step.url!) &&
          (!step.method || res.request().method().toUpperCase() === step.method.toUpperCase()),
        { timeout }
      );
      if (step.selector) {
        await page.locator(step.selector).first().click({ timeout });
      } else if (step.label) {
        await page
          .getByRole("button", { name: new RegExp(step.label, "i") })
          .or(page.getByRole("link", { name: new RegExp(step.label, "i") }))
          .first()
          .click({ timeout });
      }
      const res = await respPromise;
      const expectedStatus = step.expectStatus ?? 200;
      if (res.status() !== expectedStatus) {
        throw new Error(
          `expectResponse ${step.url} expected HTTP ${expectedStatus}, got HTTP ${res.status()}`
        );
      }
      await assertJsonPayload(await res.text(), step.expectJsonKey, step.expectJsonValue);
      return;
    }
    default: {
      throw new Error(`Unknown money path step action: "${String((step as { action?: unknown }).action)}"`);
    }
  }
}

/**
 * Replays declarative 5-line "Living Money Paths" from proofgate.json against the live app
 * inside the authenticated browser context so whack-a-mole regressions fail before push.
 */
export async function runMoneyPaths(
  ctx: BrowserContext,
  baseUrl: string,
  specs: MoneyPathSpec[],
  outDir: string
): Promise<MoneyPathResult[]> {
  if (!specs || specs.length === 0) return [];
  fs.mkdirSync(path.join(outDir, "money-paths"), { recursive: true });

  const results: MoneyPathResult[] = [];
  for (const spec of specs) {
    const startedAt = Date.now();
    const page = await ctx.newPage();
    const stepResults: MoneyPathStepResult[] = [];
    let failedStep: MoneyPathStepResult | undefined;
    let screenshotPath: string | undefined;

    try {
      if (!Array.isArray(spec.steps) || spec.steps.length === 0) {
        failedStep = {
          index: 0,
          action: "goto",
          target: spec.name,
          passed: false,
          durationMs: 0,
          error: "Money path has 0 steps — define at least one real verification step.",
        };
      }
      for (let i = 0; i < (spec.steps?.length ?? 0); i++) {
        const step = spec.steps[i];
        const sStart = Date.now();
        try {
          await runSingleStep(page, baseUrl, step);
          stepResults.push({
            index: i,
            action: step.action,
            target: stepTargetLabel(step),
            passed: true,
            durationMs: Date.now() - sStart,
          });
        } catch (err) {
          const res: MoneyPathStepResult = {
            index: i,
            action: step.action,
            target: stepTargetLabel(step),
            passed: false,
            durationMs: Date.now() - sStart,
            error: err instanceof Error ? err.message.split("\n")[0] : String(err),
          };
          stepResults.push(res);
          failedStep = res;
          const slug = spec.name.toLowerCase().replace(/[^a-z0-9]+/g, "_");
          screenshotPath = path.join(outDir, "money-paths", `${slug}_fail.png`);
          await page.screenshot({ path: screenshotPath }).catch(() => {});
          break;
        }
      }
    } finally {
      await page.close();
    }

    results.push({
      name: spec.name,
      passed: !failedStep,
      durationMs: Date.now() - startedAt,
      failedStep,
      steps: stepResults,
      screenshotPath,
    });
  }
  return results;
}

/**
 * Appends or updates a declarative Money Path in proofgate.json (`proofgate record`).
 */
export function saveMoneyPathToConfig(
  repoPath: string,
  spec: MoneyPathSpec
): { configPath: string; totalPaths: number } {
  const configPath = path.join(repoPath, "proofgate.json");
  let cfg: ProofGateConfig = {};
  if (fs.existsSync(configPath)) {
    cfg = JSON.parse(fs.readFileSync(configPath, "utf8")) as ProofGateConfig;
  }
  const existing = (cfg.moneyPaths ?? []).filter((m) => m.name !== spec.name);
  cfg.moneyPaths = [...existing, spec];
  fs.writeFileSync(configPath, JSON.stringify(cfg, null, 2) + "\n", "utf8");
  return { configPath, totalPaths: cfg.moneyPaths.length };
}
