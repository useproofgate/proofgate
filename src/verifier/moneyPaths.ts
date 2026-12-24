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

async function runSingleStep(page: Page, baseUrl: string, step: MoneyPathStep): Promise<void> {
  const timeout = 10_000;
  switch (step.action) {
    case "goto": {
      const target = step.url?.startsWith("http")
        ? step.url
        : `${baseUrl.replace(/\/+$/, "")}${step.url || "/"}`;
      await page.goto(target, { waitUntil: "networkidle", timeout });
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
      await page.reload({ waitUntil: "networkidle", timeout });
      return;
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
      for (let i = 0; i < spec.steps.length; i++) {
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
