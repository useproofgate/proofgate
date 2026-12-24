import type { InvariantFinding } from "../types.js";

export type Ecosystem = "npm" | "pypi" | "go";

export interface AddedDependency {
  ecosystem: Ecosystem;
  name: string;
  version?: string;
  file: string;
  line: number;
}

export interface SupplyChainCheckResult {
  checked: number;
  skippedOffline: number;
  findings: InvariantFinding[];
}

const SKIP_SPEC_RE = /^(?:workspace:|file:|link:|portal:|patch:|git\+|github:|https?:\/\/|\.\.?\/)/i;
const IGNORED_PKG_JSON_KEYS = new Set([
  "name",
  "version",
  "description",
  "main",
  "module",
  "types",
  "type",
  "license",
  "author",
  "private",
  "homepage",
  "repository",
  "bugs",
  "packageManager",
  "sideEffects",
]);

/**
 * Extracts newly added third-party dependencies from unified diff hunks in
 * package.json, go.mod, requirements.txt, and pyproject.toml.
 */
export function extractAddedDependenciesFromDiff(diffText: string): AddedDependency[] {
  const deps: AddedDependency[] = [];
  const seen = new Set<string>();

  let currentFile = "";
  let currentLine = 0;

  for (const rawLine of diffText.split("\n")) {
    if (rawLine.startsWith("diff --git ")) {
      const m = rawLine.match(/ b\/(.+)$/);
      currentFile = m ? m[1] : "";
      currentLine = 0;
      continue;
    }
    if (rawLine.startsWith("@@ ")) {
      const m = rawLine.match(/\+(\d+)/);
      currentLine = m ? Number(m[1]) - 1 : 0;
      continue;
    }
    if (!currentFile) continue;

    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      currentLine++;
      const content = rawLine.slice(1).trim();

      // 1. package.json: "pkg-name": "^1.2.3"
      if (/(^|\/)package\.json$/.test(currentFile)) {
        const m = content.match(/^"(@?[a-z0-9][a-z0-9._/-]*)"\s*:\s*"([^"]+)"/i);
        if (m) {
          const name = m[1];
          const ver = m[2];
          if (
            !IGNORED_PKG_JSON_KEYS.has(name) &&
            !SKIP_SPEC_RE.test(ver) &&
            /^[\^~>=<*\d]|^latest$|^next$|^beta$|^alpha$/i.test(ver)
          ) {
            const key = `npm:${name}`;
            if (!seen.has(key)) {
              seen.add(key);
              deps.push({ ecosystem: "npm", name, version: ver, file: currentFile, line: currentLine });
            }
          }
        }
        continue;
      }

      // 2. go.mod: github.com/foo/bar v1.2.3
      if (/(^|\/)go\.mod$/.test(currentFile)) {
        if (content.startsWith("//") || content.startsWith("module ") || content.startsWith("replace ")) continue;
        const cleaned = content.replace(/^require\s+/, "");
        const m = cleaned.match(/^([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\/[a-zA-Z0-9._/-]+)\s+(v\d+\.\d+\.\d+[^\s]*)/);
        if (m) {
          const key = `go:${m[1]}`;
          if (!seen.has(key)) {
            seen.add(key);
            deps.push({ ecosystem: "go", name: m[1], version: m[2], file: currentFile, line: currentLine });
          }
        }
        continue;
      }

      // 3. requirements.txt: requests==2.32.0 or fastapi>=0.115
      if (/(^|\/)requirements(?:[-_.a-z0-9]*)?\.txt$/i.test(currentFile)) {
        if (!content || content.startsWith("#") || content.startsWith("-")) continue;
        const m = content.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<|$)/);
        if (m) {
          const name = m[1].toLowerCase();
          const key = `pypi:${name}`;
          if (!seen.has(key)) {
            seen.add(key);
            deps.push({ ecosystem: "pypi", name, file: currentFile, line: currentLine });
          }
        }
        continue;
      }

      // 4. pyproject.toml dependency list item: "some-pkg>=1.0.0",
      if (/(^|\/)pyproject\.toml$/i.test(currentFile)) {
        const m = content.match(/^["']([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)[^"']*["']/);
        if (m) {
          const name = m[1].toLowerCase();
          const key = `pypi:${name}`;
          if (!seen.has(key)) {
            seen.add(key);
            deps.push({ ecosystem: "pypi", name, file: currentFile, line: currentLine });
          }
        }
        continue;
      }
    } else if (rawLine.startsWith(" ")) {
      currentLine++;
    }
  }

  return deps;
}

function escapeGoModulePath(mod: string): string {
  return mod.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`);
}

function daysOld(isoDate: string | undefined, nowMs: number): number | null {
  if (!isoDate) return null;
  const t = Date.parse(isoDate);
  if (Number.isNaN(t)) return null;
  return (nowMs - t) / (1000 * 60 * 60 * 24);
}

/**
 * Live Dependency & Slopsquatting Supply-Chain Verifier.
 * Catches AI-hallucinated / slopsquatted packages (HTTP 404 on npm/PyPI/Go proxy),
 * brand-new packages (<14 days old), and suspicious npm install lifecycle hooks.
 */
export async function verifyAddedDependencies(
  diffText: string,
  opts: {
    fetchFn?: typeof fetch;
    nowMs?: number;
    freshDaysThreshold?: number;
    maxPackages?: number;
  } = {}
): Promise<SupplyChainCheckResult> {
  const added = extractAddedDependenciesFromDiff(diffText);
  if (added.length === 0) {
    return { checked: 0, skippedOffline: 0, findings: [] };
  }

  const fetchImpl = opts.fetchFn ?? globalThis.fetch;
  const nowMs = opts.nowMs ?? Date.now();
  const freshDays = opts.freshDaysThreshold ?? 14;
  const maxPackages = opts.maxPackages ?? 20;

  const findings: InvariantFinding[] = [];
  let checked = 0;
  let skippedOffline = 0;

  for (const dep of added.slice(0, maxPackages)) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);

      if (dep.ecosystem === "npm") {
        const encoded = dep.name.startsWith("@")
          ? `@${encodeURIComponent(dep.name.slice(1))}`
          : encodeURIComponent(dep.name);
        const res = await fetchImpl(`https://registry.npmjs.org/${encoded}`, {
          headers: { Accept: "application/json" },
          signal: controller.signal,
        });
        clearTimeout(timer);
        checked++;

        if (res.status === 404) {
          findings.push({
            id: `supply-chain:npm-hallucinated:${dep.name}`,
            severity: "blocker",
            category: "supply-chain",
            file: dep.file,
            line: dep.line,
            title: `Slopsquatting / Hallucinated npm package: "${dep.name}" does not exist`,
            detail: `npm registry returned HTTP 404 for "${dep.name}". Coding agents frequently hallucinate plausible package names that attackers register (slopsquatting). Remove or replace with a verified package.`,
            snippet: `"${dep.name}": "${dep.version ?? ""}"`,
          });
          continue;
        }

        if (res.ok) {
          const data = (await res.json()) as {
            time?: { created?: string };
            "dist-tags"?: { latest?: string };
            versions?: Record<string, { scripts?: Record<string, string> }>;
          };
          const age = daysOld(data.time?.created, nowMs);
          if (age !== null && age < freshDays) {
            findings.push({
              id: `supply-chain:npm-fresh:${dep.name}`,
              severity: "warning",
              category: "supply-chain",
              file: dep.file,
              line: dep.line,
              title: `Newly published npm package "${dep.name}" (${Math.max(0, Math.floor(age))}d old)`,
              detail: `Package "${dep.name}" was created less than ${freshDays} days ago. Verify publisher identity to rule out slopsquatting/typosquatting.`,
              snippet: `"${dep.name}": "${dep.version ?? ""}"`,
            });
          }
          const latestVer = data["dist-tags"]?.latest;
          const scripts = latestVer ? data.versions?.[latestVer]?.scripts : undefined;
          const hooks = ["preinstall", "install", "postinstall"].filter((k) => Boolean(scripts?.[k]));
          if (hooks.length > 0) {
            findings.push({
              id: `supply-chain:npm-install-script:${dep.name}`,
              severity: "warning",
              category: "supply-chain",
              file: dep.file,
              line: dep.line,
              title: `Newly added npm package "${dep.name}" executes ${hooks.join("/")} lifecycle hook`,
              detail: `Verify "${dep.name}" requires install-time shell execution (${hooks.join(", ")}) before merging.`,
              snippet: `${hooks[0]}: ${String(scripts?.[hooks[0]] ?? "").slice(0, 80)}`,
            });
          }
        }
      } else if (dep.ecosystem === "pypi") {
        const res = await fetchImpl(`https://pypi.org/pypi/${encodeURIComponent(dep.name)}/json`, {
          headers: { Accept: "application/json" },
          signal: controller.signal,
        });
        clearTimeout(timer);
        checked++;

        if (res.status === 404) {
          findings.push({
            id: `supply-chain:pypi-hallucinated:${dep.name}`,
            severity: "blocker",
            category: "supply-chain",
            file: dep.file,
            line: dep.line,
            title: `Slopsquatting / Hallucinated PyPI package: "${dep.name}" does not exist`,
            detail: `PyPI returned HTTP 404 for "${dep.name}". Verify the exact package name to prevent slopsquatting attacks.`,
            snippet: dep.name,
          });
          continue;
        }
        if (res.ok) {
          const data = (await res.json()) as {
            releases?: Record<string, Array<{ upload_time_iso_8601?: string }>>;
          };
          let earliestMs = Infinity;
          for (const files of Object.values(data.releases ?? {})) {
            for (const f of files) {
              const t = Date.parse(f.upload_time_iso_8601 ?? "");
              if (!Number.isNaN(t) && t < earliestMs) earliestMs = t;
            }
          }
          if (Number.isFinite(earliestMs)) {
            const age = (nowMs - earliestMs) / (1000 * 60 * 60 * 24);
            if (age < freshDays) {
              findings.push({
                id: `supply-chain:pypi-fresh:${dep.name}`,
                severity: "warning",
                category: "supply-chain",
                file: dep.file,
                line: dep.line,
                title: `Newly published PyPI package "${dep.name}" (${Math.max(0, Math.floor(age))}d old)`,
                detail: `PyPI package "${dep.name}" is younger than ${freshDays} days. Verify maintainer identity.`,
                snippet: dep.name,
              });
            }
          }
        }
      } else if (dep.ecosystem === "go") {
        const escaped = escapeGoModulePath(dep.name);
        const res = await fetchImpl(`https://proxy.golang.org/${escaped}/@latest`, {
          headers: { Accept: "application/json" },
          signal: controller.signal,
        });
        clearTimeout(timer);
        checked++;

        if (res.status === 404 || res.status === 410) {
          findings.push({
            id: `supply-chain:go-hallucinated:${dep.name}`,
            severity: "blocker",
            category: "supply-chain",
            file: dep.file,
            line: dep.line,
            title: `Hallucinated or unavailable Go module: "${dep.name}"`,
            detail: `Go module proxy returned HTTP ${res.status} for "${dep.name}". Confirm the module path exists before shipping.`,
            snippet: `${dep.name} ${dep.version ?? ""}`.trim(),
          });
          continue;
        }
        if (res.ok) {
          const data = (await res.json()) as { Time?: string };
          const age = daysOld(data.Time, nowMs);
          if (age !== null && age < freshDays) {
            findings.push({
              id: `supply-chain:go-fresh:${dep.name}`,
              severity: "warning",
              category: "supply-chain",
              file: dep.file,
              line: dep.line,
              title: `Newly published Go module "${dep.name}" (${Math.max(0, Math.floor(age))}d old)`,
              detail: `Go module "${dep.name}" latest release is under ${freshDays} days old. Confirm provenance.`,
              snippet: `${dep.name} ${dep.version ?? ""}`.trim(),
            });
          }
        }
      }
    } catch {
      skippedOffline++;
    }
  }

  return { checked, skippedOffline, findings };
}
