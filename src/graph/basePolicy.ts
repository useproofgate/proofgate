import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { InvariantFinding, PinnedInvariant, ProofGateConfig } from "../types.js";
import { assertSafeGitRef } from "./gitSafe.js";

const CONFIG_REL = "proofgate.json";
const INVARIANTS_REL = ".proofgate/invariants.json";

function stripUntrustedHeadExecFields(cfg: ProofGateConfig): ProofGateConfig {
  const safe: ProofGateConfig = { ...cfg };
  delete safe.testCommand;
  delete safe.mutationCheck;
  return safe;
}

function readGitFile(repoPath: string, ref: string, relPath: string): { exists: boolean; content: string } {
  assertSafeGitRef(ref);
  try {
    const out = execFileSync("git", ["-C", repoPath, "show", `${ref}:${relPath}`, "--"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 5 * 1024 * 1024,
    });
    return { exists: true, content: out };
  } catch {
    return { exists: false, content: "" };
  }
}

function readHeadFile(repoPath: string, headRef: string, relPath: string): { exists: boolean; content: string } {
  if (headRef.toUpperCase() === "WORKTREE") {
    const abs = path.join(repoPath, relPath);
    if (!fs.existsSync(abs)) return { exists: false, content: "" };
    return { exists: true, content: fs.readFileSync(abs, "utf8") };
  }
  return readGitFile(repoPath, headRef, relPath);
}

function parseInvariantsJson(raw: string): { ok: true; invariants: PinnedInvariant[] } | { ok: false; error: string } {
  try {
    const parsed = JSON.parse(raw) as { invariants?: PinnedInvariant[] } | PinnedInvariant[];
    if (Array.isArray(parsed)) return { ok: true, invariants: parsed };
    if (parsed && typeof parsed === "object" && Array.isArray(parsed.invariants)) {
      return { ok: true, invariants: parsed.invariants };
    }
    return { ok: false, error: "Expected JSON array or { invariants: [...] } object" };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

function parseConfigJson(raw: string): { ok: true; config: ProofGateConfig } | { ok: false; error: string } {
  try {
    const parsed = JSON.parse(raw) as ProofGateConfig;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, error: "Expected JSON object" };
    }
    return { ok: true, config: parsed };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export interface TrustedPolicyResult {
  /** Authoritative config loaded from baseRef when present (prevents agent policy weakening in HEAD). */
  trustedConfig: ProofGateConfig;
  /** Authoritative pinned invariants: union of baseRef invariants + newly added valid head invariants. */
  trustedInvariants: PinnedInvariant[];
  /** Blocking tamper / corruption findings when HEAD deletes, weakens, or breaks policy files. */
  tamperFindings: InvariantFinding[];
  /** Whether baseRef policy was found and anchored. */
  anchoredToBase: boolean;
}

/**
 * Tamper-proof Base-SHA policy loader.
 * Coding agents run in the same repo they edit; trusting `proofgate.json` or `.proofgate/invariants.json`
 * from HEAD lets a misaligned agent silently weaken checks or corrupt JSON to make rules disappear.
 *
 * This loader reads policy from `git show <baseRef>:...`, fails closed (`BLOCK`) on malformed JSON,
 * and blocks if HEAD deletes or weakens base-branch invariants, money paths, or probes.
 */
export function loadTrustedBasePolicy(
  repoPath: string,
  baseRef: string,
  headRef: string,
  explicitConfig?: ProofGateConfig
): TrustedPolicyResult {
  assertSafeGitRef(baseRef);
  if (headRef.toUpperCase() !== "WORKTREE") {
    assertSafeGitRef(headRef);
  }
  const tamperFindings: InvariantFinding[] = [];
  let anchoredToBase = false;

  // 1. proofgate.json integrity & base-SHA anchoring
  const baseCfgFile = readGitFile(repoPath, baseRef, CONFIG_REL);
  const headCfgFile = readHeadFile(repoPath, headRef, CONFIG_REL);
  let trustedConfig: ProofGateConfig = explicitConfig ? { ...explicitConfig } : {};

  let baseCfg: ProofGateConfig | null = null;
  if (baseCfgFile.exists) {
    const parsed = parseConfigJson(baseCfgFile.content);
    if (parsed.ok) {
      baseCfg = parsed.config;
      anchoredToBase = true;
    }
  }

  let headCfg: ProofGateConfig | null = null;
  if (headCfgFile.exists) {
    const parsed = parseConfigJson(headCfgFile.content);
    if (!parsed.ok) {
      tamperFindings.push({
        id: "policy-tamper:malformed-config",
        severity: "blocker",
        category: "anticheat",
        file: CONFIG_REL,
        title: "Tamper-Proof Policy: proofgate.json is malformed JSON",
        detail: `Fail-closed: could not parse ${CONFIG_REL} (${parsed.error}). Fix syntax rather than disabling checks.`,
      });
    } else {
      headCfg = parsed.config;
    }
  } else if (baseCfg) {
    tamperFindings.push({
      id: "policy-tamper:deleted-config",
      severity: "blocker",
      category: "anticheat",
      file: CONFIG_REL,
      title: "Tamper-Proof Policy: proofgate.json was deleted relative to base branch",
      detail: `Base ref '${baseRef}' defines ${CONFIG_REL}, but HEAD removed it. Restore policy config before shipping.`,
    });
  }

  if (baseCfg && headCfg) {
    // Check for weakened policy fields in HEAD relative to baseRef
    const baseMoneyByName = new Map((baseCfg.moneyPaths ?? []).map((m) => [m.name, m]));
    const headMoneyByName = new Map((headCfg.moneyPaths ?? []).map((m) => [m.name, m]));
    const baseMoneyNames = new Set(baseMoneyByName.keys());
    for (const [name, basePath] of baseMoneyByName.entries()) {
      const headPath = headMoneyByName.get(name);
      if (!headPath) {
        tamperFindings.push({
          id: `policy-tamper:money-path-removed:${name}`,
          severity: "blocker",
          category: "anticheat",
          file: CONFIG_REL,
          title: `Tamper-Proof Policy: Living Money Path "${name}" removed in diff`,
          detail: `Base ref '${baseRef}' requires money path "${name}", which was removed in HEAD.`,
        });
      } else {
        const baseSteps = basePath.steps ?? [];
        const headSteps = headPath.steps ?? [];
        const headStepSigs = new Set(headSteps.map((s) => JSON.stringify(s)));
        const missingBaseStep = baseSteps.some((s) => !headStepSigs.has(JSON.stringify(s)));
        if (headSteps.length < baseSteps.length || missingBaseStep) {
          tamperFindings.push({
            id: `policy-tamper:money-path-weakened:${name}`,
            severity: "blocker",
            category: "anticheat",
            file: CONFIG_REL,
            title: `Tamper-Proof Policy: Living Money Path "${name}" steps removed or modified in diff`,
            detail: `Base ref '${baseRef}' defines ${baseSteps.length} step(s) for money path "${name}", but HEAD removed or altered base steps.`,
          });
        }
      }
    }

    const baseProbes = new Set((baseCfg.unauthenticatedProbes ?? []).map((p) => `${(p.method || "GET").toUpperCase()} ${p.path}`));
    const headProbes = new Set((headCfg.unauthenticatedProbes ?? []).map((p) => `${(p.method || "GET").toUpperCase()} ${p.path}`));
    for (const key of baseProbes) {
      if (!headProbes.has(key)) {
        tamperFindings.push({
          id: `policy-tamper:auth-probe-removed:${key}`,
          severity: "blocker",
          category: "anticheat",
          file: CONFIG_REL,
          title: `Tamper-Proof Policy: Auth probe "${key}" removed in diff`,
          detail: `Base ref '${baseRef}' enforces unauthenticated probe "${key}", which was removed in HEAD.`,
        });
      }
    }

    const baseIdor = new Set((baseCfg.idorProbes ?? []).map((p) => `${(p.method || "GET").toUpperCase()} ${p.path}`));
    const headIdor = new Set((headCfg.idorProbes ?? []).map((p) => `${(p.method || "GET").toUpperCase()} ${p.path}`));
    for (const key of baseIdor) {
      if (!headIdor.has(key)) {
        tamperFindings.push({
          id: `policy-tamper:idor-probe-removed:${key}`,
          severity: "blocker",
          category: "anticheat",
          file: CONFIG_REL,
          title: `Tamper-Proof Policy: Cross-tenant IDOR probe "${key}" removed in diff`,
          detail: `Base ref '${baseRef}' enforces IDOR probe "${key}", which was removed in HEAD.`,
        });
      }
    }

    if (baseCfg.mutationCheck && headCfg.mutationCheck === false) {
      tamperFindings.push({
        id: "policy-tamper:mutation-disabled",
        severity: "blocker",
        category: "anticheat",
        file: CONFIG_REL,
        title: "Tamper-Proof Policy: mutationCheck disabled in diff",
        detail: `Base ref '${baseRef}' enables changed-line mutation checking, but HEAD disabled it.`,
      });
    }

    if (!baseCfg.allowMailto && headCfg.allowMailto === true) {
      tamperFindings.push({
        id: "policy-tamper:allow-mailto-added",
        severity: "warning",
        category: "anticheat",
        file: CONFIG_REL,
        title: "Policy Relaxation: allowMailto enabled in diff",
        detail: `HEAD enabled allowMailto compared to base ref '${baseRef}'. Confirm this relaxation is intentional.`,
      });
    }

    // Use baseRef as the floor and allow additive routes/moneyPaths from HEAD + explicit overrides.
    // NEVER inherit untrusted HEAD testCommand or mutationCheck when baseCfg omits them (prevents PR-branch RCE).
    const safeHeadCfg = stripUntrustedHeadExecFields(headCfg);
    trustedConfig = {
      ...safeHeadCfg,
      ...baseCfg,
      routes: Array.from(new Set([...(baseCfg.routes ?? []), ...(headCfg.routes ?? []), ...(explicitConfig?.routes ?? [])])),
      moneyPaths: [
        ...(baseCfg.moneyPaths ?? []),
        ...(headCfg.moneyPaths ?? []).filter((m) => !baseMoneyNames.has(m.name)),
      ],
      unauthenticatedProbes: [
        ...(baseCfg.unauthenticatedProbes ?? []),
        ...(headCfg.unauthenticatedProbes ?? []).filter(
          (p) => !baseProbes.has(`${(p.method || "GET").toUpperCase()} ${p.path}`)
        ),
      ],
      idorProbes: [
        ...(baseCfg.idorProbes ?? []),
        ...(headCfg.idorProbes ?? []).filter(
          (p) => !baseIdor.has(`${(p.method || "GET").toUpperCase()} ${p.path}`)
        ),
      ],
      ...(explicitConfig ?? {}),
    };
  } else if (baseCfg) {
    trustedConfig = { ...baseCfg, ...(explicitConfig ?? {}) };
  } else if (headCfg) {
    trustedConfig = { ...stripUntrustedHeadExecFields(headCfg), ...(explicitConfig ?? {}) };
  }

  // 2. .proofgate/invariants.json integrity & base-SHA anchoring
  const baseInvFile = readGitFile(repoPath, baseRef, INVARIANTS_REL);
  const headInvFile = readHeadFile(repoPath, headRef, INVARIANTS_REL);

  let baseInvs: PinnedInvariant[] = [];
  if (baseInvFile.exists) {
    const parsed = parseInvariantsJson(baseInvFile.content);
    if (parsed.ok) {
      baseInvs = parsed.invariants;
      anchoredToBase = true;
    }
  }

  let headInvs: PinnedInvariant[] = [];
  if (headInvFile.exists) {
    const parsed = parseInvariantsJson(headInvFile.content);
    if (!parsed.ok) {
      tamperFindings.push({
        id: "policy-tamper:malformed-invariants",
        severity: "blocker",
        category: "anticheat",
        file: INVARIANTS_REL,
        title: "Tamper-Proof Policy: .proofgate/invariants.json is malformed JSON",
        detail: `Fail-closed: could not parse ${INVARIANTS_REL} (${parsed.error}). Pinned invariants cannot be silently skipped.`,
      });
    } else {
      headInvs = parsed.invariants;
    }
  } else if (baseInvs.length > 0) {
    tamperFindings.push({
      id: "policy-tamper:deleted-invariants",
      severity: "blocker",
      category: "anticheat",
      file: INVARIANTS_REL,
      title: "Tamper-Proof Policy: .proofgate/invariants.json was deleted",
      detail: `Base ref '${baseRef}' defines ${baseInvs.length} pinned invariant(s), but HEAD deleted ${INVARIANTS_REL}.`,
    });
  }

  // Detect removed or downgraded base invariants
  const headById = new Map(headInvs.map((i) => [i.id, i]));
  for (const baseInv of baseInvs) {
    const headMatch = headById.get(baseInv.id);
    if (!headMatch) {
      tamperFindings.push({
        id: `policy-tamper:invariant-removed:${baseInv.id}`,
        severity: "blocker",
        category: "anticheat",
        file: INVARIANTS_REL,
        title: `Tamper-Proof Policy: Pinned invariant "${baseInv.title}" removed in diff`,
        detail: `Permanent invariant '${baseInv.id}' exists on '${baseRef}' and cannot be removed silently in an agent diff.`,
      });
    } else {
      if (baseInv.severity === "blocker" && headMatch.severity !== "blocker") {
        tamperFindings.push({
          id: `policy-tamper:invariant-downgraded:${baseInv.id}`,
          severity: "blocker",
          category: "anticheat",
          file: INVARIANTS_REL,
          title: `Tamper-Proof Policy: Pinned invariant "${baseInv.title}" downgraded from blocker`,
          detail: `Permanent invariant '${baseInv.id}' is a blocker on '${baseRef}' and was downgraded to '${headMatch.severity}' in HEAD.`,
        });
      }
      if (baseInv.pattern !== headMatch.pattern) {
        tamperFindings.push({
          id: `policy-tamper:invariant-modified:${baseInv.id}`,
          severity: "blocker",
          category: "anticheat",
          file: INVARIANTS_REL,
          title: `Tamper-Proof Policy: Pinned invariant "${baseInv.title}" pattern modified`,
          detail: `Permanent invariant '${baseInv.id}' regex pattern was modified relative to '${baseRef}'.`,
        });
      }
      if (baseInv.kind !== headMatch.kind) {
        tamperFindings.push({
          id: `policy-tamper:invariant-kind-modified:${baseInv.id}`,
          severity: "blocker",
          category: "anticheat",
          file: INVARIANTS_REL,
          title: `Tamper-Proof Policy: Pinned invariant "${baseInv.title}" kind modified`,
          detail: `Permanent invariant '${baseInv.id}' kind changed from '${baseInv.kind}' to '${headMatch.kind}' relative to '${baseRef}'.`,
        });
      }
      if ((baseInv.fileGlob ?? "") !== (headMatch.fileGlob ?? "")) {
        tamperFindings.push({
          id: `policy-tamper:invariant-glob-modified:${baseInv.id}`,
          severity: "blocker",
          category: "anticheat",
          file: INVARIANTS_REL,
          title: `Tamper-Proof Policy: Pinned invariant "${baseInv.title}" fileGlob modified`,
          detail: `Permanent invariant '${baseInv.id}' fileGlob changed from '${baseInv.fileGlob ?? "*"}' to '${headMatch.fileGlob ?? "*"}' relative to '${baseRef}'.`,
        });
      }
    }
  }

  // Merge: always keep all base invariants intact + any brand-new invariants added in HEAD
  const baseIds = new Set(baseInvs.map((i) => i.id));
  const trustedInvariants = [...baseInvs, ...headInvs.filter((i) => !baseIds.has(i.id))];

  return {
    trustedConfig,
    trustedInvariants,
    tamperFindings,
    anchoredToBase,
  };
}
