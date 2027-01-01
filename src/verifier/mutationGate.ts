import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import { assertSafeGitRef } from "../graph/gitSafe.js";
import type { InvariantFinding, MutantOutcome, MutationGateResult } from "../types.js";
import { isTestFilePath } from "../graph/tsGraph.js";

export interface CodeMutant {
  id: string;
  file: string;
  line: number;
  operator: string;
  start: number;
  end: number;
  before: string;
  after: string;
}

function getScriptKind(file: string): ts.ScriptKind {
  if (file.endsWith(".tsx")) return ts.ScriptKind.TSX;
  if (file.endsWith(".jsx")) return ts.ScriptKind.JSX;
  if (file.endsWith(".js") || file.endsWith(".mjs")) return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

const BINARY_FLIPS: Partial<Record<ts.SyntaxKind, { op: string; replacement: string }>> = {
  [ts.SyntaxKind.EqualsEqualsEqualsToken]: { op: "flip-equality", replacement: "!==" },
  [ts.SyntaxKind.ExclamationEqualsEqualsToken]: { op: "flip-equality", replacement: "===" },
  [ts.SyntaxKind.EqualsEqualsToken]: { op: "flip-equality", replacement: "!=" },
  [ts.SyntaxKind.ExclamationEqualsToken]: { op: "flip-equality", replacement: "==" },
  [ts.SyntaxKind.LessThanToken]: { op: "flip-comparison", replacement: ">=" },
  [ts.SyntaxKind.LessThanEqualsToken]: { op: "flip-comparison", replacement: ">" },
  [ts.SyntaxKind.GreaterThanToken]: { op: "flip-comparison", replacement: "<=" },
  [ts.SyntaxKind.GreaterThanEqualsToken]: { op: "flip-comparison", replacement: "<" },
  [ts.SyntaxKind.AmpersandAmpersandToken]: { op: "flip-logical", replacement: "||" },
  [ts.SyntaxKind.BarBarToken]: { op: "flip-logical", replacement: "&&" },
};

function isInsideTypeOrImport(node: ts.Node): boolean {
  let cur: ts.Node | undefined = node.parent;
  while (cur) {
    if (
      ts.isImportDeclaration(cur) ||
      ts.isExportDeclaration(cur) ||
      ts.isTypeNode(cur) ||
      ts.isInterfaceDeclaration(cur) ||
      ts.isTypeAliasDeclaration(cur)
    ) {
      return true;
    }
    cur = cur.parent;
  }
  return false;
}

/**
 * Generates surgical AST-backed mutants strictly on changed non-test lines.
 * Focuses on high-signal semantic flips (equality, boundary comparisons, logical operators,
 * boolean literals, and `if` conditions) so execution stays fast and directly exposes
 * unasserted / reward-hacked code paths.
 */
export function generateChangedLineMutants(
  fileRel: string,
  sourceText: string,
  addedLines: Set<number>,
  maxPerFile = 6
): CodeMutant[] {
  if (isTestFilePath(fileRel) || addedLines.size === 0) return [];
  const mutants: CodeMutant[] = [];

  if (/\.(ts|tsx|js|jsx|mts|mjs)$/.test(fileRel)) {
    const sf = ts.createSourceFile(fileRel, sourceText, ts.ScriptTarget.Latest, true, getScriptKind(fileRel));
    const getLine = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1;

    function visit(node: ts.Node) {
      if (mutants.length >= maxPerFile) return;

      if (ts.isBinaryExpression(node) && !isInsideTypeOrImport(node)) {
        const flip = BINARY_FLIPS[node.operatorToken.kind];
        if (flip) {
          const line = getLine(node.operatorToken.getStart(sf));
          if (addedLines.has(line)) {
            const start = node.operatorToken.getStart(sf);
            const end = node.operatorToken.getEnd();
            mutants.push({
              id: `mut:${fileRel}:${line}:${mutants.length + 1}`,
              file: fileRel,
              line,
              operator: flip.op,
              start,
              end,
              before: sourceText.slice(start, end),
              after: flip.replacement,
            });
          }
        }
      }

      if (ts.isIfStatement(node) && !isInsideTypeOrImport(node)) {
        const cond = node.expression;
        const line = getLine(cond.getStart(sf));
        if (addedLines.has(line) && !mutants.some((m) => m.line === line && m.operator === "negate-if-condition")) {
          const start = cond.getStart(sf);
          const end = cond.getEnd();
          const before = sourceText.slice(start, end);
          mutants.push({
            id: `mut:${fileRel}:${line}:${mutants.length + 1}`,
            file: fileRel,
            line,
            operator: "negate-if-condition",
            start,
            end,
            before,
            after: `!(${before})`,
          });
        }
      }

      if (
        (node.kind === ts.SyntaxKind.TrueKeyword || node.kind === ts.SyntaxKind.FalseKeyword) &&
        !isInsideTypeOrImport(node)
      ) {
        const line = getLine(node.getStart(sf));
        if (addedLines.has(line)) {
          const start = node.getStart(sf);
          const end = node.getEnd();
          const before = node.kind === ts.SyntaxKind.TrueKeyword ? "true" : "false";
          mutants.push({
            id: `mut:${fileRel}:${line}:${mutants.length + 1}`,
            file: fileRel,
            line,
            operator: "flip-boolean",
            start,
            end,
            before,
            after: before === "true" ? "false" : "true",
          });
        }
      }

      ts.forEachChild(node, visit);
    }
    visit(sf);
    return mutants;
  }

  // Go changed-line mutator (skips comments/strings)
  if (fileRel.endsWith(".go")) {
    const lines = sourceText.split("\n");
    let offset = 0;
    const goSwaps: Array<[RegExp, string, string]> = [
      [/ == /, " != ", "flip-equality"],
      [/ != /, " == ", "flip-equality"],
      [/ >= /, " < ", "flip-comparison"],
      [/ <= /, " > ", "flip-comparison"],
      [/ && /, " || ", "flip-logical"],
      [/ \|\| /, " && ", "flip-logical"],
      [/\breturn true\b/, "return false", "flip-boolean"],
      [/\breturn false\b/, "return true", "flip-boolean"],
    ];

    for (let i = 0; i < lines.length && mutants.length < maxPerFile; i++) {
      const lineNo = i + 1;
      const lineText = lines[i];
      const trimmed = lineText.trim();
      if (addedLines.has(lineNo) && trimmed && !trimmed.startsWith("//") && !trimmed.startsWith("import")) {
        for (const [re, repl, op] of goSwaps) {
          const m = re.exec(lineText);
          if (m && m.index !== undefined) {
            const start = offset + m.index;
            const end = start + m[0].length;
            mutants.push({
              id: `mut:${fileRel}:${lineNo}:${mutants.length + 1}`,
              file: fileRel,
              line: lineNo,
              operator: op,
              start,
              end,
              before: m[0].trim(),
              after: repl.trim(),
            });
            break;
          }
        }
      }
      offset += lineText.length + 1;
    }
  }

  return mutants;
}

export function detectProjectTestCommand(repoPath: string, explicit?: string): string | null {
  if (explicit && explicit.trim()) return explicit.trim();

  const pkgPath = path.join(repoPath, "package.json");
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
        scripts?: Record<string, string>;
      };
      if (pkg.scripts?.test && !pkg.scripts.test.includes("no test specified")) {
        return "npm test";
      }
    } catch {
      // ignore
    }
  }

  if (fs.existsSync(path.join(repoPath, "go.mod"))) {
    return "go test ./...";
  }
  if (fs.existsSync(path.join(repoPath, "api/go.mod"))) {
    return "cd api && go test ./...";
  }
  if (fs.existsSync(path.join(repoPath, "web/package.json"))) {
    return "cd web && npm test";
  }
  return null;
}

function defaultRunTestCommand(repoPath: string, cmd: string, timeoutMs = 25_000): "pass" | "fail" | "error" {
  const res = spawnSync(cmd, {
    cwd: repoPath,
    shell: true,
    stdio: "pipe",
    timeout: timeoutMs,
    env: { ...process.env, CI: "true" },
  });
  if (res.error || res.signal) return "error";
  return res.status === 0 ? "pass" : "fail";
}

function findWorktreeMismatchesForHeadRef(
  repoPath: string,
  headRef: string,
  targetFiles: string[]
): string[] {
  assertSafeGitRef(headRef);
  const mismatched: string[] = [];
  for (const fileRel of targetFiles) {
    // 1. Check for staged or unstaged changes on this target file
    try {
      const statusOut = execFileSync("git", ["-C", repoPath, "status", "--porcelain", "--", fileRel], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      }).trim();
      if (statusOut.length > 0) {
        mismatched.push(fileRel);
        continue;
      }
    } catch {
      mismatched.push(fileRel);
      continue;
    }

    // 2. Verify on-disk content matches `headRef:fileRel` byte-for-byte so diff line offsets align
    try {
      const headContent = execFileSync("git", ["-C", repoPath, "show", `${headRef}:${fileRel}`, "--"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        maxBuffer: 10 * 1024 * 1024,
      });
      const abs = path.join(repoPath, fileRel);
      const diskContent = fs.existsSync(abs) ? fs.readFileSync(abs, "utf8") : "";
      if (diskContent !== headContent) {
        mismatched.push(fileRel);
      }
    } catch {
      mismatched.push(fileRel);
    }
  }
  return mismatched;
}

/**
 * Differential Changed-Line Mutation Gate.
 * Mutates only newly changed production lines (recursing into nested expressions),
 * executes the project's test command, always restores original source files in `finally`,
 * and flags surviving mutants as blocking "Test Theater / Reward Hacking" findings.
 */
export function runChangedLineMutationGate(opts: {
  repoPath: string;
  addedLinesByFile: Map<string, Set<number>>;
  testCommand?: string;
  headRef?: string;
  maxMutants?: number;
  runTestFn?: (repoPath: string, cmd: string) => boolean | "pass" | "fail" | "error";
}): { result: MutationGateResult; findings: InvariantFinding[] } {
  const testCommand = detectProjectTestCommand(opts.repoPath, opts.testCommand);
  if (!testCommand) {
    return {
      result: {
        testCommand: "(none detected)",
        mutantsGenerated: 0,
        mutantsKilled: 0,
        mutantsSurvived: 0,
        mutantsErrored: 0,
        killRatePct: 0,
        passed: true,
        skippedReason: "No test script detected (pass --test-cmd or set testCommand in proofgate.json)",
        outcomes: [],
      },
      findings: [],
    };
  }

  // Guard against in-place byte-offset corruption when headRef is not WORKTREE
  if (opts.headRef && opts.headRef.toUpperCase() !== "WORKTREE") {
    const candidateFiles = Array.from(opts.addedLinesByFile.entries())
      .filter(([f, lines]) => !isTestFilePath(f) && lines.size > 0)
      .map(([f]) => f);
    if (candidateFiles.length > 0) {
      const mismatched = findWorktreeMismatchesForHeadRef(opts.repoPath, opts.headRef, candidateFiles);
      if (mismatched.length > 0) {
        const reason = `Working tree has uncommitted changes or differs from headRef '${opts.headRef}' on ${mismatched.join(", ")}; skipping in-place mutation to avoid corrupting offsets. Use --head WORKTREE or commit/stash changes first.`;
        return {
          result: {
            testCommand,
            mutantsGenerated: 0,
            mutantsKilled: 0,
            mutantsSurvived: 0,
            mutantsErrored: 0,
            killRatePct: 0,
            passed: true,
            skippedReason: reason,
            outcomes: [],
          },
          findings: [
            {
              id: "mutation:dirty-worktree-skipped",
              severity: "warning",
              category: "mutation",
              file: mismatched[0],
              title: "Mutation Gate skipped: working tree differs from headRef",
              detail: reason,
            },
          ],
        };
      }
    }
  }

  const maxMutants = opts.maxMutants ?? 12;
  const runTest = (r: string, c: string): "pass" | "fail" | "error" => {
    if (!opts.runTestFn) return defaultRunTestCommand(r, c);
    const out = opts.runTestFn(r, c);
    if (typeof out === "boolean") return out ? "pass" : "fail";
    return out;
  };

  const allMutants: CodeMutant[] = [];
  for (const [fileRel, addedLines] of opts.addedLinesByFile.entries()) {
    if (allMutants.length >= maxMutants) break;
    if (isTestFilePath(fileRel)) continue;
    const abs = path.join(opts.repoPath, fileRel);
    if (!fs.existsSync(abs)) continue;
    let src: string;
    try {
      src = fs.readFileSync(abs, "utf8");
    } catch {
      continue;
    }
    const perFile = generateChangedLineMutants(fileRel, src, addedLines, Math.min(6, maxMutants - allMutants.length));
    allMutants.push(...perFile);
  }

  if (allMutants.length === 0) {
    return {
      result: {
        testCommand,
        mutantsGenerated: 0,
        mutantsKilled: 0,
        mutantsSurvived: 0,
        mutantsErrored: 0,
        killRatePct: 0,
        passed: true,
        skippedReason: "No mutable operators found on changed non-test lines",
        outcomes: [],
      },
      findings: [],
    };
  }

  // Verify baseline tests pass before mutating so broken baseline tests aren't misreported as killed mutants
  const baselineOutcome = runTest(opts.repoPath, testCommand);
  if (baselineOutcome !== "pass") {
    return {
      result: {
        testCommand,
        mutantsGenerated: allMutants.length,
        mutantsKilled: 0,
        mutantsSurvived: 0,
        mutantsErrored: 0,
        killRatePct: 0,
        passed: false,
        outcomes: [],
      },
      findings: [
        {
          id: "mutation:baseline-tests-failed",
          severity: "blocker",
          category: "mutation",
          file: "(test suite)",
          title: "Mutation Gate: Baseline test suite failed before mutating",
          detail: `Command "${testCommand}" did not pass on unmodified code (${baselineOutcome}). Fix failing tests first.`,
        },
      ],
    };
  }

  const outcomes: MutantOutcome[] = [];
  const findings: InvariantFinding[] = [];
  let killed = 0;
  let survived = 0;
  let errored = 0;

  for (const mut of allMutants) {
    const abs = path.join(opts.repoPath, mut.file);
    const original = fs.readFileSync(abs, "utf8");
    if (original.slice(mut.start, mut.end) !== mut.before) {
      errored++;
      findings.push({
        id: `mutation:offset-mismatch:${mut.file}:${mut.line}:${mut.id}`,
        severity: "warning",
        category: "mutation",
        file: mut.file,
        line: mut.line,
        title: `Mutation Gate skipped mutant due to file offset mismatch at ${mut.file}:${mut.line}`,
        detail: `Expected "${mut.before}" at byte range ${mut.start}..${mut.end}; refused to write mutation to disk.`,
      });
      continue;
    }
    const mutated = original.slice(0, mut.start) + mut.after + original.slice(mut.end);
    const started = Date.now();
    let status: MutantOutcome["status"];
    let restored = false;

    const restoreOnce = () => {
      if (!restored) {
        restored = true;
        try {
          fs.writeFileSync(abs, original, "utf8");
        } catch {
          // best-effort restore on signal
        }
      }
    };
    const onSignal = (sig: NodeJS.Signals) => {
      restoreOnce();
      process.exit(sig === "SIGINT" ? 130 : 143);
    };
    process.once("SIGINT", onSignal);
    process.once("SIGTERM", onSignal);

    try {
      fs.writeFileSync(abs, mutated, "utf8");
      const testOutcome = runTest(opts.repoPath, testCommand);
      if (testOutcome === "pass") {
        status = "survived";
        survived++;
        findings.push({
          id: `mutation:survived:${mut.file}:${mut.line}:${mut.id}`,
          severity: "blocker",
          category: "mutation",
          file: mut.file,
          line: mut.line,
          title: `Surviving Mutant (${mut.operator}): Tests still passed after flipping "${mut.before}" → "${mut.after}"`,
          detail: `Changed logic at ${mut.file}:${mut.line} is not genuinely asserted by "${testCommand}". Strengthen tests so breaking this condition fails the suite.`,
          snippet: `${mut.before}  ==>  ${mut.after}`,
        });
      } else if (testOutcome === "error") {
        status = "error";
        errored++;
        findings.push({
          id: `mutation:runner-error:${mut.file}:${mut.line}:${mut.id}`,
          severity: "blocker",
          category: "mutation",
          file: mut.file,
          line: mut.line,
          title: `Mutation Gate runner error/timeout while testing "${mut.before}" → "${mut.after}"`,
          detail: `Test command "${testCommand}" crashed or timed out during mutation testing; runner errors are never counted as killed mutants.`,
          snippet: `${mut.before}  ==>  ${mut.after}`,
        });
      } else {
        status = "killed";
        killed++;
      }
    } catch {
      status = "error";
      errored++;
      findings.push({
        id: `mutation:runner-error:${mut.file}:${mut.line}:${mut.id}`,
        severity: "blocker",
        category: "mutation",
        file: mut.file,
        line: mut.line,
        title: `Mutation Gate runner exception at ${mut.file}:${mut.line}`,
        detail: `Unexpected error executing "${testCommand}" during mutation gate.`,
      });
    } finally {
      restoreOnce();
      process.off("SIGINT", onSignal);
      process.off("SIGTERM", onSignal);
    }

    outcomes.push({
      id: mut.id,
      file: mut.file,
      line: mut.line,
      operator: mut.operator,
      before: mut.before,
      after: mut.after,
      status,
      durationMs: Date.now() - started,
    });
  }

  const evaluated = killed + survived;
  const killRatePct = evaluated > 0 ? Math.round((killed / evaluated) * 1000) / 10 : 0;

  return {
    result: {
      testCommand,
      mutantsGenerated: outcomes.length,
      mutantsKilled: killed,
      mutantsSurvived: survived,
      mutantsErrored: errored,
      killRatePct,
      passed: survived === 0 && errored === 0 && evaluated > 0,
      outcomes,
    },
    findings,
  };
}
