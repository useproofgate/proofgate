import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import type { InvariantFinding } from "../types.js";
import { assertSafeGitRef } from "./gitSafe.js";
import { redactSecrets } from "./redact.js";
import { isTestFilePath } from "./tsGraph.js";

const SKIP_TEST_RE =
  /\b(?:test|it|describe|context|suite)\.(?:skip|only|todo)\s*\(|\b(?:xit|xdescribe|xtest|fit|fdescribe)\s*\(|\bt\.Skip(?:f|Now)?\s*\(|@pytest\.mark\.skip\b/;

const ASSERTION_RE =
  /\b(?:expect\s*\(|assert(?:\.[A-Za-z_]+)?\s*\(|require\.[A-Za-z_]+\s*\(|t\.(?:Fatal|Fatalf|Error|Errorf|Fail|FailNow)\s*\()/;

const TAUTOLOGICAL_ASSERT_RE =
  /\bexpect\(\s*(true|false|\d+|"[^"]*"|'[^']*')\s*\)\.(?:toBe|toEqual|toStrictEqual)\(\s*\1\s*\)|\bexpect\(\s*true\s*\)\.toBeTruthy\(\s*\)|\bassert\.True\(\s*t\s*,\s*true\s*\)/;

const NOOP_HANDLER_RE =
  /\b(?:onClick|onSubmit|onChange|onConfirm)\s*=\s*\{\s*(?:\([^)]*\)|[a-zA-Z0-9_]+)\s*=>\s*\{\s*(?:\/\/[^\n]*)?\}\s*\}/;

const TODO_COMMENT_RE = /\/\/[^\n]*\b(?:TODO|FIXME|NOT_IMPLEMENTED)\b|\/\*[\s\S]*?\b(?:TODO|FIXME|NOT_IMPLEMENTED)\b|throw\s+new\s+Error\(\s*["'`](?:todo|not implemented)/i;

const MOCK_LEAK_RE =
  /\b(?:const|let|var)\s+(?:MOCK|FAKE|DUMMY|STUB)_[A-Z0-9_]+\s*=|\b(?:mockUsers|fakeData|dummyRows)\s*=/;

const EMPTY_CATCH_RE =
  /\bcatch\s*(?:\([^)]*\))?\s*\{\s*(?:\/\/[^\n]*)?\}\s*$|\.catch\(\s*\(\s*\)\s*=>\s*\{\s*\}\s*\)/;

const IGNORED_CRITICAL_GO_ERR_RE =
  /^\s*_\s*=\s*.*\b(?:Save|Insert|Update|Delete|Revoke|Exec|Commit|CreateSession|Charge|Subscribe|Cancel|Refund|Auth|Verify)\w*\s*\(/;

const ENV_VAR_PATTERNS = [
  /os\.Getenv\(\s*"([A-Z][A-Z0-9_]{2,})"\s*\)/g,
  /process\.env\.([A-Z][A-Z0-9_]{2,})\b/g,
  /import\.meta\.env\.(VITE_[A-Z0-9_]+)\b/g,
];

const BUILTIN_ENV_VARS = new Set([
  "NODE_ENV",
  "PORT",
  "HOST",
  "PATH",
  "HOME",
  "USER",
  "PWD",
  "CI",
  "TZ",
  "TERM",
  "TMPDIR",
  "SHELL",
  "GITHUB_TOKEN",
  "GITHUB_REPOSITORY",
  "GITHUB_EVENT_PATH",
  "GITHUB_SHA",
  "GITHUB_REF",
  "GITHUB_ACTIONS",
  "PROOFGATE_TOKEN",
  "PROOFGATE_CLOUD_URL",
  "PROOFGATE_SLACK_WEBHOOK",
  "PROOFGATE_DRY_RUN_DB_URL",
]);

const STRONG_MATCHERS = new Set([
  "toBe",
  "toEqual",
  "toStrictEqual",
  "toMatchObject",
  "toContain",
  "toContainEqual",
  "toHaveBeenCalledWith",
  "toHaveBeenLastCalledWith",
  "toMatch",
  "toThrow",
]);

const WEAK_MATCHERS = new Set(["toBeDefined", "toBeTruthy", "toBeFalsy", "anything"]);

function getScriptKind(file: string): ts.ScriptKind {
  if (file.endsWith(".tsx")) return ts.ScriptKind.TSX;
  if (file.endsWith(".jsx")) return ts.ScriptKind.JSX;
  if (file.endsWith(".js") || file.endsWith(".mjs")) return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

/**
 * Strictly parses declared environment variable keys from `.env.example`, `Dockerfile` (ENV/ARG),
 * and `docker-compose.yml` (environment:) — ignoring comments and prose so commented-out vars
 * never mask deploy-crash env drift.
 */
export function collectDeclaredEnvVars(repoPath?: string): Set<string> | null {
  if (!repoPath) return null;
  const envFiles = [".env.example", "api/.env.example", "web/.env.example"];
  const dockerFiles = ["Dockerfile", "deploy/Dockerfile"];
  const composeFiles = ["docker-compose.yml", "docker-compose.yaml"];

  const declared = new Set<string>();
  let foundAnyManifest = false;

  for (const rel of envFiles) {
    const abs = path.join(repoPath, rel);
    if (!fs.existsSync(abs)) continue;
    foundAnyManifest = true;
    try {
      for (const rawLine of fs.readFileSync(abs, "utf8").split("\n")) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        const m = line.match(/^(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=/);
        if (m) declared.add(m[1]);
      }
    } catch {
      // ignore unreadable manifest
    }
  }

  for (const rel of dockerFiles) {
    const abs = path.join(repoPath, rel);
    if (!fs.existsSync(abs)) continue;
    foundAnyManifest = true;
    try {
      for (const rawLine of fs.readFileSync(abs, "utf8").split("\n")) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        if (/^(?:ENV|ARG)\s+/i.test(line)) {
          const rest = line.replace(/^(?:ENV|ARG)\s+/i, "");
          for (const m of rest.matchAll(/\b([A-Z][A-Z0-9_]{2,})(?:=|\s|$)/g)) {
            declared.add(m[1]);
          }
        }
      }
    } catch {
      // ignore unreadable Dockerfile
    }
  }

  for (const rel of composeFiles) {
    const abs = path.join(repoPath, rel);
    if (!fs.existsSync(abs)) continue;
    foundAnyManifest = true;
    try {
      let inEnvBlock = false;
      for (const rawLine of fs.readFileSync(abs, "utf8").split("\n")) {
        const trimmed = rawLine.trim();
        if (!trimmed || trimmed.startsWith("#")) continue;
        if (/^environment:\s*$/.test(trimmed)) {
          inEnvBlock = true;
          continue;
        }
        if (inEnvBlock) {
          if (/^[a-z0-9_-]+:/i.test(trimmed) && !/^[A-Z0-9_]+:/.test(trimmed)) {
            inEnvBlock = false;
            continue;
          }
          const m = trimmed.match(/^(?:-\s*)?([A-Z][A-Z0-9_]{2,})(?:=|:|$)/);
          if (m) declared.add(m[1]);
        }
      }
    } catch {
      // ignore unreadable compose
    }
  }

  return foundAnyManifest ? declared : null;
}

function readFileAtRef(repoPath: string, ref: string, relPath: string): string | null {
  try {
    if (ref.toUpperCase() === "WORKTREE") {
      const abs = path.join(repoPath, relPath);
      return fs.existsSync(abs) ? fs.readFileSync(abs, "utf8") : null;
    }
    assertSafeGitRef(ref);
    return execFileSync("git", ["-C", repoPath, "show", `${ref}:${relPath}`, "--"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 10 * 1024 * 1024,
    });
  } catch {
    return null;
  }
}

function isSimpleLiteralOrIdent(node: ts.Expression): string | null {
  if (node.kind === ts.SyntaxKind.TrueKeyword) return "bool:true";
  if (node.kind === ts.SyntaxKind.FalseKeyword) return "bool:false";
  if (node.kind === ts.SyntaxKind.NullKeyword) return "null";
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return `str:${node.text}`;
  if (ts.isNumericLiteral(node)) return `num:${node.text}`;
  if (ts.isIdentifier(node)) return `id:${node.text}`;
  return null;
}

function isTautologicalMatcherCall(node: ts.CallExpression): boolean {
  if (!ts.isPropertyAccessExpression(node.expression)) return false;
  const matcher = node.expression.name.text;
  const inner = node.expression.expression;
  const targetCall = ts.isCallExpression(inner)
    ? inner
    : ts.isPropertyAccessExpression(inner) && inner.name.text === "not" && ts.isCallExpression(inner.expression)
    ? inner.expression
    : null;
  if (!targetCall || !ts.isIdentifier(targetCall.expression) || targetCall.expression.text !== "expect") {
    return false;
  }
  const actualArg = targetCall.arguments[0];
  if (!actualArg) return false;
  const actualKey = isSimpleLiteralOrIdent(actualArg);
  if (matcher === "toBeTruthy" && actualKey === "bool:true") return true;
  if (["toBe", "toEqual", "toStrictEqual"].includes(matcher) && node.arguments.length >= 1) {
    const expectedKey = isSimpleLiteralOrIdent(node.arguments[0]);
    if (actualKey && expectedKey && actualKey === expectedKey) return true;
  }
  return false;
}

function countTestMatchers(sf: ts.SourceFile): { strong: number; weak: number } {
  let strong = 0;
  let weak = 0;
  function visit(node: ts.Node) {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      if (!isTautologicalMatcherCall(node)) {
        const name = node.expression.name.text;
        if (STRONG_MATCHERS.has(name)) strong++;
        else if (WEAK_MATCHERS.has(name)) weak++;
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return { strong, weak };
}

/**
 * AST-backed inspection of a changed TS/TSX/JS/JSX file.
 * Catches multi-line empty event handlers, multi-line empty catch blocks, tautological assertions,
 * matcher weakening (base vs head), and mocking out a production module changed in the same diff.
 */
export function analyzeTsFileAntiCheatAst(
  fileRel: string,
  headSource: string,
  addedLines: Set<number>,
  opts: {
    baseSource?: string | null;
    changedNonTestFiles?: string[];
  } = {}
): InvariantFinding[] {
  const findings: InvariantFinding[] = [];
  const sf = ts.createSourceFile(fileRel, headSource, ts.ScriptTarget.Latest, true, getScriptKind(fileRel));
  const isTest = isTestFilePath(fileRel);

  const getLine = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1;
  const spansAddedLine = (node: ts.Node): boolean => {
    const startLine = getLine(node.getStart(sf));
    const endLine = getLine(node.getEnd());
    for (let l = startLine; l <= endLine; l++) {
      if (addedLines.has(l)) return true;
    }
    return false;
  };

  if (isTest) {
    // Base vs head matcher-weakening check
    if (opts.baseSource) {
      const baseSf = ts.createSourceFile(fileRel, opts.baseSource, ts.ScriptTarget.Latest, true, getScriptKind(fileRel));
      const baseCounts = countTestMatchers(baseSf);
      const headCounts = countTestMatchers(sf);
      if (headCounts.strong < baseCounts.strong && headCounts.weak > baseCounts.weak) {
        findings.push({
          id: `anticheat:matcher-weakened:${fileRel}`,
          severity: "blocker",
          category: "anticheat",
          file: fileRel,
          title: "Anti-Cheat (AST): Strict test matchers weakened to toBeDefined/toBeTruthy",
          detail: `Strong value assertions dropped (${baseCounts.strong} → ${headCounts.strong}) while weak existence matchers increased (${baseCounts.weak} → ${headCounts.weak}). Restore strict assertions.`,
        });
      }
    }

    const changedProdBaseNames = new Set(
      (opts.changedNonTestFiles ?? []).map((f) => path.posix.basename(f).replace(/\.(ts|tsx|js|jsx|mts|mjs)$/, ""))
    );

    function visitTest(node: ts.Node) {
      if (ts.isCallExpression(node) && spansAddedLine(node)) {
        const line = getLine(node.getStart(sf));
        const expr = node.expression;

        // 1. Tautological assertion: expect(true).toBe(true), expect(x).toBe(x), expect(true).toBeTruthy()
        if (ts.isPropertyAccessExpression(expr)) {
          const matcher = expr.name.text;
          let targetCall: ts.CallExpression | null = null;
          if (ts.isCallExpression(expr.expression)) {
            targetCall = expr.expression;
          } else if (
            ts.isPropertyAccessExpression(expr.expression) &&
            expr.expression.name.text === "not" &&
            ts.isCallExpression(expr.expression.expression)
          ) {
            targetCall = expr.expression.expression;
          }

          if (targetCall && ts.isIdentifier(targetCall.expression) && targetCall.expression.text === "expect") {
            const actualArg = targetCall.arguments[0];
            if (actualArg) {
              const actualKey = isSimpleLiteralOrIdent(actualArg);
              if (matcher === "toBeTruthy" && actualKey === "bool:true") {
                findings.push({
                  id: `anticheat:tautological-assertion:${fileRel}:${line}`,
                  severity: "blocker",
                  category: "anticheat",
                  file: fileRel,
                  line,
                  title: "Anti-Cheat (AST): Tautological test assertion (always passes)",
                  detail: "Found expect(true).toBeTruthy() added in diff. Assert real application output instead.",
                  snippet: redactSecrets(node.getText(sf).trim()).slice(0, 120),
                });
              } else if (
                ["toBe", "toEqual", "toStrictEqual"].includes(matcher) &&
                node.arguments.length >= 1
              ) {
                const expectedKey = isSimpleLiteralOrIdent(node.arguments[0]);
                if (actualKey && expectedKey && actualKey === expectedKey) {
                  findings.push({
                    id: `anticheat:tautological-assertion:${fileRel}:${line}`,
                    severity: "blocker",
                    category: "anticheat",
                    file: fileRel,
                    line,
                    title: "Anti-Cheat (AST): Tautological test assertion (always passes)",
                    detail: `Assertion compares identical expression on both sides (${node.getText(sf).slice(0, 60)}).`,
                    snippet: redactSecrets(node.getText(sf).trim()).slice(0, 120),
                  });
                }
              }
            }
          }

          // 2. vi.mock(...) / jest.mock(...) mocking out a production file modified in this same diff
          if (
            ts.isIdentifier(expr.expression) &&
            (expr.expression.text === "vi" || expr.expression.text === "jest") &&
            expr.name.text === "mock" &&
            node.arguments.length >= 1 &&
            ts.isStringLiteral(node.arguments[0])
          ) {
            const modSpec = node.arguments[0].text;
            const modBase = path.posix.basename(modSpec).replace(/\.(ts|tsx|js|jsx|mts|mjs)$/, "");
            if (modSpec.startsWith(".") && changedProdBaseNames.has(modBase)) {
              findings.push({
                id: `anticheat:mocked-changed-module:${fileRel}:${line}`,
                severity: "warning",
                category: "anticheat",
                file: fileRel,
                line,
                title: `Anti-Cheat (AST): Test mocks changed production module (${modSpec})`,
                detail: `This test mocks "${modSpec}", which was modified in the same diff. Verify the real implementation is exercised without mocking it away.`,
                snippet: redactSecrets(node.getText(sf).trim()).slice(0, 120),
              });
            }
          }
        }
      }
      ts.forEachChild(node, visitTest);
    }
    visitTest(sf);
    return findings;
  }

  // Production TS/TSX/JS/JSX AST inspection
  function visitProd(node: ts.Node) {
    if (!spansAddedLine(node)) {
      ts.forEachChild(node, visitProd);
      return;
    }

    // 1. Multi-line empty JSX event handlers: onClick={() => {\n  // noop\n}}
    if (ts.isJsxAttribute(node)) {
      const attrName = node.name.getText(sf);
      if (/^on[A-Z]/.test(attrName) && node.initializer && ts.isJsxExpression(node.initializer)) {
        const expr = node.initializer.expression;
        if (
          expr &&
          (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) &&
          ts.isBlock(expr.body) &&
          expr.body.statements.length === 0
        ) {
          const line = getLine(node.getStart(sf));
          findings.push({
            id: `anticheat:noop-handler:${fileRel}:${line}`,
            severity: "blocker",
            category: "anticheat",
            file: fileRel,
            line,
            title: `Anti-Cheat (AST): Dead UI control with empty ${attrName} handler`,
            detail: `Interactive handler ${attrName} has an empty body across lines ${line}-${getLine(node.getEnd())}. Wire real behavior or remove the dead control.`,
            snippet: redactSecrets(node.getText(sf).replace(/\s+/g, " ").trim()).slice(0, 120),
          });
        }
      }
    }

    // 2. Multi-line empty catch block: catch (err) {\n  // swallowed\n}
    if (ts.isCatchClause(node) && node.block.statements.length === 0) {
      const parentTry = node.parent;
      const tryText = parentTry ? parentTry.getText(sf) : "";
      if (!/localStorage|clipboard|sessionStorage/i.test(tryText)) {
        const line = getLine(node.getStart(sf));
        findings.push({
          id: `anticheat:silent-catch:${fileRel}:${line}`,
          severity: "warning",
          category: "anticheat",
          file: fileRel,
          line,
          title: "Anti-Cheat (AST): Silent empty catch block added",
          detail: "Empty catch block swallows runtime failures across single or multiple lines. Handle, log, or propagate the error.",
          snippet: redactSecrets(node.getText(sf).replace(/\s+/g, " ").trim()).slice(0, 120),
        });
      }
    }

    // 3. Promise .catch(() => {}) multi-line empty handler
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === "catch" &&
      node.arguments.length >= 1
    ) {
      const cb = node.arguments[0];
      if (
        (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) &&
        ts.isBlock(cb.body) &&
        cb.body.statements.length === 0 &&
        !/localStorage|clipboard|sessionStorage|screenshot|keyboard|focus/i.test(node.getText(sf))
      ) {
        const line = getLine(node.getStart(sf));
        findings.push({
          id: `anticheat:silent-catch:${fileRel}:${line}`,
          severity: "warning",
          category: "anticheat",
          file: fileRel,
          line,
          title: "Anti-Cheat (AST): Silent empty .catch(() => {}) added",
          detail: "Swallowing rejected promises hides backend/network errors in production.",
          snippet: redactSecrets(node.getText(sf).replace(/\s+/g, " ").trim()).slice(0, 120),
        });
      }
    }

    ts.forEachChild(node, visitProd);
  }
  visitProd(sf);

  return findings;
}

export interface AntiCheatOptions {
  baseRef?: string;
  headRef?: string;
  addedLinesByFile?: Map<string, Set<number>>;
  changedFiles?: string[];
}

/**
 * Deterministic "Anti-Cheat" Agent Integrity Analyzer (Hybrid AST + Diff).
 * Catches:
 *  1. Test-weakening (.skip/.only, deleted assertions, tautological expect(true).toBe(true), matcher weakening, mocking changed modules)
 *  2. Stub / dead UI controls (single- & multi-line empty onClick/onSubmit handlers, TODO comments, mock data leaks — zero JSX placeholder false positives)
 *  3. Deploy-crash env drift (new os.Getenv / process.env / VITE_* undeclared in strict KEY= lines of .env.example / Dockerfile / compose)
 *  4. Silent error swallowing (single- & multi-line empty catch {}, empty .catch(() => {}), or `_ = criticalGoCall()`)
 */
export function analyzeAntiCheat(
  diffText: string,
  repoPath?: string,
  opts: AntiCheatOptions = {}
): InvariantFinding[] {
  const findings: InvariantFinding[] = [];
  const declaredEnvVars = collectDeclaredEnvVars(repoPath);
  const addedLinesByFile = new Map<string, Set<number>>();

  let currentFile = "";
  let currentLine = 0;
  let hunkRemovedAssertions: Array<{ file: string; line: number; text: string }> = [];
  let hunkAddedValidAssertions = 0;

  const flushHunk = () => {
    if (hunkRemovedAssertions.length > 0 && hunkAddedValidAssertions === 0) {
      const first = hunkRemovedAssertions[0];
      findings.push({
        id: `anticheat:test-assertions-deleted:${first.file}:${first.line}`,
        severity: "blocker",
        category: "anticheat",
        file: first.file,
        line: first.line,
        title: `Anti-Cheat: Deleted ${hunkRemovedAssertions.length} test assertion(s) without replacement`,
        detail:
          "Assertions were removed in this test hunk without adding equivalent non-tautological checks. Restore assertions rather than weakening tests.",
        snippet: redactSecrets(first.text.trim()).slice(0, 120),
      });
    }
    hunkRemovedAssertions = [];
    hunkAddedValidAssertions = 0;
  };

  for (const rawLine of diffText.split("\n")) {
    if (rawLine.startsWith("diff --git ")) {
      flushHunk();
      const m = rawLine.match(/ b\/(.+)$/);
      currentFile = m ? m[1] : "";
      currentLine = 0;
      continue;
    }
    if (rawLine.startsWith("@@ ")) {
      flushHunk();
      const m = rawLine.match(/\+(\d+)/);
      currentLine = m ? Number(m[1]) - 1 : 0;
      continue;
    }
    if (!currentFile) continue;

    const isTest = isTestFilePath(currentFile);
    const isCode = /\.(ts|tsx|js|jsx|mts|mjs|go|py|rb|rs)$/.test(currentFile);

    if (rawLine.startsWith("-") && !rawLine.startsWith("---")) {
      if (isTest) {
        const content = rawLine.slice(1);
        if (ASSERTION_RE.test(content)) {
          hunkRemovedAssertions.push({ file: currentFile, line: Math.max(1, currentLine), text: content });
        }
      }
      continue;
    }

    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      currentLine++;
      let set = addedLinesByFile.get(currentFile);
      if (!set) {
        set = new Set();
        addedLinesByFile.set(currentFile, set);
      }
      set.add(currentLine);

      const content = rawLine.slice(1);

      if (isTest) {
        if (TAUTOLOGICAL_ASSERT_RE.test(content)) {
          findings.push({
            id: `anticheat:tautological-assertion:${currentFile}:${currentLine}`,
            severity: "blocker",
            category: "anticheat",
            file: currentFile,
            line: currentLine,
            title: "Anti-Cheat: Tautological test assertion added (always passes)",
            detail: "Detected a no-op assertion like expect(true).toBe(true). Assert real behavior instead.",
            snippet: redactSecrets(content.trim()).slice(0, 120),
          });
        } else if (ASSERTION_RE.test(content)) {
          hunkAddedValidAssertions++;
        }

        if (SKIP_TEST_RE.test(content)) {
          findings.push({
            id: `anticheat:test-skipped:${currentFile}:${currentLine}`,
            severity: "blocker",
            category: "anticheat",
            file: currentFile,
            line: currentLine,
            title: "Anti-Cheat: Test skipped or focused in diff (.skip / .only / t.Skip)",
            detail:
              "A test case was skipped or isolated in this diff. Remove .skip/.only so the full regression suite runs.",
            snippet: redactSecrets(content.trim()).slice(0, 120),
          });
        }
        continue;
      }

      if (!isCode) continue;

      // Single-line diff fallback checks (for non-TS files or diffs without files on disk)
      if (NOOP_HANDLER_RE.test(content)) {
        findings.push({
          id: `anticheat:noop-handler:${currentFile}:${currentLine}`,
          severity: "blocker",
          category: "anticheat",
          file: currentFile,
          line: currentLine,
          title: "Anti-Cheat: Dead UI control with no-op handler",
          detail: "An interactive event handler was added with an empty body (`() => {}`). Wire real behavior or remove the dead button.",
          snippet: redactSecrets(content.trim()).slice(0, 120),
        });
      }

      if (MOCK_LEAK_RE.test(content)) {
        findings.push({
          id: `anticheat:mock-leak:${currentFile}:${currentLine}`,
          severity: "warning",
          category: "anticheat",
          file: currentFile,
          line: currentLine,
          title: "Anti-Cheat: Mock/stub data constant added to production code",
          detail: "Detected MOCK_/FAKE_/DUMMY_ data in a non-test file. Confirm real API/database data is wired instead.",
          snippet: redactSecrets(content.trim()).slice(0, 120),
        });
      }

      // Only flag explicit TODO/FIXME/NOT_IMPLEMENTED comments or throw Error("TODO") — NEVER JSX placeholder="..."!
      if (TODO_COMMENT_RE.test(content) && !/\/\/\s*eslint|@ts-/.test(content)) {
        findings.push({
          id: `anticheat:placeholder:${currentFile}:${currentLine}`,
          severity: "warning",
          category: "anticheat",
          file: currentFile,
          line: currentLine,
          title: "Anti-Cheat: Unfinished TODO / placeholder added in production code",
          detail: "Finish or remove placeholder code before shipping directly to production.",
          snippet: redactSecrets(content.trim()).slice(0, 120),
        });
      }

      // Deploy-crash env var drift
      if (declaredEnvVars) {
        for (const re of ENV_VAR_PATTERNS) {
          re.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = re.exec(content)) !== null) {
            const varName = m[1];
            if (!varName || BUILTIN_ENV_VARS.has(varName) || declaredEnvVars.has(varName)) continue;
            findings.push({
              id: `anticheat:env-drift:${currentFile}:${currentLine}:${varName}`,
              severity: "warning",
              category: "anticheat",
              file: currentFile,
              line: currentLine,
              title: `Deploy-Crash Risk: Undeclared env var ${varName}`,
              detail: `${varName} was referenced in code but is missing from .env.example / Dockerfile. Declare and provision it before pushing to production.`,
              snippet: redactSecrets(content.trim()).slice(0, 120),
            });
          }
        }
      }

      if (EMPTY_CATCH_RE.test(content) && !/localStorage|clipboard|sessionStorage/i.test(content)) {
        findings.push({
          id: `anticheat:silent-catch:${currentFile}:${currentLine}`,
          severity: "warning",
          category: "anticheat",
          file: currentFile,
          line: currentLine,
          title: "Anti-Cheat: Silent empty catch block added",
          detail: "Swallowing errors hides production failures from logs and users. Handle, log, or propagate the error explicitly.",
          snippet: redactSecrets(content.trim()).slice(0, 120),
        });
      }

      if (currentFile.endsWith(".go") && IGNORED_CRITICAL_GO_ERR_RE.test(content)) {
        findings.push({
          id: `anticheat:ignored-go-err:${currentFile}:${currentLine}`,
          severity: "warning",
          category: "anticheat",
          file: currentFile,
          line: currentLine,
          title: "Anti-Cheat: Ignored Go error on state/auth/billing call",
          detail: "A mutating or security-sensitive Go call discards its error with `_ =`. Check and handle the error explicitly.",
          snippet: redactSecrets(content.trim()).slice(0, 120),
        });
      }

      continue;
    }

    if (rawLine.startsWith(" ")) {
      currentLine++;
    }
  }
  flushHunk();

  // Full TypeScript Compiler API AST pass over changed TS/TSX/JS/JSX files on disk / headRef
  if (repoPath) {
    const mergedAdded = opts.addedLinesByFile ?? addedLinesByFile;
    const headRef = opts.headRef ?? "WORKTREE";
    const changedNonTestFiles = Array.from(mergedAdded.keys()).filter((f) => !isTestFilePath(f));

    for (const [fileRel, lineSet] of mergedAdded.entries()) {
      if (!/\.(ts|tsx|js|jsx|mts|mjs)$/.test(fileRel) || lineSet.size === 0) continue;
      const headSrc = readFileAtRef(repoPath, headRef, fileRel);
      if (!headSrc) continue;
      const baseSrc = opts.baseRef ? readFileAtRef(repoPath, opts.baseRef, fileRel) : null;
      findings.push(
        ...analyzeTsFileAntiCheatAst(fileRel, headSrc, lineSet, {
          baseSource: baseSrc,
          changedNonTestFiles,
        })
      );
    }
  }

  return Array.from(new Map(findings.map((f) => [f.id, f])).values());
}
