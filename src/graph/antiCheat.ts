import fs from "node:fs";
import path from "node:path";
import type { InvariantFinding } from "../types.js";
import { isTestFilePath } from "./tsGraph.js";

const SKIP_TEST_RE =
  /\b(?:test|it|describe|context|suite)\.(?:skip|only|todo)\s*\(|\b(?:xit|xdescribe|xtest|fit|fdescribe)\s*\(|\bt\.Skip(?:f|Now)?\s*\(|@pytest\.mark\.skip\b/;

const ASSERTION_RE =
  /\b(?:expect\s*\(|assert(?:\.[A-Za-z_]+)?\s*\(|require\.[A-Za-z_]+\s*\(|t\.(?:Fatal|Fatalf|Error|Errorf|Fail|FailNow)\s*\()/;

const NOOP_HANDLER_RE =
  /\b(?:onClick|onSubmit|onChange|onConfirm)\s*=\s*\{\s*(?:\([^)]*\)|[a-zA-Z0-9_]+)\s*=>\s*\{\s*(?:\/\/[^\n]*)?\}\s*\}/;

const PLACEHOLDER_CODE_RE =
  /\b(?:TODO|FIXME|PLACEHOLDER|NOT_IMPLEMENTED)\b|throw\s+new\s+Error\(\s*["'`](?:todo|not implemented)/i;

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
]);

function collectDeclaredEnvVars(repoPath?: string): Set<string> | null {
  if (!repoPath) return null;
  const candidates = [
    ".env.example",
    "api/.env.example",
    "web/.env.example",
    "Dockerfile",
    "deploy/Dockerfile",
    "docker-compose.yml",
  ];
  const declared = new Set<string>();
  let foundAnyManifest = false;
  for (const rel of candidates) {
    const abs = path.join(repoPath, rel);
    if (!fs.existsSync(abs)) continue;
    foundAnyManifest = true;
    try {
      const content = fs.readFileSync(abs, "utf8");
      for (const m of content.matchAll(/\b([A-Z][A-Z0-9_]{2,})\b/g)) {
        declared.add(m[1]);
      }
    } catch {
      // ignore unreadable manifest
    }
  }
  return foundAnyManifest ? declared : null;
}

/**
 * Deterministic "Anti-Cheat" Agent Integrity Analyzer.
 * Catches the 4 classic ways coding agents silently game checks or break deploys:
 *  1. Test-weakening (.skip/.only, deleted assertions without replacement)
 *  2. Stub / dead UI controls (empty onClick={() => {}}, TODO placeholders, mock data leaking into prod)
 *  3. Deploy-crash env drift (new os.Getenv / process.env / VITE_* undeclared in .env.example or Dockerfile)
 *  4. Silent error swallowing (empty catch {} or `_ = criticalDbOrAuthCall()`)
 */
export function analyzeAntiCheat(diffText: string, repoPath?: string): InvariantFinding[] {
  const findings: InvariantFinding[] = [];
  const declaredEnvVars = collectDeclaredEnvVars(repoPath);

  let currentFile = "";
  let currentLine = 0;
  let hunkRemovedAssertions: Array<{ file: string; line: number; text: string }> = [];
  let hunkAddedAssertions = 0;

  const flushHunk = () => {
    if (hunkRemovedAssertions.length > 0 && hunkAddedAssertions === 0) {
      const first = hunkRemovedAssertions[0];
      findings.push({
        id: `anticheat:test-assertions-deleted:${first.file}:${first.line}`,
        severity: "blocker",
        category: "anticheat",
        file: first.file,
        line: first.line,
        title: `Anti-Cheat: Deleted ${hunkRemovedAssertions.length} test assertion(s) without replacement`,
        detail:
          "Assertions were removed in this test hunk without adding equivalent checks. Restore assertions rather than weakening tests.",
        snippet: first.text.trim().slice(0, 120),
      });
    }
    hunkRemovedAssertions = [];
    hunkAddedAssertions = 0;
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
    const isCode = /\.(ts|tsx|js|jsx|go|py|rb|rs)$/.test(currentFile);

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
      const content = rawLine.slice(1);

      if (isTest) {
        if (ASSERTION_RE.test(content)) hunkAddedAssertions++;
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
            snippet: content.trim().slice(0, 120),
          });
        }
        continue;
      }

      if (!isCode) continue;

      // 2. Dead UI controls / stubs / mock leaks in production code
      if (NOOP_HANDLER_RE.test(content)) {
        findings.push({
          id: `anticheat:noop-handler:${currentFile}:${currentLine}`,
          severity: "blocker",
          category: "anticheat",
          file: currentFile,
          line: currentLine,
          title: "Anti-Cheat: Dead UI control with no-op handler",
          detail: "An interactive event handler was added with an empty body (`() => {}`). Wire real behavior or remove the dead button.",
          snippet: content.trim().slice(0, 120),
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
          snippet: content.trim().slice(0, 120),
        });
      }

      if (PLACEHOLDER_CODE_RE.test(content) && !/\/\/\s*eslint|@ts-/.test(content)) {
        findings.push({
          id: `anticheat:placeholder:${currentFile}:${currentLine}`,
          severity: "warning",
          category: "anticheat",
          file: currentFile,
          line: currentLine,
          title: "Anti-Cheat: Unfinished TODO / placeholder added in production code",
          detail: "Finish or remove placeholder code before shipping directly to production.",
          snippet: content.trim().slice(0, 120),
        });
      }

      // 3. Deploy-crash env var drift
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
              snippet: content.trim().slice(0, 120),
            });
          }
        }
      }

      // 4. Silent error swallowing
      if (EMPTY_CATCH_RE.test(content) && !/localStorage|clipboard|sessionStorage/i.test(content)) {
        findings.push({
          id: `anticheat:silent-catch:${currentFile}:${currentLine}`,
          severity: "warning",
          category: "anticheat",
          file: currentFile,
          line: currentLine,
          title: "Anti-Cheat: Silent empty catch block added",
          detail: "Swallowing errors hides production failures from logs and users. Handle, log, or propagate the error explicitly.",
          snippet: content.trim().slice(0, 120),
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
          snippet: content.trim().slice(0, 120),
        });
      }

      continue;
    }

    if (rawLine.startsWith(" ")) {
      currentLine++;
    }
  }
  flushHunk();

  return findings;
}
