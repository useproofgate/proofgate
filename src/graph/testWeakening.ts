import type { InvariantFinding } from "../types.js";
import { isTestFilePath } from "./tsGraph.js";

const SKIP_TEST_RE =
  /\b(?:test|it|describe|context|suite)\.(?:skip|todo)\s*\(|\b(?:xit|xdescribe|xtest)\s*\(|\bt\.Skip(?:f|Now)?\s*\(|@pytest\.mark\.skip\b/;

const ASSERTION_RE =
  /\b(?:expect\s*\(|assert(?:\.[A-Za-z_]+)?\s*\(|require\.[A-Za-z_]+\s*\(|t\.(?:Fatal|Fatalf|Error|Errorf|Fail|FailNow)\s*\()/;

/**
 * Detects AI "test weakening" patterns inside test file diffs:
 * 1. Introducing `.skip()` / `xit()` / `t.Skip()` / `@pytest.mark.skip`
 * 2. Deleting assertion lines (`expect(...)`, `t.Fatal`, `assert.*`) without adding replacement assertions in the same hunk
 */
export function analyzeTestWeakening(diffText: string): InvariantFinding[] {
  const findings: InvariantFinding[] = [];

  let currentFile = "";
  let currentLine = 0;
  let hunkRemovedAssertions: Array<{ file: string; line: number; text: string }> = [];
  let hunkAddedAssertions = 0;

  const flushHunk = () => {
    if (hunkRemovedAssertions.length > 0 && hunkAddedAssertions === 0) {
      const first = hunkRemovedAssertions[0];
      findings.push({
        id: `test-assertions-deleted:${first.file}:${first.line}`,
        severity: "warning",
        category: "hygiene",
        file: first.file,
        line: first.line,
        title: `Deleted ${hunkRemovedAssertions.length} test assertion(s) without replacement`,
        detail:
          "Assertions were removed in this test hunk without adding equivalent checks. Verify tests were not weakened to make CI pass.",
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
    if (!currentFile || !isTestFilePath(currentFile)) continue;

    if (rawLine.startsWith("-") && !rawLine.startsWith("---")) {
      const content = rawLine.slice(1);
      if (ASSERTION_RE.test(content)) {
        hunkRemovedAssertions.push({ file: currentFile, line: Math.max(1, currentLine), text: content });
      }
      continue;
    }

    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      currentLine++;
      const content = rawLine.slice(1);
      if (ASSERTION_RE.test(content)) {
        hunkAddedAssertions++;
      }
      if (SKIP_TEST_RE.test(content)) {
        findings.push({
          id: `test-skipped:${currentFile}:${currentLine}`,
          severity: "warning",
          category: "hygiene",
          file: currentFile,
          line: currentLine,
          title: "Test skipped or disabled in diff (.skip / t.Skip)",
          detail:
            "A test case was skipped in this diff. Confirm this is intentional and not bypassing a failing regression check.",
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
