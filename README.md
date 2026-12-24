# ProofGate

Deterministic **PR Proof-of-Work Engine & GitHub Action** for AI-generated code.

Before a human spends 20 minutes reviewing a large AI-authored PR, ProofGate proves the diff works live and posts **one sticky PR comment** with visual diffs, AST impact chains, API security/fuzz results, SQL migration safety checks, and replayable Playwright traces.

## 60-Second Setup

```bash
# 1. Auto-detect stack/routes and generate proofgate.json + .github/workflows/proofgate.yml
npx proofgate init

# 2. Run locally against your dev server
npx proofgate check --url http://127.0.0.1:3000 --base HEAD~1 --head HEAD
```

### Or Drop Directly into GitHub Actions

```yaml
- name: Run ProofGate PR Proof-of-Work
  uses: jordanlumley/proofgate@v0.3
  with:
    url: ${{ steps.preview.outputs.url }}
    base-url: https://staging.yourapp.com # optional Before/After pixel diff
    github-token: ${{ secrets.GITHUB_TOKEN }}
```

## What ProofGate Verifies (100% Deterministic, Zero LLM Flakiness)

1. **AST Semantic Change Graph:** Traces edited leaf components across packages up to their owning routes (TanStack Router, React Router, Next.js App Router, Express/Hono, brace-scoped Go `chi` routers).
2. **Live Browser Proof (Desktop `1440×900` & Mobile `390×844`):**
   - Optional **Before-vs-After pixel diffing** (`--base-url`) with interactive After / Before / Diff Mask toggles
   - **Network Storm Detector** (flags runaway `useEffect` / polling loops)
   - Console/page/HTTP ≥400 errors, horizontal overflow, broken images, tap targets, tabs & modal layout checks
   - Automatic replayable **Playwright `.zip` trace** on any failing route
3. **3-Layer Live API Boundary Proofs:**
   - Unauthenticated `401/403` enforcement on every changed protected endpoint
   - Malformed-JSON & wrong-type **500-panic / stack-trace leak fuzzer**
   - Optional **cross-tenant IDOR isolation** (`User A` vs `User B` sessions)
   - One-shot `curl` repro commands on every failure
4. **AST & SQL Migration Safety Invariants:**
   - Blocks removed auth guards, hardcoded credentials, `dangerouslySetInnerHTML`/`eval`/`innerHTML`, and destructive UP SQL migrations (`DROP TABLE`/`DROP COLUMN`/`TRUNCATE`)
   - Warns on `ADD COLUMN NOT NULL` without `DEFAULT`, `CREATE INDEX` without `CONCURRENTLY`, `@ts-ignore`, `mailto:`, and oversized PR diffs
5. **Portable Escape Hatch:** `--emit-playwright` exports a standard, zero-lock-in `@playwright/test` `.spec.ts` file.

## Local Development

```bash
npm install
make check   # eslint --max-warnings 0, tsc --noEmit, vitest, build, and 5-bug live adversarial harness
```
