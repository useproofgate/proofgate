# ProofGate (`@proofgate/cli`)

Deterministic **Pre-Push Verification Gate, MCP Self-Healing Loop & GitHub Action** for AI-written code.

ProofGate catches reward-hacked tests, surviving changed-line mutants, destructive/locking Postgres migrations, hallucinated packages, broken user flows, and unauthenticated API leaks **before** code hits `main` or production.

## 60-Second Setup

```bash
# 1. Auto-detect stack/routes and wire .githooks/pre-push (without displacing existing hooks)
npx @proofgate/cli init --hook

# 2. Register ProofGate MCP in Claude Code, Codex, or Cursor (agent self-healing loop)
claude mcp add proofgate -- npx @proofgate/cli mcp

# 3. Run locally against your dev server (+ optional mutation gate & disposable Postgres dry-run)
npx @proofgate/cli check \
  --url http://127.0.0.1:5173 \
  --head WORKTREE \
  --mutate \
  --pg-url "$PROOFGATE_DRY_RUN_DB_URL"
```

### GitHub Actions

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - name: Run ProofGate Verification
    uses: jordanlumley/proofgate@v0.3
    with:
      url: ${{ vars.PROOFGATE_PREVIEW_URL || 'http://127.0.0.1:5173' }}
      cloud-url: https://app.useproofgate.dev
      proofgate-token: ${{ secrets.PROOFGATE_TOKEN }}
      github-token: ${{ secrets.GITHUB_TOKEN }}
      mutate: "true"
```

## What ProofGate Verifies (100% Deterministic, Zero LLM Flakiness)

1. **AST Anti-Cheat & Changed-Line Mutation Gate (`--mutate`):** Uses the TypeScript Compiler API to block `.skip`/`.only`, tautological `expect(true).toBe(true)`, weakened matchers, mocked changed modules, no-op click handlers, and silent `catch {}` blocks. `--mutate` flips changed-line operators and asserts your real test suite kills every mutant (failing closed on runner timeouts/errors).
2. **Base-SHA Policy Tamper Guard & Secret Redaction:** Anchors `proofgate.json` and `.proofgate/invariants.json` to `git show <baseRef>` so an agent cannot weaken gates or corrupt JSON in the same PR. Redacts detected API keys before writing local artifacts or Proof Receipts.
3. **Live Supply-Chain / Slopsquatting Check:** Verifies newly added npm, PyPI, and Go dependencies against live registries—blocking HTTP 404 hallucinated packages and warning on freshly created packages or `postinstall` hooks.
4. **Multi-Line SQL Parser & Disposable Postgres Dry-Run (`--pg-url`):** Creates an isolated `proofgate_dryrun_*` schema (never touches `public`), seeds rows into base tables, enforces `lock_timeout = '2s'`, catches `CREATE INDEX CONCURRENTLY` inside a transaction, and checks rolling-deploy backward compatibility.
5. **Live Browser Proof, Living Money Paths & 3-Layer API Boundary Proofs:** Desktop `1440×900` + Mobile `390×844` visual diffing, Network Storm detection, declarative `proofgate record` user journeys, unauthenticated `401/403` probes, 500-panic fuzzing, cross-tenant IDOR verification, and post-deploy `proofgate smoke` canaries.
6. **Portable Escape Hatch:** `--emit-playwright` exports a standard `@playwright/test` `.spec.ts` file.

## Local Development

```bash
npm install
make check   # eslint --max-warnings 0, tsc --noEmit, vitest, build, and live adversarial harness
```
