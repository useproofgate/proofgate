# ProofGate

Deterministic **PR Proof-of-Work Engine** for AI-generated code.

Before a human spends 20 minutes reviewing a large AI-authored PR, `proofgate check`:
1. **Builds an AST Semantic Change Graph** (TypeScript Compiler API + brace-scoped Go router parser) tracing edited components up their reverse import graph to exact owning UI routes, resolving nested API prefixes (`r.Route("/api/v1/portal", ...)`), and checking AST-level security invariants.
2. **Proves API Boundaries Live:**
   - Unauthenticated `401/403` enforcement on every changed protected endpoint
   - Malformed-JSON & wrong-type fuzzing proving clean `4xx` responses with zero `500` panics or leaked stack traces
   - Cross-tenant IDOR isolation (`User A` vs `User B` session cookies)
3. **Verifies Affected UI Routes in Headless Chromium** across Desktop (`1440×900`) & Mobile (`390×844`):
   - Optional **Before-vs-After pixel diffing** (`--base-url`) with interactive After / Before / Diff Mask toggles
   - **Network Storm / Infinite Polling Detector** (flags runaway `useEffect` / polling loops)
   - Console/page/network errors, overflow, tap targets, tabs, and modal layout checks
   - Automatic **replayable Playwright `.zip` trace** + exact **`curl` repro** on failures
4. **Outputs `PROOF_PACKET.md`, self-contained `proof-packet.html`, `proof-packet.json`, and optional portable `.spec.ts`.**

## Quick Start

```bash
npm install
npm run build

node dist/cli.js check \
  --repo /path/to/repo \
  --base main \
  --head HEAD \
  --url http://127.0.0.1:4400 \
  --base-url http://127.0.0.1:4401 \
  --login-email dev@example.com \
  --out ./proofgate-report \
  --emit-playwright ./e2e/proofgate-generated.spec.ts
```

Exit codes: `0` (`PASS`/`WARN`), `1` (`BLOCK`), `2` (CLI error).

## Development

```bash
npm run typecheck
npm test
npm run build
```
