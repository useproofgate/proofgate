# ProofGate

Deterministic **PR Proof-of-Work CLI** for AI-generated code.

Before a human spends 20 minutes reviewing a 1,500-line AI PR, `proofgate check` inspects the git diff, verifies changed protected API routes reject unauthenticated traffic (`401/403`), drives every affected UI route in real headless Chromium across Desktop (`1440×900`) and Mobile (`390×844`), and outputs:

1. **`PROOF_PACKET.md`** — concise pass/warn/block summary ready for a GitHub PR comment
2. **`proof-packet.html`** — self-contained visual proof packet with embedded Desktop, Mobile, and Modal screenshots
3. **`proof-packet.json`** — machine-readable evidence
4. **Optional `.spec.ts`** (`--emit-playwright`) — zero-lock-in `@playwright/test` regression suite

## Quick Start

```bash
npm install
npm run build

# Verify a git commit range or branch against a running local or preview app
node dist/cli.js check \
  --repo /path/to/repo \
  --base main \
  --head HEAD \
  --url http://127.0.0.1:4400 \
  --login-email you@example.com \
  --out ./proofgate-report \
  --emit-playwright ./e2e/proofgate-generated.spec.ts
```

To verify uncommitted local edits before committing:

```bash
node dist/cli.js check --repo . --base HEAD --head WORKTREE --url http://127.0.0.1:3000
```

Exit codes:
- `0` — `PASS` or `WARN`
- `1` — `BLOCK` (static security/auth blocker, unauthenticated API auth failure, or live browser error/overflow/HTTP ≥400)
- `2` — CLI/configuration error

## Optional `proofgate.json`

Place `proofgate.json` in your repo root (or pass `--config`):

```json
{
  "routes": ["/", "/datasets", "/customers", "/settings"],
  "login": {
    "url": "/",
    "email": "dev@example.com"
  },
  "unauthenticatedProbes": [
    { "method": "GET", "path": "/api/v1/datasets", "expectStatus": 401 }
  ],
  "allowHttpErrors": [
    { "status": 401, "pathContains": "/api/v1/me" }
  ],
  "maxPrLines": 800
}
```

## Development

```bash
npm run typecheck
npm test
npm run build
```
