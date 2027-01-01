/**
 * Centralized secret detection and redaction utilities.
 * Ensures detected credentials NEVER leak into Proof Packets, agent-json,
 * GitHub PR comments, or unauthenticated public Proof Receipts.
 */

export const SECRET_PATTERNS: RegExp[] = [
  /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g,
  /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[^\n]*(?:\n[A-Za-z0-9+/= \t]{16,})*/g,
  /\bBearer\s+(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{8,}/gi,
  /\b(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b/g,
  /\b(sk_live_[A-Za-z0-9]{12,})\b/g,
  /\b(sk_test_[A-Za-z0-9]{12,})\b/g,
  /\b(rk_live_[A-Za-z0-9]{12,})\b/g,
  /\b(rk_test_[A-Za-z0-9]{12,})\b/g,
  /\b(whsec_[A-Za-z0-9]{12,})\b/g,
  /\b(re_[A-Za-z0-9_]{16,})\b/g,
  /\b(AKIA[0-9A-Z]{16})\b/g,
  /\b(ASIA[0-9A-Z]{16})\b/g,
  /\b(AIza[0-9A-Za-z_-]{35})\b/g,
  /\b(ghp_[A-Za-z0-9]{20,})\b/g,
  /\b(gho_[A-Za-z0-9]{20,})\b/g,
  /\b(ghs_[A-Za-z0-9]{20,})\b/g,
  /\b(github_pat_[A-Za-z0-9_]{22,})\b/g,
  /\b(xox[baprs]-[A-Za-z0-9-]{12,})\b/g,
  /\b(sk-ant-[A-Za-z0-9_-]{16,})\b/g,
  /\b(sk-proj-[A-Za-z0-9_-]{16,})\b/g,
  /\b(pg_tok_[A-Za-z0-9]{16,})\b/g,
  /\b(npm_[A-Za-z0-9]{20,})\b/g,
  /\b(pypi-[A-Za-z0-9_-]{20,})\b/g,
  /\b(sbp_[A-Za-z0-9]{20,})\b/g,
  /\b(dp\.st\.[A-Za-z0-9._-]{16,})\b/g,
];

export const SECRET_RE =
  /\b(sk_live_[A-Za-z0-9]{12,}|sk_test_[A-Za-z0-9]{12,}|rk_live_[A-Za-z0-9]{12,}|rk_test_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{12,}|re_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[A-Za-z0-9-]{12,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|pg_tok_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|sbp_[A-Za-z0-9]{20,}|dp\.st\.[A-Za-z0-9._-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/;

const DB_URL_CRED_RE = /\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/([^:\s/@]+):([^@\s/]+)@/gi;

export function containsSecret(text: string): boolean {
  return SECRET_RE.test(text) || /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/.test(text);
}

/**
 * Replaces any matched secret token in a code snippet with a safe prefix + [REDACTED]
 * so reviewers can identify the kind of leak without exposing live credentials.
 */
export function redactSecrets(text: string): string {
  if (!text) return text;
  let out = text.replace(DB_URL_CRED_RE, "$1://$2:[REDACTED]@");
  for (const pattern of SECRET_PATTERNS) {
    const re = new RegExp(pattern.source, pattern.flags);
    out = out.replace(re, (match) => {
      if (match.startsWith("-----BEGIN")) {
        return "[REDACTED PRIVATE KEY]";
      }
      if (/^Bearer\s+/i.test(match)) {
        return "Bearer [REDACTED]";
      }
      if (match.startsWith("eyJ")) {
        return "eyJ[REDACTED]";
      }
      if (match.startsWith("dp.st.")) {
        return "dp.st.[REDACTED]";
      }
      const prefixMatch = match.match(/^(?:[a-z]+_[a-z]+_|[a-z]+-[a-z]+-|[a-z]+_|[a-z]+-|[A-Z]{4}|AIza)/);
      const prefix = prefixMatch ? prefixMatch[0] : match.slice(0, 4);
      return `${prefix}[REDACTED]`;
    });
  }
  return out;
}
