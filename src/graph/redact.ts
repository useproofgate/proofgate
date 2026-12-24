/**
 * Centralized secret detection and redaction utilities.
 * Ensures detected credentials NEVER leak into Proof Packets, agent-json,
 * GitHub PR comments, or unauthenticated public Proof Receipts.
 */

export const SECRET_PATTERNS: RegExp[] = [
  /\b(sk_live_[A-Za-z0-9]{12,})\b/g,
  /\b(sk_test_[A-Za-z0-9]{12,})\b/g,
  /\b(rk_live_[A-Za-z0-9]{12,})\b/g,
  /\b(rk_test_[A-Za-z0-9]{12,})\b/g,
  /\b(whsec_[A-Za-z0-9]{12,})\b/g,
  /\b(re_[A-Za-z0-9_]{16,})\b/g,
  /\b(AKIA[0-9A-Z]{16})\b/g,
  /\b(ghp_[A-Za-z0-9]{20,})\b/g,
  /\b(gho_[A-Za-z0-9]{20,})\b/g,
  /\b(ghs_[A-Za-z0-9]{20,})\b/g,
  /\b(github_pat_[A-Za-z0-9_]{22,})\b/g,
  /\b(xox[baprs]-[A-Za-z0-9-]{12,})\b/g,
  /\b(sk-ant-[A-Za-z0-9_-]{16,})\b/g,
  /\b(sk-proj-[A-Za-z0-9_-]{16,})\b/g,
  /\b(pg_tok_[A-Za-z0-9]{16,})\b/g,
  /(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]{0,120})/g,
];

export const SECRET_RE =
  /\b(sk_live_[A-Za-z0-9]{12,}|sk_test_[A-Za-z0-9]{12,}|rk_live_[A-Za-z0-9]{12,}|rk_test_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{12,}|re_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[A-Za-z0-9-]{12,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|pg_tok_[A-Za-z0-9]{16,})\b/;

const DB_URL_CRED_RE = /\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/([^:\s/@]+):([^@\s/]+)@/gi;

export function containsSecret(text: string): boolean {
  return SECRET_RE.test(text) || /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/.test(text);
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
      const prefixMatch = match.match(/^(?:[a-z]+_[a-z]+_|[a-z]+-[a-z]+-|[a-z]+_|[A-Z]{4})/);
      const prefix = prefixMatch ? prefixMatch[0] : match.slice(0, 4);
      return `${prefix}[REDACTED]`;
    });
  }
  return out;
}
