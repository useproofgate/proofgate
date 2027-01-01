/**
 * Validates a git ref/revision string to prevent git argument/flag injection
 * (e.g. `--output=/tmp/pwn`, `-c ...`, whitespace, NUL, or control characters).
 */
export function assertSafeGitRef(ref: string): string {
  if (typeof ref !== "string" || ref.length === 0) {
    throw new Error("Invalid git ref: ref must be a non-empty string");
  }
  if (ref.startsWith("-")) {
    throw new Error(`Invalid git ref "${ref}": refs must not start with '-'`);
  }
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f\s]/.test(ref)) {
    throw new Error(`Invalid git ref "${ref}": refs must not contain whitespace or control characters`);
  }
  return ref;
}
