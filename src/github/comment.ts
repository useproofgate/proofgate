export const STICKY_MARKER = "<!-- proofgate-pr-comment -->";

export interface PostPrCommentOptions {
  /** Format: "owner/repo" */
  repository: string;
  prNumber: number;
  token: string;
  markdownBody: string;
  /** Override for GitHub Enterprise or local unit tests (default: https://api.github.com) */
  apiBaseUrl?: string;
  /** Optional link to the uploaded GitHub Actions artifact or hosted Proof Packet */
  artifactUrl?: string;
}

export interface PostPrCommentResult {
  action: "created" | "updated";
  commentId: number;
  htmlUrl: string;
}

interface GitHubIssueComment {
  id: number;
  body?: string;
  html_url?: string;
}

const GITHUB_REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const MAX_COMMENT_BYTES = 60_000;
const REQUEST_TIMEOUT_MS = 15_000;

/**
 * Posts or updates a single sticky ProofGate PR comment on GitHub
 * (never spams duplicate comments on subsequent commits to the same PR).
 */
export async function upsertGitHubPrComment(
  opts: PostPrCommentOptions
): Promise<PostPrCommentResult> {
  if (!GITHUB_REPO_RE.test(opts.repository) || opts.repository.includes("..")) {
    throw new Error(`Invalid GitHub repository "${opts.repository}" (expected "owner/repo")`);
  }
  if (!Number.isInteger(opts.prNumber) || opts.prNumber <= 0) {
    throw new Error(`Invalid GitHub PR number: ${opts.prNumber}`);
  }
  const apiBase = (opts.apiBaseUrl || "https://api.github.com").replace(/\/+$/, "");
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${opts.token}`,
    "User-Agent": "proofgate-cli",
    "X-GitHub-Api-Version": "2022-11-28",
    "Content-Type": "application/json",
  };

  const footer = opts.artifactUrl
    ? `\n\n📦 **[Download Visual Proof Packet & Traces](${opts.artifactUrl})**`
    : "";
  let fullBody = `${STICKY_MARKER}\n${opts.markdownBody}${footer}`;
  if (Buffer.byteLength(fullBody, "utf8") > MAX_COMMENT_BYTES) {
    const notice = "\n\n_(Report truncated to fit GitHub comment size limit. Download the Proof Packet artifact for full details.)_";
    const reservedBytes = Buffer.byteLength(`${STICKY_MARKER}\n${notice}${footer}`, "utf8");
    const allowedBytes = Math.max(0, MAX_COMMENT_BYTES - reservedBytes);
    let truncated = opts.markdownBody;
    while (Buffer.byteLength(truncated, "utf8") > allowedBytes && truncated.length > 0) {
      const nextLen = Math.min(truncated.length - 1, Math.floor(truncated.length * 0.9));
      truncated = truncated.slice(0, nextLen);
    }
    fullBody = `${STICKY_MARKER}\n${truncated}${notice}${footer}`;
  }

  // 1. Find existing sticky comment on the PR
  const listUrl = `${apiBase}/repos/${opts.repository}/issues/${opts.prNumber}/comments?per_page=100`;
  const listRes = await fetch(listUrl, {
    method: "GET",
    headers,
    redirect: "manual",
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (!listRes.ok) {
    throw new Error(`GitHub list comments failed (${listRes.status}): ${(await listRes.text()).slice(0, 200)}`);
  }
  const comments = (await listRes.json()) as GitHubIssueComment[];
  const existing = comments.find((c) => typeof c.body === "string" && c.body.includes(STICKY_MARKER));

  if (existing) {
    const patchUrl = `${apiBase}/repos/${opts.repository}/issues/comments/${existing.id}`;
    const patchRes = await fetch(patchUrl, {
      method: "PATCH",
      headers,
      body: JSON.stringify({ body: fullBody }),
      redirect: "manual",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!patchRes.ok) {
      throw new Error(`GitHub update comment failed (${patchRes.status}): ${(await patchRes.text()).slice(0, 200)}`);
    }
    const updated = (await patchRes.json()) as GitHubIssueComment;
    return {
      action: "updated",
      commentId: updated.id,
      htmlUrl: updated.html_url || "",
    };
  }

  // 2. Create new sticky comment
  const createUrl = `${apiBase}/repos/${opts.repository}/issues/${opts.prNumber}/comments`;
  const createRes = await fetch(createUrl, {
    method: "POST",
    headers,
    body: JSON.stringify({ body: fullBody }),
    redirect: "manual",
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (!createRes.ok) {
    throw new Error(`GitHub create comment failed (${createRes.status}): ${(await createRes.text()).slice(0, 200)}`);
  }
  const created = (await createRes.json()) as GitHubIssueComment;
  return {
    action: "created",
    commentId: created.id,
    htmlUrl: created.html_url || "",
  };
}
