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

/**
 * Posts or updates a single sticky ProofGate PR comment on GitHub
 * (never spams duplicate comments on subsequent commits to the same PR).
 */
export async function upsertGitHubPrComment(
  opts: PostPrCommentOptions
): Promise<PostPrCommentResult> {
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
  const fullBody = `${STICKY_MARKER}\n${opts.markdownBody}${footer}`;

  // 1. Find existing sticky comment on the PR
  const listUrl = `${apiBase}/repos/${opts.repository}/issues/${opts.prNumber}/comments?per_page=100`;
  const listRes = await fetch(listUrl, { method: "GET", headers });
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
