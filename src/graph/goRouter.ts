import type { DiscoveredApiRoute } from "../types.js";

export interface GoRouteScopeResult {
  routes: DiscoveredApiRoute[];
  fileUsesAuthMiddleware: boolean;
}

const AUTH_MIDDLEWARE_RE =
  /\b(authMiddleware|requireAuth|Authenticate|CheckAdminKey|RequireProxyAuth|withAuth|RequireAuth|AuthMiddleware|JWTAuth|SessionAuth)\b/i;

export function isPublicApiPath(p: string): boolean {
  return (
    p.includes("/public/") ||
    p.includes("/webhooks/") ||
    p.includes("/auth/") ||
    p === "/healthz" ||
    p === "/readyz" ||
    p === "/metrics"
  );
}

function joinRoutePaths(prefix: string, sub: string): string {
  if (!prefix) return sub.startsWith("/") ? sub : `/${sub}`;
  if (sub.startsWith("/api/") && prefix.startsWith("/api/")) return sub;
  const cleanPrefix = prefix.replace(/\/+$/, "");
  const cleanSub = sub.replace(/^\/+/, "");
  if (!cleanSub) return cleanPrefix || "/";
  return `${cleanPrefix}/${cleanSub}`;
}

/**
 * Strips Go line and block comments while preserving newlines so line numbers remain exact.
 */
function stripGoCommentsPreserveLines(source: string): string {
  let out = "";
  let i = 0;
  let inString: '"' | "`" | "'" | null = null;

  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];

    if (inString) {
      out += ch;
      if (inString !== "`" && ch === "\\" && i + 1 < source.length) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === inString) inString = null;
      i++;
      continue;
    }

    if (ch === '"' || ch === "`" || ch === "'") {
      inString = ch;
      out += ch;
      i++;
      continue;
    }

    if (ch === "/" && next === "/") {
      while (i < source.length && source[i] !== "\n") i++;
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        if (source[i] === "\n") out += "\n";
        i++;
      }
      i += 2;
      continue;
    }

    out += ch;
    i++;
  }
  return out;
}

function countBracesOutsideStrings(line: string): { open: number; close: number } {
  let open = 0;
  let close = 0;
  let inStr: '"' | "`" | "'" | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inStr) {
      if (inStr !== "`" && ch === "\\") {
        i++;
        continue;
      }
      if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === '"' || ch === "`" || ch === "'") {
      inStr = ch;
      continue;
    }
    if (ch === "{") open++;
    else if (ch === "}") close++;
  }
  return { open, close };
}

/**
 * Lexical brace-depth parser for Go chi / gin / echo routers.
 * Resolves nested `r.Route("/api/v1/portal", func(pr) { pr.Patch("/destinations/{id}", ...) })`
 * and tracks whether auth middleware (`r.Use(...)` / `r.With(...)`) is active in each scope.
 */
export function parseGoRouterSource(
  source: string,
  filePath: string
): GoRouteScopeResult {
  const cleaned = stripGoCommentsPreserveLines(source);
  const lines = cleaned.split("\n");

  interface Scope {
    prefix: string;
    hasAuth: boolean;
    depth: number;
  }

  let braceDepth = 0;
  const scopeStack: Scope[] = [{ prefix: "", hasAuth: false, depth: 0 }];
  const routes: DiscoveredApiRoute[] = [];
  let fileUsesAuthMiddleware = false;

  const currentScope = () => scopeStack[scopeStack.length - 1];

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const lineNo = idx + 1;

    // 1. Check .Use(...) middleware in current scope
    const useMatch = line.match(/\.Use\(([^)]+)\)/);
    if (useMatch && AUTH_MIDDLEWARE_RE.test(useMatch[1])) {
      currentScope().hasAuth = true;
      fileUsesAuthMiddleware = true;
    }

    // 2. Check .Route("/prefix", func(...) { or .Group(func(...) {
    const routeBlock = line.match(/\.Route\(\s*"([^"]+)"\s*,/);
    const groupBlock = !routeBlock ? line.match(/\.Group\(\s*func\s*\(/) : null;

    // 3. Check route registrations: .Get("/path", ...) or .With(auth).Post("/path", ...)
    const withAuth = /\.With\([^)]*(?:auth|require|checkAdmin|jwt|session)[^)]*\)/i.test(line);
    if (withAuth) fileUsesAuthMiddleware = true;

    const methodRe = /\.\s*(Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE)\(\s*"([^"]+)"/g;
    let m: RegExpExecArray | null;
    while ((m = methodRe.exec(line)) !== null) {
      const method = m[1].toUpperCase();
      const rawPath = m[2];
      const fullPath = joinRoutePaths(currentScope().prefix, rawPath);
      if (fullPath.startsWith("/api/") || currentScope().prefix.startsWith("/api/")) {
        const authActive = currentScope().hasAuth || withAuth;
        routes.push({
          method,
          path: fullPath,
          file: filePath,
          line: lineNo,
          likelyProtected: !isPublicApiPath(fullPath),
          authMiddlewareInScope: authActive,
          framework: "go-chi",
        });
      }
    }

    // Update brace depth and push/pop scopes
    const { open, close } = countBracesOutsideStrings(line);
    const prevDepth = braceDepth;
    braceDepth += open - close;

    if (routeBlock && open > 0) {
      const parent = currentScope();
      scopeStack.push({
        prefix: joinRoutePaths(parent.prefix, routeBlock[1]),
        hasAuth: parent.hasAuth,
        depth: prevDepth + open,
      });
    } else if (groupBlock && open > 0) {
      const parent = currentScope();
      scopeStack.push({
        prefix: parent.prefix,
        hasAuth: parent.hasAuth,
        depth: prevDepth + open,
      });
    }

    while (scopeStack.length > 1 && braceDepth < scopeStack[scopeStack.length - 1].depth) {
      scopeStack.pop();
    }
  }

  return { routes, fileUsesAuthMiddleware };
}
