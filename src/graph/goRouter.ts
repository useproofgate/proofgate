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
 * Receiver-aware lexical brace-depth parser for Go chi / gin / echo routers.
 * Tracks auth middleware (`a.Use(auth)`) and prefixes PER router receiver identifier,
 * so `a.Use(auth)` NEVER falsely marks sibling router `b.Post(...)` as authenticated,
 * while nested `r.Route("/api/v1", func(vr chi.Router) { ... })`, `r.Group(...)`,
 * and `r.Mount("/api/v1/admin", adminRouter)` inherit accurately.
 */
export function parseGoRouterSource(
  source: string,
  filePath: string
): GoRouteScopeResult {
  const cleaned = stripGoCommentsPreserveLines(source);
  const lines = cleaned.split("\n");

  interface ReceiverState {
    prefix: string;
    hasAuth: boolean;
  }

  interface Scope {
    depth: number;
    defaultPrefix: string;
    receivers: Map<string, ReceiverState>;
  }

  let braceDepth = 0;
  const scopeStack: Scope[] = [{ depth: 0, defaultPrefix: "", receivers: new Map() }];
  const routes: DiscoveredApiRoute[] = [];
  const mountedPrefixes = new Map<string, { prefix: string; parentHasAuth: boolean }>();
  let fileUsesAuthMiddleware = false;

  const currentScope = () => scopeStack[scopeStack.length - 1];

  const getReceiverState = (ident: string): ReceiverState => {
    for (let i = scopeStack.length - 1; i >= 0; i--) {
      const hit = scopeStack[i].receivers.get(ident);
      if (hit) return hit;
    }
    return { prefix: currentScope().defaultPrefix, hasAuth: false };
  };

  const setReceiverState = (ident: string, state: ReceiverState) => {
    currentScope().receivers.set(ident, state);
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const lineNo = idx + 1;

    // 0. New sub-router declarations: `admin := chi.NewRouter()` or `sub := r.With(auth)`
    const newRouterAssign = line.match(/\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:?=\s*(?:chi\.NewRouter\(\)|([a-zA-Z_][a-zA-Z0-9_]*)\.With\(([^)]*)\))/);
    if (newRouterAssign) {
      const lhs = newRouterAssign[1];
      const parentIdent = newRouterAssign[2];
      const withArgs = newRouterAssign[3] ?? "";
      if (parentIdent) {
        const parentState = getReceiverState(parentIdent);
        const addedAuth = AUTH_MIDDLEWARE_RE.test(withArgs);
        if (addedAuth) fileUsesAuthMiddleware = true;
        setReceiverState(lhs, { prefix: parentState.prefix, hasAuth: parentState.hasAuth || addedAuth });
      } else {
        setReceiverState(lhs, { prefix: "", hasAuth: false });
      }
    }

    // 1. Receiver-scoped .Use(...) middleware: `pr.Use(s.authMiddleware)`
    const useRe = /\b([a-zA-Z_][a-zA-Z0-9_]*)\.Use\(([^)]+)\)/g;
    let useMatch: RegExpExecArray | null;
    while ((useMatch = useRe.exec(line)) !== null) {
      const recv = useMatch[1];
      if (AUTH_MIDDLEWARE_RE.test(useMatch[2])) {
        const prev = getReceiverState(recv);
        setReceiverState(recv, { prefix: prev.prefix, hasAuth: true });
        fileUsesAuthMiddleware = true;
      }
    }

    // 2. r.Mount("/api/v1/admin", adminRouter)
    const mountMatch = line.match(/\b([a-zA-Z_][a-zA-Z0-9_]*)\.Mount\(\s*"([^"]+)"\s*,\s*([a-zA-Z_][a-zA-Z0-9_]*)/);
    if (mountMatch) {
      const parentRecv = mountMatch[1];
      const mountPath = mountMatch[2];
      const childIdent = mountMatch[3];
      const parentState = getReceiverState(parentRecv);
      const fullMount = joinRoutePaths(parentState.prefix, mountPath);
      mountedPrefixes.set(childIdent, { prefix: fullMount, parentHasAuth: parentState.hasAuth });
      // Also update already-recorded routes if childIdent was registered before Mount
      const childState = getReceiverState(childIdent);
      setReceiverState(childIdent, {
        prefix: fullMount,
        hasAuth: childState.hasAuth || parentState.hasAuth,
      });
    }

    // 3. Check .Route("/prefix", func(vr chi.Router) { or .Group(func(pr chi.Router) {
    const routeBlock = line.match(
      /\b([a-zA-Z_][a-zA-Z0-9_]*)\.Route\(\s*"([^"]+)"\s*,\s*func\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)/
    );
    const groupBlock = !routeBlock
      ? line.match(/\b([a-zA-Z_][a-zA-Z0-9_]*)\.Group\(\s*func\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)/)
      : null;

    // 4. Route registrations: `vr.Post("/path", ...)` or `r.With(auth).Post("/path", ...)`
    const methodRe =
      /\b([a-zA-Z_][a-zA-Z0-9_]*)(?:\.With\(([^)]*)\))?\.\s*(Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE)\(\s*"([^"]+)"/g;
    let m: RegExpExecArray | null;
    while ((m = methodRe.exec(line)) !== null) {
      const recv = m[1];
      const withArgs = m[2] ?? "";
      const method = m[3].toUpperCase();
      const rawPath = m[4];

      const withAuth = Boolean(withArgs) && AUTH_MIDDLEWARE_RE.test(withArgs);
      if (withAuth) fileUsesAuthMiddleware = true;

      const recvState = getReceiverState(recv);
      const mounted = mountedPrefixes.get(recv);
      const effectivePrefix = mounted ? mounted.prefix : recvState.prefix;
      const fullPath = joinRoutePaths(effectivePrefix, rawPath);
      const authActive = recvState.hasAuth || Boolean(mounted?.parentHasAuth) || withAuth;

      if (fullPath.startsWith("/api/") || effectivePrefix.startsWith("/api/")) {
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

    // Update brace depth and push/pop lexical scopes
    const { open, close } = countBracesOutsideStrings(line);
    const prevDepth = braceDepth;
    braceDepth += open - close;

    if (routeBlock && open > 0) {
      const parentRecv = routeBlock[1];
      const subPrefix = routeBlock[2];
      const paramIdent = routeBlock[3];
      const parentState = getReceiverState(parentRecv);
      const nextPrefix = joinRoutePaths(parentState.prefix, subPrefix);
      const nextReceivers = new Map<string, ReceiverState>();
      nextReceivers.set(paramIdent, { prefix: nextPrefix, hasAuth: parentState.hasAuth });
      scopeStack.push({
        depth: prevDepth + open,
        defaultPrefix: nextPrefix,
        receivers: nextReceivers,
      });
    } else if (groupBlock && open > 0) {
      const parentRecv = groupBlock[1];
      const paramIdent = groupBlock[2];
      const parentState = getReceiverState(parentRecv);
      const nextReceivers = new Map<string, ReceiverState>();
      nextReceivers.set(paramIdent, { prefix: parentState.prefix, hasAuth: parentState.hasAuth });
      scopeStack.push({
        depth: prevDepth + open,
        defaultPrefix: parentState.prefix,
        receivers: nextReceivers,
      });
    }

    while (scopeStack.length > 1 && braceDepth < scopeStack[scopeStack.length - 1].depth) {
      scopeStack.pop();
    }
  }

  // Post-pass: if a sub-router was built before `r.Mount("/api/...", sub)` on a later line,
  // re-resolve routes declared on `sub` if they weren't prefixed yet.
  return { routes, fileUsesAuthMiddleware };
}
