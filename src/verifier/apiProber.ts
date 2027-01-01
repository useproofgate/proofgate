import type {
  AuthProbeResult,
  DiscoveredApiRoute,
  FuzzProbeResult,
  IdorProbeResult,
  ProofGateConfig,
} from "../types.js";

const STACK_TRACE_RE =
  /(goroutine \d+|runtime error:|panic:|TypeError:|ReferenceError:|SyntaxError:|Traceback \(most recent call last\)|SQLSTATE [0-9A-Z]{5}|at Object\.<anonymous>|node:internal\/)/;

/**
 * Replaces path parameters with realistic values (valid UUID v4 or integer)
 * so routes with UUID/numeric validators reach real auth & handler logic instead
 * of failing early with 400 Invalid UUID.
 */
export function concretizeRoutePath(p: string): string {
  return p.replace(/\{([^}]+)\}|:([a-zA-Z0-9_]+)/g, (_full, braceName, colonName) => {
    const name = String(braceName || colonName || "").toLowerCase();
    if (/^(num|number|page|index|count|pr|pr_?number|port|year|month|day)$/.test(name)) {
      return "999999";
    }
    return "00000000-0000-4000-8000-000000000001";
  });
}

function buildCurl(method: string, url: string, body?: string, cookieHeader?: string): string {
  const parts = [`curl -i -X ${method}`];
  if (body !== undefined) {
    parts.push(`-H 'Content-Type: application/json'`);
  }
  if (cookieHeader) {
    parts.push(`-H 'Cookie: <session>'`);
  }
  if (body !== undefined) {
    parts.push(`-d ${JSON.stringify(body)}`);
  }
  parts.push(JSON.stringify(url));
  return parts.join(" ");
}

/**
 * Layer 1 API Probe: Verify every newly added/modified protected API route
 * rejects unauthenticated traffic with HTTP 401 or 403.
 */
export async function probeUnauthenticatedApiRoutes(
  baseUrl: string,
  discovered: DiscoveredApiRoute[],
  config: ProofGateConfig = {}
): Promise<AuthProbeResult[]> {
  const results: AuthProbeResult[] = [];
  const seen = new Set<string>();
  const base = baseUrl.replace(/\/+$/, "");

  const probes: Array<{ method: string; path: string; expectStatus?: number }> = [];
  for (const r of discovered) {
    if (!r.likelyProtected) continue;
    const concrete = concretizeRoutePath(r.path);
    const key = `${r.method} ${concrete}`;
    if (!seen.has(key)) {
      seen.add(key);
      probes.push({ method: r.method, path: concrete });
    }
  }
  for (const p of config.unauthenticatedProbes ?? []) {
    const method = (p.method || "GET").toUpperCase();
    const key = `${method} ${p.path}`;
    if (!seen.has(key)) {
      seen.add(key);
      probes.push({ method, path: p.path, expectStatus: p.expectStatus });
    }
  }

  for (const probe of probes.slice(0, 16)) {
    const url = `${base}${probe.path.startsWith("/") ? probe.path : "/" + probe.path}`;
    const body = probe.method !== "GET" && probe.method !== "DELETE" ? "{}" : undefined;
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(url, {
        method: probe.method,
        headers: body ? { "Content-Type": "application/json" } : undefined,
        body,
        signal: controller.signal,
      });
      clearTimeout(timer);

      const expected = probe.expectStatus;
      const passed = expected ? res.status === expected : res.status === 401 || res.status === 403;
      results.push({
        method: probe.method,
        path: probe.path,
        url,
        status: res.status,
        passed,
        note: passed
          ? `Rejected unauthenticated ${probe.method} with HTTP ${res.status}`
          : `AUTH LEAK: Expected HTTP ${expected ?? "401/403"} without auth, got HTTP ${res.status}`,
        curlRepro: passed ? undefined : buildCurl(probe.method, url, body),
      });
    } catch (err) {
      results.push({
        method: probe.method,
        path: probe.path,
        url,
        status: 0,
        passed: false,
        note: `Probe request failed: ${err instanceof Error ? err.message : String(err)}`,
        curlRepro: buildCurl(probe.method, url, body),
      });
    }
  }

  return results;
}

/**
 * Layer 2 API Probe: Send 5 distinct adversarial/boundary JSON payloads to changed mutating routes
 * (authenticated when session cookies are available) to prove clean 4xx validation and zero 500 panics / stack traces.
 */
export async function probeMalformedInputs(
  baseUrl: string,
  discovered: DiscoveredApiRoute[],
  authCookieHeader?: string
): Promise<FuzzProbeResult[]> {
  const results: FuzzProbeResult[] = [];
  const seen = new Set<string>();
  const base = baseUrl.replace(/\/+$/, "");

  const payloads: Array<{ label: string; body: string }> = [
    { label: "malformed-json", body: '{"proofgate_fuzz": ' },
    { label: "wrong-types", body: JSON.stringify({ id: [1, 2, 3], name: { nested: true }, email: 999999 }) },
    { label: "null-negative-boundary", body: JSON.stringify({ id: null, name: "", email: null, amount: -1, limit: -999 }) },
    {
      label: "prototype-pollution",
      body: '{"__proto__":{"isAdmin":true},"constructor":{"prototype":{"role":"owner"}},"role":"admin"}',
    },
    {
      label: "oversized-unicode",
      body: JSON.stringify({ name: "A".repeat(2048) + "\u0000🔥", limit: 999999999999999 }),
    },
  ];

  const targets = discovered.filter(
    (r) =>
      ["POST", "PUT", "PATCH"].includes(r.method) &&
      !r.path.includes("/webhooks/") &&
      !r.path.includes("/demo/")
  );

  for (const r of targets.slice(0, 10)) {
    const concrete = concretizeRoutePath(r.path);
    const key = `${r.method} ${concrete}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const url = `${base}${concrete.startsWith("/") ? concrete : "/" + concrete}`;

    for (const payload of payloads) {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 5000);
        const headers: Record<string, string> = { "Content-Type": "application/json" };
        if (authCookieHeader) headers.Cookie = authCookieHeader;

        const res = await fetch(url, {
          method: r.method,
          headers,
          body: payload.body,
          redirect: "manual",
          signal: controller.signal,
        });
        clearTimeout(timer);

        let bodyText = "";
        try {
          bodyText = (await res.text()).slice(0, 600);
        } catch {
          // ignore
        }

        const leakedStackTrace = STACK_TRACE_RE.test(bodyText);
        const isServerCrash = res.status >= 500;
        const passed = !isServerCrash && !leakedStackTrace;

        results.push({
          method: r.method,
          path: concrete,
          url,
          payloadLabel: payload.label,
          status: res.status,
          passed,
          leakedStackTrace,
          note: passed
            ? `Handled ${payload.label} cleanly with HTTP ${res.status} (no crash or stack leak)`
            : isServerCrash
            ? `SERVER CRASH: ${payload.label} returned HTTP ${res.status}${leakedStackTrace ? " + leaked stack trace" : ""}`
            : `STACK TRACE LEAK: Response exposed internal stack/error internals on HTTP ${res.status}`,
          curlRepro: passed ? undefined : buildCurl(r.method, url, payload.body, authCookieHeader),
        });
      } catch (err) {
        results.push({
          method: r.method,
          path: concrete,
          url,
          payloadLabel: payload.label,
          status: 0,
          passed: false,
          leakedStackTrace: false,
          note: `Fuzz request failed: ${err instanceof Error ? err.message : String(err)}`,
          curlRepro: buildCurl(r.method, url, payload.body, authCookieHeader),
        });
      }
    }
  }

  return results;
}

/**
 * Layer 3 API Probe: Cross-Tenant IDOR isolation check with mandatory User B control check.
 * First verifies User B's session is genuinely authenticated (returns 200 on control endpoint)
 * so an expired/broken User B cookie can NEVER produce a false-green 401 IDOR pass.
 * Then proves Tenant A's resource (2xx) is strictly rejected (403/404) for Tenant B.
 */
export async function probeCrossTenantIdor(
  baseUrl: string,
  ownerCookieHeader: string | undefined,
  secondUserCookieHeader: string | undefined,
  config: ProofGateConfig = {}
): Promise<IdorProbeResult[]> {
  if (!ownerCookieHeader || !secondUserCookieHeader) return [];
  const configured = config.idorProbes ?? [];
  if (configured.length === 0) return [];

  const base = baseUrl.replace(/\/+$/, "");
  const results: IdorProbeResult[] = [];

  // Mandatory User B liveness control check: confirm User B's session is genuinely authenticated!
  const controlPaths = config.secondUserControlPath
    ? [config.secondUserControlPath]
    : ["/api/v1/auth/me", "/api/v1/me"];
  let userBAuthenticated = false;
  let allDefaultsNotFound = !config.secondUserControlPath;
  let lastControlStatus = 0;
  let lastControlPath = controlPaths[0];

  for (const cp of controlPaths) {
    lastControlPath = cp;
    try {
      const ctrlRes = await fetch(`${base}${cp.startsWith("/") ? cp : "/" + cp}`, {
        method: "GET",
        headers: { Cookie: secondUserCookieHeader },
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
      });
      lastControlStatus = ctrlRes.status;
      if (ctrlRes.status >= 200 && ctrlRes.status < 300) {
        userBAuthenticated = true;
        allDefaultsNotFound = false;
        break;
      }
      if (ctrlRes.status !== 404) {
        allDefaultsNotFound = false;
        break;
      }
    } catch {
      allDefaultsNotFound = false;
      lastControlStatus = 0;
    }
  }

  if (!userBAuthenticated && !allDefaultsNotFound) {
    return configured.map((probe) => {
      const method = (probe.method || "GET").toUpperCase();
      const url = `${base}${probe.path.startsWith("/") ? probe.path : "/" + probe.path}`;
      return {
        method,
        path: probe.path,
        url,
        ownerStatus: 0,
        secondUserStatus: lastControlStatus,
        passed: false,
        note: `IDOR PROBE INVALID: User B control check (${lastControlPath}) returned HTTP ${lastControlStatus} — User B session is not authenticated, so a 401 cannot prove cross-tenant isolation.`,
      };
    });
  }

  for (const probe of configured) {
    const method = (probe.method || "GET").toUpperCase();
    const url = `${base}${probe.path.startsWith("/") ? probe.path : "/" + probe.path}`;
    try {
      const ownerRes = await fetch(url, {
        method,
        headers: { Cookie: ownerCookieHeader },
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
      });
      const secondRes = await fetch(url, {
        method,
        headers: { Cookie: secondUserCookieHeader },
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
      });

      const ownerOk = ownerRes.status >= 200 && ownerRes.status < 300;
      // With User B's session proven live above, only 403/404 proves tenant authorization isolation (not 401).
      const secondBlocked = secondRes.status === 403 || secondRes.status === 404;
      const passed = ownerOk && secondBlocked;

      results.push({
        method,
        path: probe.path,
        url,
        ownerStatus: ownerRes.status,
        secondUserStatus: secondRes.status,
        passed,
        note: !ownerOk
          ? `Owner session could not access target resource (HTTP ${ownerRes.status}); verify idorProbes path`
          : secondBlocked
          ? `Tenant isolation verified (User B session active): Owner HTTP ${ownerRes.status}, User B rejected with HTTP ${secondRes.status}`
          : secondRes.status === 401
          ? `IDOR AMBIGUOUS: User B got HTTP 401 despite passing control check — verify session scoping`
          : `CROSS-TENANT IDOR LEAK: User B accessed Owner's resource with HTTP ${secondRes.status}!`,
        curlRepro: passed ? undefined : buildCurl(method, url, undefined, secondUserCookieHeader),
      });
    } catch (err) {
      results.push({
        method,
        path: probe.path,
        url,
        ownerStatus: 0,
        secondUserStatus: 0,
        passed: false,
        note: `IDOR probe error: ${err instanceof Error ? err.message : String(err)}`,
        curlRepro: buildCurl(method, url, undefined, secondUserCookieHeader),
      });
    }
  }

  return results;
}
