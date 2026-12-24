import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import type { DiscoveredApiRoute, InvariantFinding, RouteImpact } from "../types.js";
import { isPublicApiPath } from "./goRouter.js";
import { redactSecrets, SECRET_RE } from "./redact.js";

const IGNORE_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".next",
  "coverage",
  ".turbo",
  ".cache",
  "e2e",
  "playwright-report",
  "test-results",
]);

const TS_EXTS = [".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs"];

export function isTestFilePath(file: string): boolean {
  return (
    /(^|\/)(test|tests|__tests__|e2e)\//.test(file) ||
    /\.(test|spec)\.(ts|tsx|js|jsx|mjs)$/.test(file) ||
    /_test\.go$/.test(file)
  );
}

function toPosix(p: string): string {
  return p.split(path.sep).join("/");
}

function walkTsFiles(root: string, relDir = "", out: string[] = []): string[] {
  const absDir = relDir ? path.join(root, relDir) : root;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(absDir, { withFileTypes: true });
  } catch {
    return out;
  }

  for (const e of entries) {
    if (IGNORE_DIRS.has(e.name)) continue;
    const rel = relDir ? `${relDir}/${e.name}` : e.name;
    if (e.isDirectory()) {
      walkTsFiles(root, rel, out);
    } else if (e.isFile()) {
      const ext = path.extname(e.name);
      if (TS_EXTS.includes(ext) && !isTestFilePath(rel)) {
        out.push(rel);
      }
    }
  }
  return out;
}

/**
 * Discovers workspace package names (e.g. `@exportdock/portal` -> `portal/src/index.ts`)
 * so monorepo cross-package imports trace cleanly through the reverse import graph.
 */
function discoverWorkspaceAliases(repoPath: string): Map<string, string> {
  const aliases = new Map<string, string>();
  let topEntries: fs.Dirent[];
  try {
    topEntries = fs.readdirSync(repoPath, { withFileTypes: true });
  } catch {
    return aliases;
  }

  const candidateDirs = [".", ...topEntries.filter((e) => e.isDirectory() && !IGNORE_DIRS.has(e.name)).map((e) => e.name)];
  for (const dir of candidateDirs) {
    const pkgPath = path.join(repoPath, dir, "package.json");
    if (!fs.existsSync(pkgPath)) continue;
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
        name?: string;
        main?: string;
        module?: string;
        exports?: Record<string, unknown> | string;
      };
      if (pkg.name && dir !== ".") {
        const entryCandidates = [
          `${dir}/src/index.ts`,
          `${dir}/src/index.tsx`,
          pkg.module ? toPosix(path.join(dir, pkg.module)) : "",
          pkg.main ? toPosix(path.join(dir, pkg.main)) : "",
        ].filter(Boolean);
        for (const c of entryCandidates) {
          if (fs.existsSync(path.join(repoPath, c))) {
            aliases.set(pkg.name, c);
            break;
          }
        }
      }
    } catch {
      // ignore malformed package.json
    }
  }
  return aliases;
}

function resolveImportTarget(
  repoPath: string,
  fromRelFile: string,
  specifier: string,
  allFiles: Set<string>,
  workspaceAliases: Map<string, string>
): string | null {
  // 1. Monorepo workspace package alias
  if (workspaceAliases.has(specifier)) {
    const target = workspaceAliases.get(specifier)!;
    if (allFiles.has(target)) return target;
  }
  for (const [pkgName, entry] of workspaceAliases.entries()) {
    if (specifier.startsWith(`${pkgName}/`)) {
      const sub = specifier.slice(pkgName.length + 1);
      const pkgDir = entry.split("/")[0];
      for (const base of [`${pkgDir}/src/${sub}`, `${pkgDir}/${sub}`]) {
        const hit = matchFileCandidates(base, allFiles);
        if (hit) return hit;
      }
    }
  }

  // 2. Relative imports (./ or ../) or @/ alias
  let baseRel: string | null = null;
  if (specifier.startsWith(".")) {
    const dir = path.posix.dirname(fromRelFile);
    baseRel = path.posix.normalize(path.posix.join(dir, specifier));
  } else if (specifier.startsWith("@/")) {
    const parts = fromRelFile.split("/");
    const srcIdx = parts.indexOf("src");
    const rootPrefix = srcIdx >= 0 ? parts.slice(0, srcIdx + 1).join("/") : "src";
    baseRel = `${rootPrefix}/${specifier.slice(2)}`;
  }

  if (!baseRel) return null;
  // Strip .js/.jsx ESM extension back to .ts/.tsx
  const stripped = baseRel.replace(/\.(js|jsx|mjs)$/, "");
  return matchFileCandidates(baseRel, allFiles) || matchFileCandidates(stripped, allFiles);
}

function matchFileCandidates(baseRel: string, allFiles: Set<string>): string | null {
  if (allFiles.has(baseRel)) return baseRel;
  for (const ext of TS_EXTS) {
    if (allFiles.has(baseRel + ext)) return baseRel + ext;
  }
  for (const ext of TS_EXTS) {
    if (allFiles.has(`${baseRel}/index${ext}`)) return `${baseRel}/index${ext}`;
  }
  return null;
}

function getScriptKind(file: string): ts.ScriptKind {
  if (file.endsWith(".tsx")) return ts.ScriptKind.TSX;
  if (file.endsWith(".jsx")) return ts.ScriptKind.JSX;
  if (file.endsWith(".js") || file.endsWith(".mjs")) return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

export interface TsGraphResult {
  routeImpacts: RouteImpact[];
  discoveredApiRoutes: DiscoveredApiRoute[];
  astFindings: InvariantFinding[];
}

interface ParsedFileInfo {
  imports: Array<{ specifier: string; importedNames: string[] }>;
  explicitRoutes: Array<{ route: string; componentName?: string }>;
  apiRoutes: DiscoveredApiRoute[];
}

function parseTsFile(
  fileRel: string,
  sourceText: string,
  addedLines?: Set<number>,
  allowMailto = false
): { info: ParsedFileInfo; findings: InvariantFinding[] } {
  const sf = ts.createSourceFile(fileRel, sourceText, ts.ScriptTarget.Latest, true, getScriptKind(fileRel));
  const imports: ParsedFileInfo["imports"] = [];
  const explicitRoutes: ParsedFileInfo["explicitRoutes"] = [];
  const apiRoutes: DiscoveredApiRoute[] = [];
  const findings: InvariantFinding[] = [];

  const getLine = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1;
  const lineWasAdded = (line: number) => !addedLines || addedLines.has(line);

  // Next.js App Router file-system routes
  const nextPageMatch = fileRel.match(/(?:^|\/)app\/(.+)\/page\.(tsx|jsx|ts|js)$/);
  if (nextPageMatch) {
    const seg = nextPageMatch[1].replace(/\([^)]+\)\//g, "").replace(/\[[^\]]+\]/g, "");
    if (!seg.includes(":")) {
      explicitRoutes.push({ route: "/" + seg.replace(/^\/+|\/+$/g, "") });
    }
  }
  const nextApiMatch = fileRel.match(/(?:^|\/)app(\/api\/.+)\/route\.(ts|js|tsx|jsx)$/);

  function visit(node: ts.Node) {
    // 1. Static imports
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const names: string[] = [];
      const clause = node.importClause;
      if (clause?.name) names.push(clause.name.text);
      if (clause?.namedBindings) {
        if (ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) names.push(el.name.text);
        } else if (ts.isNamespaceImport(clause.namedBindings)) {
          names.push(clause.namedBindings.name.text);
        }
      }
      imports.push({ specifier: node.moduleSpecifier.text, importedNames: names });
    }

    // 2. Re-exports (`export * from "./X"`, `export { Foo } from "./Foo"`)
    if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      imports.push({ specifier: node.moduleSpecifier.text, importedNames: [] });
    }

    // 3. Dynamic import("./Foo") (e.g. React.lazy(() => import("./screens/DatasetsScreen")))
    if (
      ts.isCallExpression(node) &&
      node.expression.kind === ts.SyntaxKind.ImportKeyword &&
      node.arguments.length >= 1 &&
      ts.isStringLiteral(node.arguments[0])
    ) {
      imports.push({ specifier: node.arguments[0].text, importedNames: [] });
    }

    // 4. Next.js App Router API route exports: `export async function POST(...)`
    if (nextApiMatch && ts.isFunctionDeclaration(node) && node.name) {
      const isExported = node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
      const method = node.name.text.toUpperCase();
      if (isExported && ["GET", "POST", "PUT", "PATCH", "DELETE"].includes(method)) {
        const routePath = nextApiMatch[1].replace(/\[([^\]]+)\]/g, "{$1}");
        apiRoutes.push({
          method,
          path: routePath,
          file: fileRel,
          line: getLine(node.getStart(sf)),
          likelyProtected: !isPublicApiPath(routePath),
          framework: "nextjs",
        });
      }
    }

    // 5. TanStack Router `createRoute({ path: "/datasets", component: DatasetsScreen })`
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "createRoute") {
      const arg = node.arguments[0];
      if (arg && ts.isObjectLiteralExpression(arg)) {
        let routePath = "";
        let compName = "";
        for (const prop of arg.properties) {
          if (ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name)) {
            if (prop.name.text === "path" && ts.isStringLiteral(prop.initializer)) {
              routePath = prop.initializer.text;
            }
            if (prop.name.text === "component" && ts.isIdentifier(prop.initializer)) {
              compName = prop.initializer.text;
            }
          }
        }
        if (routePath.startsWith("/") && !routePath.includes("$") && !routePath.includes(":")) {
          explicitRoutes.push({ route: routePath, componentName: compName || undefined });
        }
      }
    }

    // 6. React Router `<Route path="/datasets" element={<DatasetsScreen />} />`
    if (ts.isJsxSelfClosingElement(node) || ts.isJsxOpeningElement(node)) {
      const tagName = node.tagName.getText(sf);
      if (tagName === "Route") {
        let routePath = "";
        let compName = "";
        for (const attr of node.attributes.properties) {
          if (!ts.isJsxAttribute(attr)) continue;
          const attrName = attr.name.getText(sf);
          if (attrName === "path" && attr.initializer && ts.isStringLiteral(attr.initializer)) {
            routePath = attr.initializer.text;
          }
          if (attrName === "element" && attr.initializer && ts.isJsxExpression(attr.initializer)) {
            const expr = attr.initializer.expression;
            if (expr && (ts.isJsxSelfClosingElement(expr) || ts.isJsxElement(expr))) {
              const innerTag = ts.isJsxSelfClosingElement(expr)
                ? expr.tagName.getText(sf)
                : expr.openingElement.tagName.getText(sf);
              compName = innerTag;
            }
          }
        }
        if (routePath.startsWith("/") && !routePath.includes(":") && !routePath.includes("*")) {
          explicitRoutes.push({ route: routePath, componentName: compName || undefined });
        }
      }
    }

    // 7. Express / Hono / Fastify API routes: app.get("/api/...", ...)
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.arguments.length >= 1 &&
      ts.isStringLiteral(node.arguments[0])
    ) {
      const prop = node.expression.name.text.toLowerCase();
      const firstArg = node.arguments[0].text;
      if (["get", "post", "put", "patch", "delete"].includes(prop) && firstArg.startsWith("/api/")) {
        apiRoutes.push({
          method: prop.toUpperCase(),
          path: firstArg,
          file: fileRel,
          line: getLine(node.getStart(sf)),
          likelyProtected: !isPublicApiPath(firstArg),
          framework: "express-hono",
        });
      }
    }

    // 8. AST Security & Hygiene checks (only when file is modified & on added lines)
    if (addedLines) {
      const line = getLine(node.getStart(sf));
      if (lineWasAdded(line)) {
        // 8a. dangerouslySetInnerHTML JSX attribute
        if (ts.isJsxAttribute(node) && node.name.getText(sf) === "dangerouslySetInnerHTML") {
          findings.push({
            id: `ast-xss:${fileRel}:${line}`,
            severity: "blocker",
            category: "security",
            file: fileRel,
            line,
            title: "dangerouslySetInnerHTML introduced (AST)",
            detail: "Avoid raw HTML injection in React components to prevent XSS.",
            snippet: node.getText(sf).slice(0, 120),
          });
        }

        // 8b. eval(...) or new Function(...)
        if (
          (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "eval") ||
          (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Function")
        ) {
          findings.push({
            id: `ast-eval:${fileRel}:${line}`,
            severity: "blocker",
            category: "security",
            file: fileRel,
            line,
            title: "Dynamic code execution (eval / new Function) introduced (AST)",
            detail: "Dynamic code evaluation is a security risk and should not be shipped in app code.",
            snippet: node.getText(sf).slice(0, 120),
          });
        }

        // 8c. element.innerHTML = ...
        if (
          ts.isBinaryExpression(node) &&
          node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
          ts.isPropertyAccessExpression(node.left) &&
          node.left.name.text === "innerHTML"
        ) {
          findings.push({
            id: `ast-innerhtml:${fileRel}:${line}`,
            severity: "blocker",
            category: "security",
            file: fileRel,
            line,
            title: "Direct innerHTML assignment introduced (AST)",
            detail: "Assigning to innerHTML introduces XSS risk; use textContent or React JSX.",
            snippet: node.getText(sf).slice(0, 120),
          });
        }

        // 8d. Hardcoded secrets in real string literals (ignores comments/types; ALWAYS redacted before storage)
        if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
          const val = node.text;
          if (SECRET_RE.test(val) && !/example|placeholder|visual_check|dummy|fake/i.test(val)) {
            findings.push({
              id: `ast-secret:${fileRel}:${line}`,
              severity: "blocker",
              category: "security",
              file: fileRel,
              line,
              title: "Hardcoded credential or API key in string literal (AST)",
              detail: "Detected a credential prefix directly inside a source string literal.",
              snippet: redactSecrets(val).slice(0, 80),
            });
          }
        }

        // 8e. mailto: href in JSX
        if (
          !allowMailto &&
          ts.isJsxAttribute(node) &&
          node.name.getText(sf) === "href" &&
          node.initializer &&
          ts.isStringLiteral(node.initializer) &&
          node.initializer.text.toLowerCase().startsWith("mailto:")
        ) {
          findings.push({
            id: `ast-mailto:${fileRel}:${line}`,
            severity: "warning",
            category: "hygiene",
            file: fileRel,
            line,
            title: "mailto: link added in JSX (AST)",
            detail: "Prefer an inline Contact modal backed by an API endpoint instead of raw mailto: links.",
            snippet: node.getText(sf).slice(0, 120),
          });
        }
      }
    }

    ts.forEachChild(node, visit);
  }

  visit(sf);

  // 9. Check @ts-ignore / @ts-nocheck in comments on added lines
  if (addedLines) {
    const lines = sourceText.split("\n");
    for (const lineNo of addedLines) {
      const text = lines[lineNo - 1] ?? "";
      if (/\/\/\s*@ts-(ignore|nocheck)\b|\/\*\s*@ts-(ignore|nocheck)\b/.test(text)) {
        findings.push({
          id: `ast-ts-suppress:${fileRel}:${lineNo}`,
          severity: "warning",
          category: "hygiene",
          file: fileRel,
          line: lineNo,
          title: "TypeScript suppression comment added",
          detail: "Fix the underlying type contract instead of suppressing with @ts-ignore / @ts-nocheck.",
          snippet: text.trim().slice(0, 120),
        });
      }
    }
  }

  return { info: { imports, explicitRoutes, apiRoutes }, findings };
}

function inferConventionRoute(fileRel: string): string | null {
  const screenDirect = fileRel.match(/(?:^|\/)screens\/([A-Za-z0-9_-]+?)(?:Screen|Page|View)\.(tsx|jsx)$/);
  if (screenDirect) {
    const seg = screenDirect[1].toLowerCase();
    if (seg !== "login" && seg !== "auth" && !seg.includes("hosted")) {
      return "/" + seg;
    }
  }
  const screenNested = fileRel.match(/(?:^|\/)screens\/([a-z0-9_-]+)\/[^/]+\.(tsx|jsx)$/i);
  if (screenNested) {
    const seg = screenNested[1].toLowerCase();
    if (seg !== "login" && seg !== "auth") return "/" + seg;
  }
  const pagesDir = fileRel.match(/(?:^|\/)pages\/([A-Za-z0-9_-]+)\.(tsx|jsx)$/);
  if (pagesDir) {
    const seg = pagesDir[1].toLowerCase();
    if (seg === "index" || seg === "home") return "/";
    if (seg !== "_app" && seg !== "_document" && seg !== "login") return "/" + seg;
  }
  if (/(?:^|\/)site\/src\/.+\.(tsx|jsx|css)$/.test(fileRel) || /(?:^|\/)src\/App\.tsx$/.test(fileRel)) {
    return "/";
  }
  return null;
}

/**
 * Builds an AST-backed reverse import graph over all TS/TSX/JS/JSX files in the repo,
 * tracing every changed file up to its owning live UI route(s) with exact impact chains.
 */
export function buildTsSemanticGraph(
  repoPath: string,
  changedFiles: string[],
  addedLinesByFile: Map<string, Set<number>>,
  allowMailto = false
): TsGraphResult {
  const allFilesList = walkTsFiles(repoPath);
  const allFilesSet = new Set(allFilesList);
  const workspaceAliases = discoverWorkspaceAliases(repoPath);

  // targetFile -> Set of importer files
  const reverseImports = new Map<string, Set<string>>();
  // file -> Set of owned UI route paths
  const fileRoutes = new Map<string, Set<string>>();
  // file -> API routes registered inside that file (for reverse call-graph tracing)
  const fileApiRoutes = new Map<string, DiscoveredApiRoute[]>();
  const discoveredApiRoutesMap = new Map<string, DiscoveredApiRoute>();
  const astFindings: InvariantFinding[] = [];

  const changedSet = new Set(changedFiles);

  const addFileRoute = (file: string, route: string) => {
    let s = fileRoutes.get(file);
    if (!s) {
      s = new Set();
      fileRoutes.set(file, s);
    }
    s.add(route);
  };

  for (const fileRel of allFilesList) {
    let sourceText: string;
    try {
      sourceText = fs.readFileSync(path.join(repoPath, fileRel), "utf8");
    } catch {
      continue;
    }

    const addedLines = changedSet.has(fileRel) ? addedLinesByFile.get(fileRel) : undefined;
    const { info, findings } = parseTsFile(fileRel, sourceText, addedLines, allowMailto);
    if (findings.length > 0) astFindings.push(...findings);

    if (info.apiRoutes.length > 0) {
      fileApiRoutes.set(fileRel, info.apiRoutes);
    }

    // Record API routes directly when the router/route file itself was changed
    if (changedSet.has(fileRel)) {
      for (const api of info.apiRoutes) {
        if (!addedLines || addedLines.has(api.line) || info.apiRoutes.length <= 6) {
          discoveredApiRoutesMap.set(`${api.method} ${api.path}`, api);
        }
      }
    }

    // Build reverse import edges + map component identifier -> target file
    const identToTarget = new Map<string, string>();
    for (const imp of info.imports) {
      const resolved = resolveImportTarget(repoPath, fileRel, imp.specifier, allFilesSet, workspaceAliases);
      if (!resolved) continue;
      let importers = reverseImports.get(resolved);
      if (!importers) {
        importers = new Set();
        reverseImports.set(resolved, importers);
      }
      importers.add(fileRel);
      for (const name of imp.importedNames) {
        identToTarget.set(name, resolved);
      }
    }

    // Bind explicit AST routes to the component file if imported, else to this file
    for (const er of info.explicitRoutes) {
      if (er.componentName && identToTarget.has(er.componentName)) {
        addFileRoute(identToTarget.get(er.componentName)!, er.route);
      } else {
        addFileRoute(fileRel, er.route);
      }
    }

    // Convention fallback for screen/page files
    const conv = inferConventionRoute(fileRel);
    if (conv) addFileRoute(fileRel, conv);
  }

  // BFS from each changed file through reverseImports to discover affected routes + shortest chains
  const impactByRoute = new Map<string, { chains: string[][]; files: Set<string> }>();

  for (const changedFile of changedFiles) {
    // Handle CSS files in site/src or web/src directly
    if (changedFile.endsWith(".css")) {
      const conv = inferConventionRoute(changedFile);
      if (conv) {
        const entry = impactByRoute.get(conv) ?? { chains: [], files: new Set() };
        entry.files.add(changedFile);
        if (entry.chains.length < 4) entry.chains.push([changedFile, conv]);
        impactByRoute.set(conv, entry);
      }
      continue;
    }
    if (!allFilesSet.has(changedFile)) continue;

    const visited = new Set<string>([changedFile]);
    const queue: Array<{ file: string; chain: string[] }> = [{ file: changedFile, chain: [changedFile] }];

    while (queue.length > 0) {
      const current = queue.shift()!;
      if (current.chain.length > 8) continue;

      // Reverse call-graph trace: if a modified handler/service is imported by an API router file,
      // include those API routes for live auth & fuzz probing!
      const ownedApis = fileApiRoutes.get(current.file);
      if (ownedApis && ownedApis.length > 0 && current.chain.length > 1) {
        for (const api of ownedApis) {
          discoveredApiRoutesMap.set(`${api.method} ${api.path}`, api);
        }
      }

      const owned = fileRoutes.get(current.file);
      if (owned && owned.size > 0) {
        for (const r of owned) {
          // Don't attribute generic App.tsx "/" to a leaf screen if it already owns a specific route
          if (r === "/" && current.chain.length > 1 && current.file.endsWith("App.tsx")) continue;
          const entry = impactByRoute.get(r) ?? { chains: [], files: new Set() };
          entry.files.add(changedFile);
          if (entry.chains.length < 4) {
            entry.chains.push([...current.chain, r]);
          }
          impactByRoute.set(r, entry);
        }
        // Once a specific route screen owns this branch, stop climbing further into App.tsx
        if (!Array.from(owned).every((r) => r === "/")) continue;
      }

      const importers = reverseImports.get(current.file);
      if (importers) {
        for (const imp of importers) {
          if (!visited.has(imp)) {
            visited.add(imp);
            queue.push({ file: imp, chain: [...current.chain, imp] });
          }
        }
      }
    }
  }

  const routeImpacts: RouteImpact[] = Array.from(impactByRoute.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([route, data]) => ({
      route,
      source: "ast-graph",
      impactChains: data.chains,
      changedFiles: Array.from(data.files).sort(),
    }));

  const discoveredApiRoutes = Array.from(discoveredApiRoutesMap.values());
  return { routeImpacts, discoveredApiRoutes, astFindings };
}
