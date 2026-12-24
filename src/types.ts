export type Severity = "blocker" | "warning" | "info";

export interface DiffFileStat {
  path: string;
  added: number;
  removed: number;
  status: "A" | "M" | "D" | "R";
}

export interface InvariantFinding {
  id: string;
  severity: Severity;
  category: "security" | "auth" | "hygiene" | "scope" | "runtime";
  file: string;
  line?: number;
  title: string;
  detail: string;
  snippet?: string;
}

export interface DiscoveredApiRoute {
  method: string;
  path: string;
  file: string;
  line: number;
  likelyProtected: boolean;
  authMiddlewareInScope?: boolean;
  framework?: "go-chi" | "express-hono" | "nextjs" | "unknown";
}

export interface RouteImpact {
  route: string;
  source: "ast-graph" | "config" | "default";
  /** Shortest import chains from changed source file(s) to this route. */
  impactChains: string[][];
  changedFiles: string[];
}

export interface UnverifiedFile {
  path: string;
  added: number;
  removed: number;
  reason: string;
}

export interface DiffAnalysis {
  repoPath: string;
  baseRef: string;
  headRef: string;
  branchName: string;
  headCommit: string;
  files: DiffFileStat[];
  totalAdded: number;
  totalRemoved: number;
  inferredUiRoutes: string[];
  routeImpacts: RouteImpact[];
  changedApiRoutes: DiscoveredApiRoute[];
  unverifiedFiles: UnverifiedFile[];
  findings: InvariantFinding[];
}

export interface AuthProbeResult {
  method: string;
  path: string;
  url: string;
  status: number;
  passed: boolean;
  note: string;
  curlRepro?: string;
}

export interface FuzzProbeResult {
  method: string;
  path: string;
  url: string;
  payloadLabel: string;
  status: number;
  passed: boolean;
  leakedStackTrace: boolean;
  note: string;
  curlRepro?: string;
}

export interface IdorProbeResult {
  method: string;
  path: string;
  url: string;
  ownerStatus: number;
  secondUserStatus: number;
  passed: boolean;
  note: string;
  curlRepro?: string;
}

export interface NetworkIssue {
  method: string;
  url: string;
  status: number;
  bodyPreview?: string;
}

export interface NetworkStormIssue {
  method: string;
  pathname: string;
  count: number;
  windowMs: number;
}

export interface ModalCheckResult {
  triggerLabel: string;
  fitsAboveFold: boolean;
  hasInternalScroll: boolean;
  footerAlignedRight: boolean;
  issues: string[];
  screenshotPath?: string;
  screenshotDataUrl?: string;
}

export interface VisualDiffResult {
  diffPixels: number;
  totalPixels: number;
  diffPercent: number;
  changed: boolean;
  baseScreenshotPath: string;
  baseScreenshotDataUrl?: string;
  diffScreenshotPath: string;
  diffScreenshotDataUrl?: string;
}

export interface ViewportAuditResult {
  viewport: "desktop" | "mobile";
  width: number;
  height: number;
  finalUrl: string;
  horizontalOverflowPx: number;
  brokenImages: number;
  nestedInteractive: number;
  unlabeledIconButtons: number;
  mailtoLinks: number;
  smallTapTargets: number;
  consoleErrors: string[];
  pageErrors: string[];
  networkIssues: NetworkIssue[];
  networkStorms: NetworkStormIssue[];
  tabsTested: string[];
  modalsTested: ModalCheckResult[];
  screenshotPath: string;
  screenshotDataUrl?: string;
  visualDiff?: VisualDiffResult;
  passed: boolean;
}

export interface RouteVerification {
  route: string;
  source: "ast-graph" | "config" | "default";
  impactChains: string[][];
  desktop: ViewportAuditResult;
  mobile: ViewportAuditResult;
  tracePath?: string;
  passed: boolean;
}

export type Verdict = "PASS" | "WARN" | "BLOCK";

export interface ProofPacket {
  generatedAt: string;
  baseUrl: string;
  compareBaseUrl?: string;
  durationMs: number;
  verdict: Verdict;
  summary: string;
  diff: DiffAnalysis;
  authProbes: AuthProbeResult[];
  fuzzProbes: FuzzProbeResult[];
  idorProbes: IdorProbeResult[];
  routes: RouteVerification[];
  emittedSpecPath?: string;
}

export interface LoginConfig {
  url?: string;
  email?: string;
  emailSelector?: string;
  password?: string;
  passwordSelector?: string;
  submitLabel?: string;
  waitForSelector?: string;
}

export interface ProofGateConfig {
  routes?: string[];
  baseUrl?: string;
  login?: LoginConfig;
  secondLogin?: LoginConfig;
  unauthenticatedProbes?: Array<{
    method?: string;
    path: string;
    expectStatus?: number;
  }>;
  idorProbes?: Array<{
    method?: string;
    /** Path that belongs to primary user (e.g. /api/v1/orders/ord_123) */
    path: string;
  }>;
  allowHttpErrors?: Array<{
    status: number;
    pathContains: string;
  }>;
  allowMailto?: boolean;
  maxPrLines?: number;
  stormThreshold?: number;
}
