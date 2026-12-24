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
  category:
    | "security"
    | "auth"
    | "hygiene"
    | "scope"
    | "runtime"
    | "anticheat"
    | "invariant"
    | "supply-chain"
    | "mutation"
    | "migration";
  file: string;
  line?: number;
  title: string;
  detail: string;
  snippet?: string;
}

export interface VerificationLedger {
  requiredChecks: string[];
  executedChecks: string[];
  skippedChecks: Array<{ check: string; reason: string }>;
  unverifiedReasons: string[];
  baselineCompared: boolean;
}

export interface MutantOutcome {
  id: string;
  file: string;
  line: number;
  operator: string;
  before: string;
  after: string;
  status: "killed" | "survived" | "error";
  durationMs: number;
}

export interface MutationGateResult {
  testCommand: string;
  mutantsGenerated: number;
  mutantsKilled: number;
  mutantsSurvived: number;
  mutantsErrored?: number;
  killRatePct: number;
  passed: boolean;
  skippedReason?: string;
  outcomes: MutantOutcome[];
}

export interface MigrationDryRunResult {
  file: string;
  schemaName: string;
  baseApplied: boolean;
  rowsSeeded: number;
  headApplied: boolean;
  backwardCompatPassed: boolean;
  backwardCompatStatus?: "passed" | "failed" | "not_run";
  passed: boolean;
  error?: string;
  durationMs: number;
}

export interface PinnedInvariant {
  id: string;
  title: string;
  severity: "blocker" | "warning";
  kind: "forbid-regex" | "require-regex";
  pattern: string;
  fileGlob?: string;
  detail?: string;
  createdAt: string;
}

export interface MoneyPathStep {
  action:
    | "goto"
    | "fill"
    | "click"
    | "expectText"
    | "expectHidden"
    | "reload"
    | "apiRequest"
    | "expectResponse";
  url?: string;
  selector?: string;
  label?: string;
  value?: string;
  text?: string;
  /** For apiRequest / expectResponse steps */
  method?: string;
  body?: unknown;
  expectStatus?: number;
  expectJsonKey?: string;
  expectJsonValue?: string | number | boolean;
}

export interface MoneyPathSpec {
  name: string;
  steps: MoneyPathStep[];
}

export interface MoneyPathStepResult {
  index: number;
  action: MoneyPathStep["action"];
  target: string;
  passed: boolean;
  durationMs: number;
  error?: string;
}

export interface MoneyPathResult {
  name: string;
  passed: boolean;
  durationMs: number;
  failedStep?: MoneyPathStepResult;
  steps: MoneyPathStepResult[];
  screenshotPath?: string;
}

export interface SmokeRouteCheck {
  url: string;
  status: number;
  latencyMs: number;
  consoleErrors: string[];
  pageErrors: string[];
  failedAssets: Array<{ method: string; url: string; status: number }>;
  horizontalOverflowPx: number;
  passed: boolean;
}

export interface SmokeCanaryResult {
  generatedAt: string;
  targetUrl: string;
  siteUrl?: string;
  verdict: "PASS" | "BLOCK";
  summary: string;
  durationMs: number;
  healthChecks: Array<{ path: string; status: number; latencyMs: number; passed: boolean; note: string }>;
  tlsCheck?: { httpsEnforced: boolean; hstsPresent: boolean; note: string };
  routes: SmokeRouteCheck[];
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

export type Verdict = "PASS" | "WARN" | "BLOCK" | "UNVERIFIED";

export interface ProofPacket {
  generatedAt: string;
  baseUrl: string;
  compareBaseUrl?: string;
  durationMs: number;
  verdict: Verdict;
  summary: string;
  ledger?: VerificationLedger;
  diff: DiffAnalysis;
  authProbes: AuthProbeResult[];
  fuzzProbes: FuzzProbeResult[];
  idorProbes: IdorProbeResult[];
  moneyPaths?: MoneyPathResult[];
  mutations?: MutationGateResult;
  migrationDryRuns?: MigrationDryRunResult[];
  supplyChainSkipped?: boolean;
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
  /** Optional control endpoint expected to return 200 for secondLogin during IDOR verification. */
  secondUserControlPath?: string;
  /** Test command used by the Differential Changed-Line Mutation Gate (e.g. "npm test" or "go test ./..."). */
  testCommand?: string;
  /** Enable Differential Changed-Line Mutation Gate automatically on check. */
  mutationCheck?: boolean;
  moneyPaths?: MoneyPathSpec[];
  smoke?: {
    healthPaths?: string[];
    routes?: string[];
    siteUrl?: string;
  };
}
