export type Severity = "blocker" | "warning" | "info";
export type Verdict = "PASS" | "WARN" | "BLOCK";

export interface DiffFileStat {
  path: string;
  added: number;
  removed: number;
  status: "A" | "M" | "D" | "R";
}

export interface InvariantFinding {
  id: string;
  severity: Severity;
  category: "security" | "auth" | "hygiene" | "architecture" | "scope";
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
  changedApiRoutes: DiscoveredApiRoute[];
  findings: InvariantFinding[];
}

export interface AuthProbeResult {
  method: string;
  path: string;
  url: string;
  status: number;
  passed: boolean;
  note: string;
}

export interface NetworkIssue {
  method: string;
  url: string;
  status: number;
  bodyPreview?: string;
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
  tabsTested: string[];
  modalsTested: ModalCheckResult[];
  screenshotPath: string;
  screenshotDataUrl: string;
  passed: boolean;
}

export interface RouteVerification {
  route: string;
  source: "diff-inferred" | "config" | "default";
  desktop: ViewportAuditResult;
  mobile: ViewportAuditResult;
  passed: boolean;
}

export interface ProofGateConfig {
  routes?: string[];
  login?: {
    url?: string;
    emailSelector?: string;
    email?: string;
    passwordSelector?: string;
    password?: string;
    submitLabel?: string;
    waitForSelector?: string;
  };
  allowHttpErrors?: Array<{ status: number; pathContains: string }>;
  allowMailto?: boolean;
  maxPrLines?: number;
  unauthenticatedProbes?: Array<{ method?: string; path: string; expectStatus?: number }>;
}

export interface ProofPacket {
  generatedAt: string;
  verdict: Verdict;
  summary: string;
  baseUrl: string;
  durationMs: number;
  diff: DiffAnalysis;
  authProbes: AuthProbeResult[];
  routes: RouteVerification[];
  emittedSpecPath?: string;
}
