export type AgentName =
  | 'VeriCode'
  | 'VeriSecurity'
  | 'VeriDesign'
  | 'VeriFunction'
  | 'VeriDatabase'
  | 'VeriAPI'
  | 'VeriPerformance'
  | 'VeriArchitecture'
  | 'VeriSpec'
  | 'VeriDeploy'
  | 'VeriDeps'
  | 'VeriChain'
  | 'VeriQuantum'
  | 'VeriFix'
  | 'VeriProof';

export const ALL_AGENTS: AgentName[] = [
  'VeriCode',
  'VeriSecurity',
  'VeriDesign',
  'VeriFunction',
  'VeriDatabase',
  'VeriAPI',
  'VeriPerformance',
  'VeriArchitecture',
  'VeriSpec',
  'VeriDeploy',
  'VeriDeps',
  'VeriChain',
  'VeriQuantum',
  'VeriFix',
  'VeriProof',
];

export type InputMethod =
  | 'zip'
  | 'folder'
  | 'paste'
  | 'url'
  | 'screenshots'
  | 'spec'
  | 'github'
  | 'mcp'
  | 'preview'
  | 'fixture';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type AgentStatus =
  | 'completed'
  | 'partial'
  | 'warning'
  | 'not_run'
  | 'error'
  | 'not_applicable';

export type FindingConfidence = 'suspected' | 'confirmed' | 'dismissed';

export type DeploymentDecision =
  | 'deployment_not_recommended'
  | 'review_required'
  | 'conditionally_recommended'
  | 'limited_checks_no_findings';

export interface AgentSkillSpec {
  id: string;
  name: string;
  description: string;
}

export interface AgentDefinition {
  name: AgentName;
  role: string;
  category: string;
  version: string;
  description: string;
  systemInstructions: string;
  skills: AgentSkillSpec[];
  tools: string[];
  supportedInputs: InputMethod[];
}

export interface Finding {
  id: string;
  rule: string;
  severity: Severity;
  agent: AgentName;
  category: string;
  path: string;
  line: number | null;
  title: string;
  problem: string;
  impact: string;
  recommendedFix: string;
  confidence: FindingConfidence;
  evidenceSummary: string[];
  prompt: string;
  sentToAgent?: boolean;
}

export interface AgentRunResult {
  name: AgentName;
  role: string;
  description: string;
  skillsExecuted: string[];
  tools: string[];
  status: AgentStatus;
  checksRun: number;
  findings: number;
  durationMs: number;
  note: string;
}

export interface CategoryScore {
  key: string;
  label: string;
  agent: AgentName;
  score: number | null;
  status: AgentStatus;
  passedChecks: number;
  failedChecks: number;
}

export interface EvidenceEvent {
  timestamp: string;
  level: 'info' | 'success' | 'warning' | 'error';
  agent?: AgentName;
  title: string;
  detail: string;
}

export interface TargetMetadata {
  url?: string;
  finalUrl?: string;
  httpStatus?: number;
  ttfbMs?: number;
  totalLoadMs?: number;
  htmlBytes?: number;
  crawledRoutes?: { path: string; status: number; latencyMs: number }[];
  securityHeaders?: Record<string, string | null>;
  githubRepo?: string;
  githubBranch?: string;
  githubCommitSha?: string;
  screenshots?: {
    name: string;
    format: string;
    width: number;
    height: number;
    bytes: number;
    viewportLabel: string;
    sha256: string;
  }[];
  previewUrl?: string;
  productionUrl?: string;
  specRequirementsTotal?: number;
  specRequirementsMatched?: number;
}

export interface VerificationReceipt {
  receiptId: string;
  schemaVersion: number;
  projectName: string;
  projectVersion: string;
  runId: string;
  verifiedAt: string;
  checksPerformed: number;
  scope: AgentName[];
  notRunModules: AgentName[];
  archiveSha256: string;
  scannedManifestSha256: string;
  evidenceCommitment: string;
  signature: string;
  evaluatorStatus: 'verified_limited_static' | 'verified_live_probe' | 'issues_detected';
  disclaimer: string;
}

export interface VerificationRun {
  id: string;
  userId: string;
  projectId: string;
  projectName: string;
  projectType: string;
  projectVersion: string;
  inputMethod: InputMethod;
  isSampleFixture: boolean;
  schemaVersion: number;
  createdAt: string;
  durationMs: number;
  archiveSha256: string;
  scannedManifestSha256: string;
  filesScanned: number;
  filesSkipped: number;
  skippedPaths: string[];
  selectedScope: AgentName[];
  specProvided: boolean;
  rulesRun: string[];
  checksPassed: number;
  checksTotal: number;
  readinessScore: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  decision: DeploymentDecision;
  findings: Finding[];
  agents: AgentRunResult[];
  categories: CategoryScore[];
  evidenceStream: EvidenceEvent[];
  targetMetadata?: TargetMetadata;
  limitations: string[];
  receipt: VerificationReceipt;
}

export interface Project {
  id: string;
  userId: string;
  name: string;
  type: string;
  description: string;
  createdAt: string;
  updatedAt: string;
  latestRunId: string | null;
  runCount: number;
}

export interface User {
  id: string;
  fullName: string;
  email: string;
  passwordHash: string;
  role: 'owner' | 'developer' | 'reviewer';
  plan: 'Free' | 'Builder' | 'Pro' | 'Business';
  monthlyLimit: number;
  verificationsUsed: number;
  onboardingComplete: boolean;
  verificationGoals: string[];
  consentAcceptedAt: string | null;
  createdAt: string;
}

export interface PublicUser {
  id: string;
  fullName: string;
  email: string;
  role: 'owner' | 'developer' | 'reviewer';
  plan: 'Free' | 'Builder' | 'Pro' | 'Business';
  monthlyLimit: number;
  verificationsUsed: number;
  onboardingComplete: boolean;
  verificationGoals: string[];
  consentAcceptedAt: string | null;
  createdAt: string;
}

export interface ApiKeyRecord {
  id: string;
  userId: string;
  name: string;
  prefix: string;
  keyHash: string;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface AuditLogEntry {
  id: string;
  userId: string;
  action: string;
  resourceType: string;
  resourceId: string;
  detail: string;
  createdAt: string;
}

export interface ComparisonResult {
  projectId: string;
  projectName: string;
  before: VerificationRun;
  after: VerificationRun;
  scoreDelta: number;
  resolvedFindings: Finding[];
  newFindings: Finding[];
  persistentFindings: Finding[];
  criticalDelta: number;
  highDelta: number;
  mediumDelta: number;
  lowDelta: number;
}
