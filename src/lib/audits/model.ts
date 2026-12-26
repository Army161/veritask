import type { ApprovalRecord } from './approval';
import type { AgentName, Severity } from '../types';

export const AUDIT_STAGES = [
  { name: 'Baseline & reproducibility', owner: 'VeriBaseline', description: 'Pin the reviewed artifact, build and test results, and coverage limitations.' },
  { name: 'Scope & inventory', owner: 'VeriInventory', description: 'Document authorized components, exclusions, dependencies, SBOM and data flows.' },
  { name: 'Architecture & threat model', owner: 'VeriThreat', description: 'Map trust boundaries, assets, abuse cases, security invariants and controls.' },
  { name: 'Static & supply-chain assessment', owner: 'VeriSupplyChain', description: 'Reconcile native scanner candidates with imported SAST, SCA, secrets and configuration evidence.' },
  { name: 'Manual review & triage', owner: 'VeriReview', description: 'Review each candidate with source evidence and an accountable human decision.' },
  { name: 'Controlled validation', owner: 'VeriLab', description: 'Record authorized isolated-lab validation, fuzzing or formal-verification evidence; errors are not exploits.' },
  { name: 'Report & peer review', owner: 'VeriReport', description: 'Review severity, impact, remediation and limits before releasing findings.' },
  { name: 'Remediation & attestation', owner: 'VeriRegression', description: 'Pin the revised version, retest findings, record residual risk and export a tamper-evident report.' },
] as const;

export const SPECIALISTS = [
  { name: 'VeriBaseline', mode: 'Evidence gate', skills: ['Artifact and commit pinning', 'Reproducible build evidence', 'Test status and coverage reconciliation'] },
  { name: 'VeriInventory', mode: 'Local worker + evidence gate', skills: ['ZIP manifest', 'npm lockfile SBOM', 'Dependency and integration inventory'] },
  { name: 'VeriThreat', mode: 'Reviewer workflow', skills: ['STRIDE threat modeling', 'Trust boundaries', 'Asset and invariant mapping'] },
  { name: 'VeriSupplyChain', mode: 'External report intake', skills: ['SARIF normalization', 'SAST/SCA/secrets/IaC evidence', 'Tool error classification'] },
  { name: 'VeriReview', mode: 'Human review gate', skills: ['Finding disposition', 'CWE/severity review', 'Evidence and false-positive triage'] },
  { name: 'VeriLab', mode: 'Isolated external lab', skills: ['Authorized differential tests', 'Fuzz/formal result review', 'Reproduction evidence'] },
  { name: 'VeriReport', mode: 'Evidence-backed reporting', skills: ['Independent reviewer checkpoint', 'Risk and remediation communication', 'Coverage limitations'] },
  { name: 'VeriRegression', mode: 'Retest and report integrity', skills: ['Revision comparison', 'Risk acceptance', 'SHA-256 and optional Ed25519 signature'] },
] as const;

// These are review playbooks, not additional checks executed by the legacy scanner.
export const AUDIT_PLAYBOOKS: Record<AgentName, string[]> = {
  VeriCode: ['Source-to-sink reasoning', 'Input validation and unsafe deserialization review'],
  VeriSecurity: ['OWASP ASVS control mapping', 'Authorization and secret lifecycle review'],
  VeriDesign: ['Secure defaults and consent', 'UI trust boundaries and sensitive-data exposure'],
  VeriFunction: ['Negative tests and failure paths', 'Business logic invariants'],
  VeriDatabase: ['Tenant isolation and RLS', 'Migration, privilege and recovery review'],
  VeriAPI: ['Object-level authorization', 'Rate limits, schema and webhook authentication'],
  VeriPerformance: ['Resource exhaustion and quotas', 'Timeout and concurrency limits'],
  VeriArchitecture: ['STRIDE, data flows and trust boundaries', 'Dependency and blast-radius assessment'],
  VeriSpec: ['Security requirements traceability', 'Scope and acceptance criteria'],
  VeriDeploy: ['CI/CD and environment isolation', 'Secrets, IaC and rollback readiness'],
  VeriDeps: ['SBOM and lockfile reconciliation', 'OSV/CVE evidence and reachability review'],
  VeriChain: ['Access control and economic invariants', 'Chain-specific test and upgrade review'],
  VeriQuantum: ['Cryptographic inventory and key lifecycle', 'PQC migration assumptions (no security guarantee)'],
  VeriFix: ['Minimal patch and regression tests', 'Reproducibility and residual-risk checks'],
  VeriProof: ['Artifact digests and report provenance', 'Attestation verification and scope limits'],
};

export interface AuditCandidate {
  id: string; source: string; rule: string; severity: Severity; path: string; line: number | null;
  title: string; impact: string; remediation: string;
}
export interface Baseline {
  runId: string; version: string; archiveSha256: string; manifestSha256: string; commitSha?: string;
  filesScanned: number; filesSkipped: number; skippedPaths: string[]; rules: string[]; agentScope: AgentName[];
  limitations: string[]; candidates: AuditCandidate[]; createdAt: string;
}
export interface Artifact {
  kind?: 'build' | 'tests' | 'coverage' | 'sbom' | 'threat_model' | 'sast' | 'sca' | 'secrets' | 'iac' | 'review' | 'lab' | 'peer_review' | 'retest' | 'other';
  label: string; sha256: string; targetSha256: string; tool: string; version: string;
  status: 'completed' | 'failed' | 'not_run';
}
export interface StageRecord {
  step: number; completedAt: string; submittedBy: string; previousHash: string; hash: string;
  payload: Record<string, unknown>;
}
export interface AuditReport {
  schema: 'veritask-security-audit-v1'; engagementId: string; projectId: string; title: string;
  baseline: Baseline; authorization: string; scope: string; exclusions: string;
  stages: StageRecord[]; candidates: AuditCandidate[]; status: 'limited_review' | 'evidence_review_complete';
  limitations: string[]; issuedAt: string;
}
export interface ReportEnvelope {
  report: AuditReport; sha256: string; signature: { algorithm: 'Ed25519'; publicKey: string; value: string } | null;
}
export interface Engagement {
  id: string; userId: string; projectId: string; title: string;
  authorization: string; scope: string; exclusions: string; baseline: Baseline;
  candidates: AuditCandidate[]; stages: StageRecord[]; revision: number; createdAt: string;
  report?: ReportEnvelope;
  approval?: ApprovalRecord;
}
