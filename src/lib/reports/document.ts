import type { ReportEnvelope, Artifact } from '../audits/model';
import { AUDIT_STAGES } from '../audits/model';
import type { VerificationRun } from '../types';

export type Block = { kind: 'heading' | 'subheading' | 'body' | 'fact'; text: string };
export interface SecurityDocument {
  title: string; subtitle: string; status: string; reference: string; date: string;
  blocks: Block[]; evidence: unknown;
}
const value = (v: unknown) => typeof v === 'string' ? v : JSON.stringify(v) ?? 'Not supplied';
const heading = (text: string): Block => ({ kind: 'heading', text });
const sub = (text: string): Block => ({ kind: 'subheading', text });
const body = (text: string): Block => ({ kind: 'body', text });
const fact = (label: string, v: unknown): Block => ({ kind: 'fact', text: label + ': ' + value(v) });
const record = (v: unknown): Record<string, unknown> => v && typeof v === 'object' ? v as Record<string, unknown> : {};
const list = (v: unknown) => Array.isArray(v) ? v.map(record) : [];

export function auditDocument(envelope: ReportEnvelope): SecurityDocument {
  const r = envelope.report, p = r.stages.map(s => s.payload);
  const reviews = new Map(list(p[4]?.reviews).map(v => [v.id, v]));
  const validations = new Map(list(p[5]?.validations).map(v => [v.id, v]));
  const resolutions = new Map(list(p[7]?.resolutions).map(v => [v.id, v]));
  const confirmed = [...reviews.values()].filter(v => v.disposition === 'confirmed');
  const blocks: Block[] = [
    heading('Executive assessment'),
    body(r.status === 'evidence_review_complete' ? 'All eight workflow stages were recorded with the required evidence references. This status is not an approval seal or accredited certification.' : 'The scoped review is complete but has evidence or residual-risk limitations. It must not be represented as an audit approval.'),
    fact('Candidate findings', r.candidates.length), fact('Reviewer-confirmed', confirmed.length),
    ...(['critical','high','medium','low'] as const).map(k => fact('Confirmed '+k, confirmed.filter(v => v.severity === k).length)),
    fact('False-positive dispositions', [...reviews.values()].filter(v => v.disposition === 'false_positive').length),
    fact('Unresolved candidates', [...reviews.values()].filter(v => v.disposition === 'unresolved').length),
    heading('Authorized scope and target'), fact('Authorization reference', r.authorization), fact('Scope', r.scope),
    fact('Exclusions', r.exclusions), fact('Baseline version', r.baseline.version),
    fact('Source archive SHA-256', r.baseline.archiveSha256), fact('Scanned manifest SHA-256', r.baseline.manifestSha256),
    ...(r.baseline.commitSha ? [fact('Git commit', r.baseline.commitSha)] : []),
    fact('Files scanned / skipped', r.baseline.filesScanned+' / '+r.baseline.filesSkipped),
    fact('Native modules', r.baseline.agentScope.join(', ')), fact('Native rules', r.baseline.rules.join(', ')),
    ...(r.baseline.skippedPaths.length ? [fact('Skipped paths', r.baseline.skippedPaths.join(', '))] : []),
    heading('Eight-stage evidence record'),
  ];
  for (const s of r.stages) {
    blocks.push(sub(s.step+'. '+AUDIT_STAGES[s.step-1].name), fact('Recorded UTC', s.completedAt),
      fact('Operator / reviewer (as submitted)', s.payload.reviewer), fact('Review notes', s.payload.note),
      fact('Ledger SHA-256', s.hash), fact('Previous ledger SHA-256', s.previousHash));
    for (const [k,v] of Object.entries(s.payload)) {
      if (['step','reviewer','note','artifacts','importedCandidates','reviews','validations','resolutions','workerBundle','retestWorkerBundle','discoveredCandidates'].includes(k)) continue;
      if (k === 'retestBaseline') {
        const b = record(v);
        blocks.push(fact('Retest source', b.archiveSha256), fact('Retest manifest', b.manifestSha256), fact('Retest version',b.version), fact('Retest files scanned / skipped', String(b.filesScanned)+' / '+String(b.filesSkipped)));
      } else blocks.push(fact(k.replace(/([A-Z])/g,' $1'),v));
    }
    const bundle = record(s.payload.workerBundle ?? s.payload.retestWorkerBundle);
    if (bundle.payload) {
      const pack = record(bundle.payload);
      blocks.push(fact('Worker evidence bundle digest', bundle.sha256), fact('Worker signer', bundle.keyId ?? 'Unsigned'),
        fact('Worker scan outcomes', list(pack.runs).map(x => x.tool+' '+x.status+' ('+x.version+')').join('; ')));
    }
    for(const c of list(s.payload.discoveredCandidates))blocks.push(sub('New candidate after triage — not reviewed'),fact('Finding ID',c.id),fact('Source / rule',String(c.source)+' / '+String(c.rule)),fact('Candidate severity',c.severity),fact('Location',c.path),fact('Impact',c.impact),fact('Recommended next review',c.remediation));
    for (const a of (s.payload.artifacts ?? []) as Artifact[]) {
      blocks.push(fact('Artifact', a.label+' | '+a.tool+' '+a.version+' | '+a.status), fact('Artifact SHA-256',a.sha256), fact('Target SHA-256',a.targetSha256));
    }
  }
  blocks.push(heading('Detailed findings and remediation'));
  if (!r.candidates.length) blocks.push(body('No candidates recorded within the declared scope; this does not establish absence of vulnerabilities.'));
  for (const [i,c] of r.candidates.entries()) {
    const rv = reviews.get(c.id), va = validations.get(c.id), rs = resolutions.get(c.id);
    blocks.push(sub((i+1)+'. '+c.title), fact('Finding ID',c.id),
      fact('Severity',rv?.severity ?? c.severity), fact('Reviewer disposition',rv?.disposition ?? 'Unreviewed'),
      fact('Source / rule',c.source+' / '+c.rule), fact('Location',c.path+(c.line ? ':'+c.line : '')),
      ...(rv?.cwe ? [fact('CWE',rv.cwe)] : []), fact('Impact (candidate)',c.impact), fact('Recommended remediation',c.remediation));
    if (rv) blocks.push(fact('Review rationale',rv.rationale), ...(rv.evidenceSha256 ? [fact('Review evidence',rv.evidenceSha256)] : []));
    if (va) blocks.push(fact('Validation',va.outcome),fact('Validation rationale',va.rationale), ...(va.evidenceSha256 ? [fact('Validation evidence',va.evidenceSha256)] : []));
    if (rs) blocks.push(fact('Retest disposition',rs.outcome),fact('Retest rationale',rs.rationale), ...(rs.evidenceSha256 ? [fact('Retest evidence',rs.evidenceSha256)] : []), ...(rs.riskOwner ? [fact('Residual risk owner',rs.riskOwner)] : []));
  }
  blocks.push(heading('Limitations and integrity'), ...r.limitations.map(body),
    fact('Canonical report SHA-256',envelope.sha256),
    fact('Report signature',envelope.signature ? 'Ed25519' : 'Unsigned'),
    ...(envelope.signature ? [fact('Signature (base64)',envelope.signature.value),fact('Public key (verify independently)',envelope.signature.publicKey)] : []),
    body('Verify the canonical JSON using a separately trusted issuer key. Rendered documents are presentations of the record; the signed export ZIP binds their exact bytes. No guarantee of future security or accreditation.'));
  return { title:'Security Audit Report', subtitle:r.title, status:r.status === 'limited_review' ? 'LIMITED REVIEW' : 'EVIDENCE REVIEW COMPLETE',
    reference:r.engagementId, date:r.issuedAt, blocks, evidence:envelope };
}

export function receiptDocument(run: VerificationRun): SecurityDocument {
  const r = run.receipt;
  return { title:'Verification Receipt & Findings',subtitle:r.projectName,status:run.isSampleFixture ? 'SAMPLE FIXTURE — NOT A REAL VERIFICATION' : r.evaluatorStatus.replaceAll('_',' ').toUpperCase(),
    reference:r.receiptId,date:r.verifiedAt,evidence:r,blocks:[
      heading('Scoped verification'),body('This is the existing limited verification receipt, not an eight-stage security audit approval.'),
      fact('Version',r.projectVersion),fact('Input',run.inputMethod),fact('Readiness (heuristic)',run.readinessScore+'%'), fact('Decision',run.decision),
      fact('Checks performed',r.checksPerformed), fact('Files scanned / skipped',run.filesScanned+' / '+run.filesSkipped),
      fact('Modules selected',r.scope.join(', ')),fact('Modules not run',r.notRunModules.join(', ') || 'None'),
      fact('Archive SHA-256',r.archiveSha256),fact('Manifest SHA-256',r.scannedManifestSha256),
      heading('Findings (current review state)'),
      ...run.findings.flatMap((f,i)=>[sub((i+1)+'. '+f.title),fact('Severity / confidence',f.severity+' / '+f.confidence),
        fact('Location',f.path+(f.line ? ':'+f.line : '')),fact('Agent / rule',f.agent+' / '+f.rule),fact('Impact',f.impact),fact('Recommended fix',f.recommendedFix)]),
      heading('Receipt integrity'),fact('Evidence commitment',r.evidenceCommitment),fact('HMAC-SHA256 signature',r.signature),
      body('The existing receipt HMAC authenticates its original receipt payload with the service secret. It does not publicly authenticate the current findings. A signed export ZIP, if configured, binds its generated documents and JSON to the issuer key.'),
      body(r.disclaimer), ...run.limitations.map(body),
    ] };
}

export function approvalDocument(record:import('../audits/approval').ApprovalRecord):SecurityDocument {
  const s=record.statement;
  return {title:'Scoped Security Audit Approval',subtitle:'VeriTask Security',status:'ISSUED — VERIFY LIVE VALIDITY AND EXACT SOURCE',reference:s.id,date:s.issuedAt,evidence:record,blocks:[
    heading('Approval statement'),body('VeriTask Security approves the specific reviewed source artifact under its scoped assurance policy, subject to the policy, report scope, and date below.'),
    body(s.limitation),fact('Claim',s.claim),fact('Policy',s.policy),fact('Version',s.version),fact('Archive SHA-256',s.archiveSha256),fact('Scanned manifest SHA-256',s.manifestSha256),
    ...(s.commitSha?[fact('Git commit',s.commitSha)]:[]),fact('Audit report SHA-256',s.reportSha256),fact('Scope and exclusions digest',s.scopeSha256),
    heading('Validity and verification'),fact('Issued UTC',s.issuedAt),fact('Expires UTC',s.expiresAt),fact('Official verification path','/security-approvals/'+s.id),
    body('Confirm current active status through the VeriTask verification page and independently compare the exact archive digest; obtain the complete signed scope and report from the owner. Any source change requires separate review.'),
    heading('Cryptographic integrity'),fact('Issuer public key fingerprint',s.issuerKeyId),fact('Trusted reviewer key fingerprint',s.reviewerKeyId),fact('Reviewer proof commitment',s.reviewerProofSha256),
    fact('Worker signer fingerprint',s.workerKeyId),fact('Approval SHA-256',record.sha256),fact('Ed25519 approval signature',record.signature),
    body('No third-party certification, accreditation, legal or regulatory compliance, or guarantee of security is represented. A revoked or expired approval is not valid.'),
  ]};
}
