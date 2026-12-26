import crypto from 'node:crypto';
import { z } from 'zod';
import type { VerificationRun } from '../types';
import { workerBundleSchema, verifyBundleIntegrity } from './worker';
import type { AuditCandidate, AuditReport, Baseline, Engagement, ReportEnvelope, StageRecord } from './model';

export class AuditError extends Error {}
const fail = (message: string): never => { throw new AuditError(message); };
const digest = z.string().regex(/^[a-f0-9]{64}$/, 'Expected lowercase SHA-256');
const text = z.string().trim().min(1).max(4000);
const id = z.string().trim().min(1).max(200);
const severity = z.enum(['critical', 'high', 'medium', 'low']);
const artifact = z.object({
  kind: z.enum(["build","tests","coverage","sbom","threat_model","sast","sca","secrets","iac","review","lab","peer_review","retest","other"]).optional(),
  label: text, sha256: digest, targetSha256: digest, tool: id, version: id,
  status: z.enum(['completed', 'failed', 'not_run']),
}).strict();
const candidate = z.object({
  id, source: id, rule: id, severity, path: z.string().min(1).max(1000),
  line: z.number().int().positive().nullable(), title: text, impact: text, remediation: text,
}).strict();
const common = { note: text, reviewer: id, artifacts: z.array(artifact).max(40) };
const review = z.object({ id, disposition: z.enum(['confirmed', 'false_positive', 'unresolved']), severity,
  rationale: text, evidenceSha256: digest.optional(), cwe: z.string().regex(/^CWE-[0-9]+$/).optional() }).strict();
const validation = z.object({ id, outcome: z.enum(['reproduced', 'not_reproduced', 'not_run', 'tool_error']),
  rationale: text, evidenceSha256: digest.optional() }).strict();
const resolution = z.object({ id, outcome: z.enum(['fixed', 'accepted', 'unresolved']), rationale: text,
  evidenceSha256: digest.optional(), riskOwner: id.optional() }).strict();

export const createSchema = z.object({
  runId: id, title: z.string().trim().min(3).max(200), authorization: text,
  scope: text, exclusions: text, authorized: z.literal(true),
}).strict();
const stages = z.discriminatedUnion('step', [
  z.object({ step: z.literal(1), ...common, build: z.enum(['passed', 'failed', 'not_run']),
    tests: z.enum(['passed', 'failed', 'not_run']), coveragePercent: z.number().min(0).max(100).nullable() }).strict(),
  z.object({ step: z.literal(2), ...common, components: text, dependencies: text, integrations: text,
    sbom: z.enum(['provided', 'not_available']) }).strict(),
  z.object({ step: z.literal(3), ...common, assets: text, trustBoundaries: text, threats: text, invariants: text }).strict(),
  z.object({ step: z.literal(4), ...common, workerBundle:workerBundleSchema.optional(), importedCandidates: z.array(candidate).max(250),
    coverage: z.object({ sast: z.enum(['completed', 'limited', 'not_run']), sca: z.enum(['completed', 'limited', 'not_run']),
      secrets: z.enum(['completed', 'limited', 'not_run']), iac: z.enum(['completed', 'limited', 'not_run']) }).strict() }).strict(),
  z.object({ step: z.literal(5), ...common, reviews: z.array(review).max(1200), humanReviewed: z.literal(true) }).strict(),
  z.object({ step: z.literal(6), ...common, discoveredCandidates:z.array(candidate).max(250).optional(), labAuthorization: text, labMode: z.enum(['isolated_authorized_lab', 'not_run']),
    validations: z.array(validation).max(1200) }).strict(),
  z.object({ step: z.literal(7), ...common, peerReviewer: id, peerReviewed: z.boolean(),
    reportSummary: text, remediationPlan: text }).strict(),
  z.object({ step: z.literal(8), ...common, discoveredCandidates:z.array(candidate).max(250).optional(), retestWorkerBundle:workerBundleSchema.optional(), retestRunId: id.nullable(),
    resolutions: z.array(resolution).max(1200), riskAcknowledged: z.literal(true) }).strict(),
]);
export const advanceSchema = z.object({ revision: z.number().int().min(0).max(7), stage: stages }).strict();
export type CreateInput = z.infer<typeof createSchema>;
export type AdvanceInput = z.infer<typeof advanceSchema>;

export function stableJson(value: unknown): string {
  return JSON.stringify(value, (_k, v) => v && typeof v === 'object' && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]])) : v);
}
export function sha(value: unknown): string {
  return crypto.createHash('sha256').update(stableJson(value)).digest('hex');
}
export function baselineFrom(run: VerificationRun): Baseline {
  if (run.isSampleFixture || !['zip', 'folder', 'github'].includes(run.inputMethod) ||
      !digest.safeParse(run.archiveSha256).success || !digest.safeParse(run.scannedManifestSha256).success ||
      run.filesScanned < 1 || (run.inputMethod === 'github' && !/^[a-f0-9]{40}$/i.test(run.targetMetadata?.githubCommitSha ?? '')))
    return fail('An actual ZIP, folder, or commit-pinned GitHub source scan is required. Samples and URL-only scans are not audit baselines.');
  if (run.findings.length > 950) fail('Baseline exceeds the engagement finding limit; narrow the authorized scope.');
  return {
    runId: run.id, version: run.projectVersion, archiveSha256: run.archiveSha256,
    manifestSha256: run.scannedManifestSha256, commitSha: run.targetMetadata?.githubCommitSha,
    filesScanned: run.filesScanned, filesSkipped: run.filesSkipped, skippedPaths: [...run.skippedPaths],
    rules: [...run.rulesRun], agentScope: [...run.selectedScope], limitations: [...run.limitations], createdAt: run.createdAt,
    candidates: run.findings.map(f => ({ id: f.id, source: 'VeriTask native scanner (candidate)', rule: f.rule,
      severity: f.severity, path: f.path, line: f.line, title: f.title, impact: f.impact, remediation: f.recommendedFix })),
  };
}
export function createEngagement(userId: string, run: VerificationRun, input: CreateInput): Engagement {
  if (run.userId !== userId || run.id !== input.runId) fail('Source scan not found.');
  const baseline = baselineFrom(run);
  return { id: crypto.randomUUID(), userId, projectId: run.projectId, title: input.title,
    authorization: input.authorization, scope: input.scope, exclusions: input.exclusions, baseline,
    candidates: baseline.candidates, stages: [], revision: 0, createdAt: new Date().toISOString() };
}
function completedEvidence(artifacts: z.infer<typeof artifact>[], evidenceSha?: string, target?: string) {
  return artifacts.some(a => a.status === 'completed' && (!evidenceSha || a.sha256 === evidenceSha) && (!target || a.targetSha256 === target));
}
function cover(ids: string[], rows: { id: string }[], label: string) {
  const actual = new Set(rows.map(r => r.id));
  if (actual.size !== rows.length || actual.size !== ids.length || ids.some(i => !actual.has(i)))
    fail(label + ' must contain exactly one entry for every required finding ID.');
}
function envelope(report: AuditReport): ReportEnvelope {
  const sha256 = sha(report);
  const pem = process.env.VERITASK_AUDIT_SIGNING_PRIVATE_KEY;
  if (!pem) return { report, sha256, signature: null };
  const key = crypto.createPrivateKey(pem.replace(/\\n/g, '\n'));
  if (key.asymmetricKeyType !== 'ed25519') fail('Audit signing key must be Ed25519.');
  return { report, sha256, signature: { algorithm: 'Ed25519',
    publicKey: crypto.createPublicKey(key).export({ type: 'spki', format: 'pem' }).toString(),
    value: crypto.sign(null, Buffer.from(sha256, 'hex'), key).toString('base64') } };
}
export function verifyEnvelope(value: ReportEnvelope, trustedPublicKey: string): boolean {
  try {
    if (sha(value.report) !== value.sha256 || !value.signature || value.signature.algorithm !== 'Ed25519') return false;
    const key = crypto.createPublicKey(trustedPublicKey);
    return key.asymmetricKeyType === 'ed25519' && crypto.verify(null, Buffer.from(value.sha256, 'hex'),
      key, Buffer.from(value.signature.value, 'base64'));
  } catch { return false; }
}

export function advanceEngagement(current: Engagement, actor: string, input: AdvanceInput, retest?: VerificationRun): Engagement {
  if (current.userId !== actor) fail('Engagement not found.');
  if (current.report || input.revision !== current.revision || input.stage.step !== current.stages.length + 1)
    fail('Revision conflict or invalid stage order; reload the engagement.');
  const s = input.stage;
  const next = structuredClone(current);
  const baselineTarget = current.baseline.archiveSha256;
  let revised: Baseline | undefined;
  if (s.step === 8 && s.retestRunId) {
    if (!retest || retest.id !== s.retestRunId || retest.userId !== actor || retest.projectId !== current.projectId)
      fail('Retest must be a source scan from the same authorized project.');
    revised = baselineFrom(retest!);
    if (revised.runId === current.baseline.runId || revised.archiveSha256 === baselineTarget ||
        revised.manifestSha256 === current.baseline.manifestSha256 || revised.createdAt <= current.baseline.createdAt ||
        stableJson([...revised.agentScope].sort()) !== stableJson([...current.baseline.agentScope].sort()))
      fail('Retest must pin a newer changed artifact and the same scanner agent scope.');
  }
  if (s.artifacts.some(a => a.targetSha256 !== baselineTarget && a.targetSha256 !== revised?.archiveSha256))
    fail('Every evidence artifact must reference the exact baseline or approved retest archive SHA-256.');
  if((s.step===6||s.step===8)&&s.discoveredCandidates?.length){
    if(new Set(s.discoveredCandidates.map(c=>c.id)).size!==s.discoveredCandidates.length||
       s.discoveredCandidates.some(c=>!s.artifacts.some(a=>a.status==='completed'&&a.tool===c.source)))
      fail('Later-stage candidates require distinct IDs and matching completed evidence.');
  }
  switch (s.step) {
    case 1:
      for (const [kind, needed] of [['build', s.build !== 'not_run'], ['tests', s.tests !== 'not_run'], ['coverage', s.coveragePercent !== null]] as const)
        if (needed && !s.artifacts.some(a => a.kind === kind && a.status === 'completed')) fail('Reported '+kind+' requires completed evidence of that kind.');
      break;
    case 2:
      if (s.sbom === 'provided' && !s.artifacts.some(a => a.kind === 'sbom' && a.status === 'completed')) fail('SBOM requires completed evidence.');
      break;
    case 4: {
      if (s.workerBundle) {
        const b=s.workerBundle;
        if(!verifyBundleIntegrity(b,baselineTarget))fail('Worker bundle digest or version mismatch.');
        for(const a of b.payload.artifacts)if(!s.artifacts.some(x=>stableJson(x)===stableJson(a)))fail('Every worker artifact must be retained in phase 4.');
        for(const c of b.payload.importedCandidates)if(!s.importedCandidates.some(x=>stableJson(x)===stableJson(c)))fail('Every worker candidate must be retained for review.');
        for(const [kind,state] of Object.entries(b.payload.coverage))if(state!=='completed'&&s.coverage[kind as keyof typeof s.coverage]==='completed')fail('Worker did not complete '+kind+'; use limited coverage or omit the bundle.');
      }
      for (const [kind, status] of Object.entries(s.coverage))
        if (status === 'completed' && !s.artifacts.some(a => a.kind === kind && a.status === 'completed'))
          fail('Completed '+kind+' coverage requires matching tool evidence of that kind.');
      if ((s.importedCandidates.length || Object.values(s.coverage).includes('completed')) && !completedEvidence(s.artifacts))
        fail('Imported findings or completed tool coverage require completed artifact evidence.');
      if (s.importedCandidates.some(c => !s.artifacts.some(a => a.status === 'completed' && a.tool === c.source)))
        fail('Each imported finding source must name a matching completed tool artifact.');
      next.candidates.push(...s.importedCandidates);
      if (new Set(next.candidates.map(c => c.id)).size !== next.candidates.length) fail('Duplicate finding ID.');
      break;
    }
    case 5:
      cover(next.candidates.map(c => c.id), s.reviews, 'Review');
      for (const r of s.reviews) if (r.disposition !== 'unresolved' && (!r.evidenceSha256 || !completedEvidence(s.artifacts, r.evidenceSha256)))
        fail('Every confirmed or dismissed finding requires a completed review evidence reference.');
      break;
    case 6: {
      const reviews = current.stages[4].payload.reviews as z.infer<typeof review>[];
      cover(reviews.filter(r => r.disposition === 'confirmed').map(r => r.id), s.validations, 'Validation');
      for (const v of s.validations) if (v.outcome === 'reproduced' || v.outcome === 'not_reproduced') {
        if (s.labMode !== 'isolated_authorized_lab' || !v.evidenceSha256 || !completedEvidence(s.artifacts, v.evidenceSha256))
          fail('Reproduction results require authorized isolated-lab mode and completed matching evidence.');
      }
      break;
    }
    case 7:
      if (s.peerReviewed && (s.peerReviewer.toLowerCase() === s.reviewer.toLowerCase() || !completedEvidence(s.artifacts)))
        fail('Peer review requires a distinct reviewer name and completed review evidence (identity is uploader-attested).');
      break;
    case 8: {
      if(s.retestWorkerBundle) {
        if(!revised||!verifyBundleIntegrity(s.retestWorkerBundle,revised.archiveSha256))fail('Retest worker bundle must match the changed baseline.');
        for(const a of s.retestWorkerBundle.payload.artifacts)if(!s.artifacts.some(x=>stableJson(x)===stableJson(a)))fail('Every retest worker artifact must be retained.');
      }
      const reviews = current.stages[4].payload.reviews as z.infer<typeof review>[];
      cover(reviews.filter(r => r.disposition !== 'false_positive').map(r => r.id), s.resolutions, 'Resolution');
      for (const r of s.resolutions) {
        if (r.outcome === 'fixed' && (!revised || !r.evidenceSha256 || !completedEvidence(s.artifacts, r.evidenceSha256, revised.archiveSha256)))
          fail('A fixed finding requires a changed source baseline and completed finding-specific retest evidence.');
        if (r.outcome === 'accepted' && !r.riskOwner) fail('Accepted residual risk requires an accountable owner.');
        if (r.outcome === 'fixed') {
          const original = current.candidates.find(c => c.id === r.id)!;
          if (revised!.candidates.some(c => c.rule === original.rule && c.path === original.path))
            fail('A matching native scanner candidate persists in the retest; review it instead of marking fixed.');
        }
      }
      break;
    }
  }
  const payload: Record<string, unknown> = { ...s, ...(revised ? { retestBaseline: revised } : {}) };
  const unsigned = { step: s.step, completedAt: new Date().toISOString(), submittedBy: actor,
    previousHash: current.stages.at(-1)?.hash ?? sha({ baseline: current.baseline, authorization: current.authorization,
      scope: current.scope, exclusions: current.exclusions }), payload };
  const record: StageRecord = { ...unsigned, hash: sha(unsigned) };
  next.stages.push(record);
  next.revision++;
  if (s.step === 8) {
    const p = next.stages.map(r => r.payload);
    const limitations = [...next.baseline.limitations,
      'External evidence digests, reviewer identities and outcomes are submitter-attested; VeriTask does not independently authenticate their contents.',
      'A scoped review is not a certification, exhaustive penetration test, or guarantee of security.'];
    let limited = false;
    const limit = (condition: boolean, note: string) => { if (condition) { limited = true; limitations.push(note); } };
    limit(next.baseline.filesSkipped > 0, 'Baseline excludes or skips source files.');
    limit(p[0].build !== 'passed' || p[0].tests !== 'passed', 'Passing build and test evidence is incomplete.');
    limit(p[0].coveragePercent === null, 'Test coverage was not supplied; no universal coverage threshold is assumed.');
    limit(p[1].sbom !== 'provided', 'SBOM was not available.');
    limit(!completedEvidence((p[2].artifacts as z.infer<typeof artifact>[]).filter(a => a.kind === 'threat_model')), 'Threat model has no completed external evidence reference.');
    limit(Object.values(p[3].coverage as Record<string, string>).some(v => v !== 'completed'), 'Static/tool coverage is limited or not run.');
    limit((p[4].reviews as z.infer<typeof review>[]).some(r => r.disposition === 'unresolved'), 'Unresolved candidates remain.');
    limit((p[5].validations as z.infer<typeof validation>[]).some(v => v.outcome !== 'reproduced'), 'One or more confirmed findings lack successful reproduction.');
    limit(p[5].labMode === 'not_run', 'Isolated dynamic validation was not run.');
    limit(!completedEvidence((p[5].artifacts as z.infer<typeof artifact>[]).filter(a=>a.kind==='lab')), 'No completed isolated-lab artifact was supplied.');
    limit(Boolean(s.retestWorkerBundle?.payload.importedCandidates.length), 'Retest worker contains candidates requiring separate review.');
    limit(Boolean((p[5].discoveredCandidates as unknown[]|undefined)?.length)||(s.discoveredCandidates?.length??0)>0,'New lab or retest candidates require another review before approval.');
    const initialPack=workerBundleSchema.safeParse(p[3].workerBundle);
    limit(initialPack.success&&(initialPack.data.payload.runs.length!==5||initialPack.data.payload.runs.some(x=>x.status!=='completed')), 'Some isolated worker tools were incomplete or omitted.');
    limit(Boolean(s.retestWorkerBundle&&(s.retestWorkerBundle.payload.runs.length!==5||s.retestWorkerBundle.payload.runs.some(x=>x.status!=='completed'))),'Retest worker coverage is incomplete.');
    limit(p[6].peerReviewed !== true, 'Independent peer review is not attested.');
    limit(s.resolutions.some(r => r.outcome !== 'fixed'), 'Residual findings or accepted risks remain.');
    limit(Boolean(revised?.candidates.length), 'Retest contains scanner candidates requiring separate review.');
    limit(next.stages.some(r => (r.payload.artifacts as z.infer<typeof artifact>[]).some(a => a.status !== 'completed')), 'Some evidence collection attempts failed or were not run.');
    const report: AuditReport = { schema: 'veritask-security-audit-v1', engagementId: next.id, projectId: next.projectId,
      title: next.title, baseline: next.baseline, authorization: next.authorization, scope: next.scope,
      exclusions: next.exclusions, stages: next.stages, candidates: next.candidates,
      status: limited ? 'limited_review' : 'evidence_review_complete', limitations, issuedAt: record.completedAt };
    next.report = envelope(report);
  }
  return next;
}
