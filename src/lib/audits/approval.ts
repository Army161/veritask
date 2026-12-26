import crypto from 'node:crypto';
import {z} from 'zod';
import type { Artifact, Engagement, ReportEnvelope, Baseline } from './model';
import { fingerprint, hashCanonical, trustedKeys, verifyWorker, workerBundleSchema } from './worker';
import { verifyEnvelope, sha, AuditError } from './workflow';

export const POLICY='veritask-scoped-assurance-v1';
const digest=z.string().regex(/^[a-f0-9]{64}$/);
const reviewStatementSchema=z.object({schema:z.literal('veritask-reviewer-approval-v1'),policy:z.literal(POLICY),
  engagementId:z.string().uuid(),reportSha256:digest,targetSha256:digest,scopeSha256:digest,
  reviewerKeyId:digest,reviewedAt:z.string().datetime({offset:true}),decision:z.literal('approve_scoped_version')}).strict();
export type ReviewStatement=z.infer<typeof reviewStatementSchema>;
export const reviewerProofSchema=z.object({statement:reviewStatementSchema,sha256:digest,signature:z.string().min(1).max(120)}).strict();
export type ReviewerProof=z.infer<typeof reviewerProofSchema>;
export const issueSchema=z.object({reviewerProof:reviewerProofSchema,publicConsent:z.literal(true)}).strict();
export function finalTarget(envelope:ReportEnvelope):Baseline {
  return (envelope.report.stages[7]?.payload.retestBaseline as Baseline|undefined)??envelope.report.baseline;
}
export function reviewStatementFor(envelope:ReportEnvelope,reviewerKeyId:string,reviewedAt:string):ReviewStatement {
  if(hashCanonical(envelope.report)!==envelope.sha256)throw new Error('Report digest mismatch');
  return reviewStatementSchema.parse({schema:'veritask-reviewer-approval-v1',policy:POLICY,engagementId:envelope.report.engagementId,
    reportSha256:envelope.sha256,targetSha256:finalTarget(envelope).archiveSha256,
    scopeSha256:hashCanonical({scope:envelope.report.scope,exclusions:envelope.report.exclusions}),
    reviewerKeyId,reviewedAt,decision:'approve_scoped_version'});
}
export interface ApprovalStatement {
  schema:'veritask-approval-v1'; policy:typeof POLICY; id:string; issuer:'VeriTask Security';
  claim:'Scoped source security audit approved'; version:string; archiveSha256:string; manifestSha256:string;
  commitSha?:string; reportSha256:string; scopeSha256:string; reviewerKeyId:string; reviewerProofSha256:string;
  workerKeyId:string; issuerKeyId:string; issuedAt:string; expiresAt:string;
  limitation:'Version- and scope-specific VeriTask assurance; not accredited certification or a guarantee of security.';
}
export interface ApprovalRecord {statement:ApprovalStatement;sha256:string;signature:string;revokedAt?:string;reviewerProof?:ReviewerProof;}
export interface ApprovalConfig { enabled:boolean; policyAuthorization:string; workerKeys:Map<string,string>; reviewerKeys:Map<string,string>;
  reportPublicKey:string; issuerPublicKey:string; issuerPrivateKey?:string; }
export function approvalConfig():ApprovalConfig{
  return { enabled:process.env.VERITASK_APPROVAL_ENABLED==='1',policyAuthorization:process.env.VERITASK_APPROVAL_AUTHORIZATION_REFERENCE??'',
    workerKeys:trustedKeys(process.env.VERITASK_TRUSTED_WORKER_PUBLIC_KEYS),reviewerKeys:trustedKeys(process.env.VERITASK_TRUSTED_REVIEWER_PUBLIC_KEYS),
    reportPublicKey:process.env.VERITASK_AUDIT_TRUSTED_PUBLIC_KEY??'',issuerPublicKey:process.env.VERITASK_APPROVAL_TRUSTED_PUBLIC_KEY??'',
    issuerPrivateKey:process.env.VERITASK_APPROVAL_SIGNING_PRIVATE_KEY?.replace(/\\n/g,'\n')};
}
function completed(v:unknown,kind:string,target:string){return Array.isArray(v)&&(v as Artifact[]).some(a=>a.kind===kind&&a.status==='completed'&&a.targetSha256===target);}
const epoch=(s:string)=>Date.parse(s);
function verifyLedger(e:ReportEnvelope):boolean{
  const r=e.report;
  if(r.stages.length!==8)return false;
  let prev=sha({baseline:r.baseline,authorization:r.authorization,scope:r.scope,exclusions:r.exclusions});
  for(let i=0;i<8;i++){
    const {hash,...record}=r.stages[i];
    if(record.step!==i+1||record.previousHash!==prev||sha(record)!==hash)return false;
    prev=hash;
  }
  return true;
}
export function approvalBlockers(audit:Engagement,config:ApprovalConfig,now=Date.now()):string[]{
  const problems:string[]=[];
  const block=(condition:boolean,message:string)=>{if(condition)problems.push(message);};
  block(!config.enabled,'Issuance is disabled pending company authorization.');
  block(!config.policyAuthorization.trim(),'Written company policy/qualified review authorization is not configured.');
  block(!config.issuerPrivateKey||!config.issuerPublicKey,'Dedicated approval signing and trusted verification keys are not configured.');
  block(!config.reportPublicKey,'A separately trusted report verification key is required.');
  block(!config.reviewerKeys.size,'Independent reviewer public keys have not been enrolled.');
  block(!config.workerKeys.size,'Trusted worker public keys have not been enrolled.');
  if(audit.approval)problems.push('An approval has already been issued for this engagement. Start a new engagement for renewal.');
  const e=audit.report;
  if(!e||audit.revision!==8){problems.push('Finalize all eight audit stages first.');return problems;}
  const r=e.report,p=r.stages.map(s=>s.payload);
  block(r.status!=='evidence_review_complete','The report is limited or has unresolved risks.');
  block(r.engagementId!==audit.id||r.projectId!==audit.projectId||!verifyLedger(e),'Report evidence ledger or engagement identity failed verification.');
  block(!verifyEnvelope(e,config.reportPublicKey.replace(/\\n/g,'\n')),'Report signature is absent or not trusted.');
  block(!Number.isFinite(epoch(r.issuedAt))||epoch(r.issuedAt)>now+300_000||now-epoch(r.issuedAt)>30*86400000,'Final report must be recent (within 30 days).');
  if(p.length!==8)return problems;
  const baseline=r.baseline, target=finalTarget(e);
  block(baseline.filesSkipped!==0||target.filesSkipped!==0,'Unreviewed skipped source files remain.');
  block(p[0].build!=='passed'||p[0].tests!=='passed'||typeof p[0].coveragePercent!=='number','Build, tests and measured coverage are required.');
  block(!completed(p[0].artifacts,'build',baseline.archiveSha256)||!completed(p[0].artifacts,'tests',baseline.archiveSha256)||!completed(p[0].artifacts,'coverage',baseline.archiveSha256),'Build/test/coverage evidence references are missing.');
  block(!completed(p[1].artifacts,'sbom',baseline.archiveSha256),'SBOM evidence is missing.');
  block(!completed(p[2].artifacts,'threat_model',baseline.archiveSha256),'Threat model evidence is missing.');
  const workerCheck=(input:unknown,digestValue:string,when:string)=>{
    const parsed=workerBundleSchema.safeParse(input);
    if(!parsed.success)return null;
    const b=parsed.data;
    if(!verifyWorker(b,config.workerKeys)||b.payload.targetSha256!==digestValue||
      b.payload.runs.length!==5||b.payload.runs.some(x=>x.status!=='completed')||
      Object.values(b.payload.coverage).some(x=>x!=='completed')||
      !Number.isFinite(epoch(b.payload.createdAt))||epoch(b.payload.createdAt)>epoch(when)+300_000||now-epoch(b.payload.createdAt)>30*86400000)return null;
    return b;
  };
  const worker=workerCheck(p[3].workerBundle,baseline.archiveSha256,r.stages[3].completedAt);
  block(!worker,'A recent trusted worker bundle must contain all five successful, version-pinned tool outputs.');
  if(worker){
    block(!worker.payload.artifacts.every(a=>(p[3].artifacts as Artifact[]).some(x=>hashCanonical(x)===hashCanonical(a))), 'Worker artifacts were not preserved in stage 4.');
    block(!worker.payload.artifacts.some(a=>a.kind==='sbom'&&(p[1].artifacts as Artifact[]).some(x=>x.sha256===a.sha256&&x.kind==='sbom')),'Stage 2 SBOM must match the trusted Syft output.');
    block(!worker.payload.importedCandidates.every(c=>r.candidates.some(x=>hashCanonical(x)===hashCanonical(c))), 'A worker candidate is missing from the reviewed findings.');
  }
  block(p[4].humanReviewed!==true,'Human triage is required.');
  block(p[5].labMode!=='isolated_authorized_lab'||!completed(p[5].artifacts,'lab',baseline.archiveSha256),'Authorized isolated-lab evidence is required even when no findings were recorded.');
  block(Boolean((p[5].discoveredCandidates as unknown[]|undefined)?.length)||Boolean((p[7].discoveredCandidates as unknown[]|undefined)?.length),'New lab or retest candidates remain unreviewed.');
  block(p[6].peerReviewed!==true||!completed(p[6].artifacts,'peer_review',baseline.archiveSha256),'Independent peer-review evidence is required.');
  const dispositions=p[7].resolutions as {outcome:string}[];
  block(!Array.isArray(dispositions)||dispositions.some(x=>x.outcome!=='fixed'),'Every non-dismissed finding must be fixed; accepted or unresolved risk cannot receive this seal.');
  if(target.archiveSha256!==baseline.archiveSha256){
    const retest=workerCheck(p[7].retestWorkerBundle,target.archiveSha256,r.stages[7].completedAt);
    block(!retest||Boolean(retest?.payload.importedCandidates.length)||target.candidates.length>0,'Changed source must have a complete trusted retest worker bundle and no new/unreviewed scanner candidates.');
    block(!completed(p[7].artifacts,'build',target.archiveSha256)||!completed(p[7].artifacts,'tests',target.archiveSha256)||!completed(p[7].artifacts,'lab',target.archiveSha256),'Retest build, tests and authorized lab evidence must cover the exact final artifact.');
  }
  return problems;
}
export function issueApproval(audit:Engagement,input:z.infer<typeof issueSchema>,config:ApprovalConfig,now=Date.now()):ApprovalRecord{
  issueSchema.parse(input);
  const blockers=approvalBlockers(audit,config,now);
  if(blockers.length)throw new AuditError(blockers.join(' '));
  const e=audit.report!,proof=input.reviewerProof;
  const expected=reviewStatementFor(e,proof.statement.reviewerKeyId,proof.statement.reviewedAt);
  const trusted=config.reviewerKeys.get(proof.statement.reviewerKeyId);
  const worker=workerBundleSchema.parse(e.report.stages[3].payload.workerBundle);
  const retest=workerBundleSchema.safeParse(e.report.stages[7].payload.retestWorkerBundle);
  const issuer=crypto.createPrivateKey(config.issuerPrivateKey!);
  const issuerId=fingerprint(issuer);
  const reportKeyId=fingerprint(config.reportPublicKey);
  if(issuerId!==fingerprint(config.issuerPublicKey)||issuerId===reportKeyId||config.workerKeys.has(reportKeyId)||config.reviewerKeys.has(reportKeyId)||
     issuerId===worker.keyId||config.workerKeys.has(issuerId)||config.reviewerKeys.has(issuerId)||
     proof.statement.reviewerKeyId===fingerprint(config.reportPublicKey)||config.workerKeys.has(proof.statement.reviewerKeyId)||
     (retest.success&&retest.data.keyId===proof.statement.reviewerKeyId))throw new AuditError('Approval, reviewer, worker and report trust keys must be separate.');
  if(!trusted||proof.sha256!==hashCanonical(proof.statement)||hashCanonical(expected)!==proof.sha256||
    epoch(proof.statement.reviewedAt)<epoch(e.report.issuedAt)||epoch(proof.statement.reviewedAt)>now+300_000||
    now-epoch(proof.statement.reviewedAt)>7*86400000||
    !crypto.verify(null,Buffer.from(proof.sha256,'hex'),crypto.createPublicKey(trusted.replace(/\\n/g,'\n')),Buffer.from(proof.signature,'base64')))
    throw new AuditError('Reviewer authorization signature is invalid, stale, or not bound to this final report.');
  const target=finalTarget(e);
  const statement:ApprovalStatement={schema:'veritask-approval-v1',policy:POLICY,id:crypto.randomUUID(),issuer:'VeriTask Security',
    claim:'Scoped source security audit approved',version:target.version,archiveSha256:target.archiveSha256,manifestSha256:target.manifestSha256,
    ...(target.commitSha?{commitSha:target.commitSha}:{}),reportSha256:e.sha256,scopeSha256:expected.scopeSha256,
    reviewerKeyId:proof.statement.reviewerKeyId,reviewerProofSha256:proof.sha256,workerKeyId:worker.keyId!,issuerKeyId:issuerId,
    issuedAt:new Date(now).toISOString(),expiresAt:new Date(now+90*86400000).toISOString(),
    limitation:'Version- and scope-specific VeriTask assurance; not accredited certification or a guarantee of security.'};
  const sha256=hashCanonical(statement);
  return {statement,sha256,signature:crypto.sign(null,Buffer.from(sha256,'hex'),issuer).toString('base64'),reviewerProof:proof};
}
export function verifyApproval(record:ApprovalRecord,publicPem:string,now=Date.now()):'active'|'expired'|'revoked'|'invalid'{
  try{
    if(record.statement.schema!=='veritask-approval-v1'||record.statement.policy!==POLICY||
      record.statement.issuerKeyId!==fingerprint(publicPem)||hashCanonical(record.statement)!==record.sha256||
      !crypto.verify(null,Buffer.from(record.sha256,'hex'),crypto.createPublicKey(publicPem.replace(/\\n/g,'\n')),Buffer.from(record.signature,'base64')))return 'invalid';
    if(record.revokedAt)return 'revoked';
    if(!Number.isFinite(epoch(record.statement.expiresAt))||epoch(record.statement.issuedAt)>now+300_000)return 'invalid';
    return epoch(record.statement.expiresAt)<=now?'expired':'active';
  }catch{return 'invalid';}
}
