import crypto from 'node:crypto';
import { z } from 'zod';

const digest = z.string().regex(/^[a-f0-9]{64}$/);
const id = z.string().min(1).max(200);
const text = z.string().min(1).max(4000);
const kinds = ['sast','sca','secrets','iac','sbom'] as const;
const tools = { opengrep:'sast','osv-scanner':'sca',gitleaks:'secrets',trivy:'iac',syft:'sbom' } as const;
const status = z.enum(['completed','failed','not_run']);
const coverageStatus=z.enum(['completed','limited','not_run']);
const artifact = z.object({kind:z.enum(kinds),label:text,sha256:digest,targetSha256:digest,tool:id,version:id,status}).strict();
const candidate = z.object({id,source:id,rule:id,severity:z.enum(['critical','high','medium','low']),path:z.string().min(1).max(1000),
  line:z.number().int().positive().nullable(),title:text,impact:text,remediation:text}).strict();
export const workerPayloadSchema = z.object({
  schema:z.literal('veritask-worker-v1'),targetSha256:digest,createdAt:z.string().datetime({offset:true}),
  archiveFiles:z.number().int().min(1).max(20000),archiveBytes:z.number().int().min(0).max(200*1024*1024),
  runs:z.array(z.object({tool:z.enum(['opengrep','osv-scanner','gitleaks','trivy','syft']),kind:z.enum(kinds),version:id,
    binarySha256:digest.nullable(),configSha256:digest,status,exitCode:z.number().int().nullable(),elapsedMs:z.number().int().min(0).max(1_000_000),outputSha256:digest.nullable(),note:text}).strict()).min(1).max(5),
  artifacts:z.array(artifact).max(5),importedCandidates:z.array(candidate).max(250),
  coverage:z.object({sast:coverageStatus,sca:coverageStatus,secrets:coverageStatus,iac:coverageStatus}).strict(),
}).strict().superRefine((p,ctx)=>{
  const err=(message:string)=>ctx.addIssue({code:'custom',message});
  if(new Set(p.runs.map(r=>r.tool)).size!==p.runs.length)err('Duplicate worker tool');
  if(new Set(p.importedCandidates.map(c=>c.id)).size!==p.importedCandidates.length)err('Duplicate worker finding ID');
  for(const r of p.runs){
    if(tools[r.tool]!==r.kind)err('Worker category mismatch');
    const matching=p.artifacts.filter(a=>a.tool===r.tool);
    if(r.status==='completed'){
      if(!r.binarySha256||!r.outputSha256||!([0,1].includes(r.exitCode??-1))||matching.length!==1||
        matching.some(a=>a.status!=='completed'||a.kind!==r.kind||a.version!==r.version||a.sha256!==r.outputSha256||a.targetSha256!==p.targetSha256))
        err('Completed tool requires matching output, exit code, binary pin and exact target');
      if(r.exitCode===1&&!['osv-scanner','gitleaks'].includes(r.tool))err('Unexpected success exit code');
    }else if(matching.length)err('Failed or omitted tools cannot supply completed artifacts');
  }
  for(const a of p.artifacts)if(!p.runs.some(r=>r.tool===a.tool&&r.status==='completed'))err('Orphan worker artifact');
  for(const c of p.importedCandidates)if(!p.runs.some(r=>r.tool===c.source&&r.status==='completed'&&r.kind!=='sbom'))err('Orphan worker candidate');
  for(const [kind,state]of Object.entries(p.coverage)){
    const r=p.runs.find(r=>r.kind===kind);
    const expected=!r?'not_run':r.status==='completed'?'completed':'limited';
    if(expected!==state)err('Worker coverage does not match execution status');
  }
});
export type WorkerPayload=z.infer<typeof workerPayloadSchema>;
export const workerBundleSchema=z.object({payload:workerPayloadSchema,sha256:digest,keyId:digest.nullable(),signature:z.string().max(120).nullable()}).strict();
export type WorkerBundle=z.infer<typeof workerBundleSchema>;
export function canonical(value:unknown):string{
  return JSON.stringify(value,(_k,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
}
export function hashCanonical(v:unknown){return crypto.createHash('sha256').update(canonical(v)).digest('hex');}
export function fingerprint(pem:string|crypto.KeyObject):string{
  const k=typeof pem==='string'?crypto.createPublicKey(pem.replace(/\\n/g,'\n')):pem.type==='public'?pem:crypto.createPublicKey(pem);
  if(k.asymmetricKeyType!=='ed25519')throw new Error('Only Ed25519 keys are supported');
  return crypto.createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
}
export function signWorker(payload:WorkerPayload,privatePem?:string):WorkerBundle{
  const checked=workerPayloadSchema.parse(payload),sha256=hashCanonical(checked);
  if(!privatePem)return{payload:checked,sha256,keyId:null,signature:null};
  const key=crypto.createPrivateKey(privatePem);
  return {payload:checked,sha256,keyId:fingerprint(key),signature:crypto.sign(null,Buffer.from(sha256,'hex'),key).toString('base64')};
}
export function trustedKeys(env:string|undefined):Map<string,string>{
  const keys=new Map<string,string>();
  if(!env)return keys;
  const list=JSON.parse(env);
  if(!Array.isArray(list)||list.length>50||list.some(v=>typeof v!=='string'))throw new Error('Trusted keys must be a JSON array of Ed25519 public PEMs');
  for(const pem of list)keys.set(fingerprint(pem),pem);
  return keys;
}
export function verifyWorker(bundle:WorkerBundle,keys:Map<string,string>):boolean{
  try{
    const b=workerBundleSchema.parse(bundle);
    if(!b.keyId||!b.signature||!keys.has(b.keyId)||hashCanonical(b.payload)!==b.sha256)return false;
    return crypto.verify(null,Buffer.from(b.sha256,'hex'),crypto.createPublicKey(keys.get(b.keyId)!.replace(/\\n/g,'\n')),Buffer.from(b.signature,'base64'));
  }catch{return false;}
}
export function verifyBundleIntegrity(bundle:WorkerBundle,target:string):boolean{
  return bundle.payload.targetSha256===target&&hashCanonical(bundle.payload)===bundle.sha256&&
    (bundle.keyId===null)===(bundle.signature===null);
}
