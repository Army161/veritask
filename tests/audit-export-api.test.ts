import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import JSZip from 'jszip';
const cwd=process.cwd(),temp=fs.mkdtempSync(path.join(os.tmpdir(),'veritask-export-api-'));
async function main(){
  process.chdir(temp);process.env.VERITASK_FORCE_LOCAL_DB='1';
  const store=await import('../src/lib/store'),{scanZipBuffer}=await import('../src/lib/scanner');
  const {GET}=await import('../src/app/api/runs/[id]/export/route');
  const {GET:auditGet}=await import('../src/app/api/security-audits/[id]/export/route');
  const own=await store.createUser({fullName:'Test Owner',email:'owner@example.invalid',passwordHash:'synthetic'});
  const other=await store.createUser({fullName:'Other',email:'other@example.invalid',passwordHash:'synthetic'});
  const p=await store.upsertProjectForUser(own.id,'Fixture','Web App');
  const zip=new JSZip();zip.file('index.js','export const x=1;\n');
  const run=await scanZipBuffer(await zip.generateAsync({type:'nodebuffer'}),{userId:own.id,projectId:p.id,projectName:p.name,inputMethod:'zip'});
  await store.saveRun(run);
  const ownKey=(await store.createApiKeyForUser(own.id,'test')).plaintextKey;
  const otherKey=(await store.createApiKeyForUser(other.id,'test')).plaintextKey;
  const req=(key:string,f:string,route='runs')=>new Request('http://localhost/api/'+route+'/'+run.id+'/export?format='+f,{headers:{authorization:'Bearer '+key}});
  const ctx={params:Promise.resolve({id:run.id})};
  assert.equal((await GET(req(otherKey,'pdf'),ctx)).status,404);
  assert.equal((await GET(req('invalid','pdf'),ctx)).status,401);
  assert.equal((await GET(req(ownKey,'exe'),ctx)).status,400);
  const ok=await GET(req(ownKey,'pdf'),ctx);assert.equal(ok.status,200);assert.equal(ok.headers.get('content-type'),'application/pdf');
  assert.equal(Buffer.from(await ok.arrayBuffer()).subarray(0,4).toString(),'%PDF');
  const audit=await store.startSecurityAudit(own.id,{runId:run.id,title:'Test',authorization:'test',scope:'test',exclusions:'test',authorized:true});
  const auditCtx={params:Promise.resolve({id:audit.id})};
  assert.equal((await auditGet(req(otherKey,'pdf','security-audits'),auditCtx)).status,404);
  assert.equal((await auditGet(req(ownKey,'pdf','security-audits'),auditCtx)).status,404);
  // Await the serialized best-effort API-key timestamp writes before cleanup.
  await store.appendAudit(own.id,'qa.finished','test','test','synthetic');
  console.log('PASS export API authentication, cross-tenant denial, unfinished audit denial, MIME and real PDF bytes');
}
main().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>{process.chdir(cwd);fs.rmSync(temp,{recursive:true,force:true});});
