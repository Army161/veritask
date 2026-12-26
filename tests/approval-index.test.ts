import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
const root=process.cwd(),tmp=fs.mkdtempSync(path.join(os.tmpdir(),'veritask-index-test-'));
async function main(){
  process.chdir(tmp);process.env.VERITASK_FORCE_LOCAL_DB='1';
  const {publishApprovalIndex,revokeApprovalIndex,readApprovalIndex}=await import('../src/lib/audits/approval-index');
  const id=crypto.randomUUID(),record={statement:{id},sha256:'a'.repeat(64),signature:'unit-test',reviewerProof:{privateOnly:true}} as unknown as Parameters<typeof publishApprovalIndex>[0];
  await publishApprovalIndex(record);await publishApprovalIndex(record);
  const saved=await readApprovalIndex(id);assert.ok(saved&&!('deleted'in saved));assert.equal(saved.reviewerProof,undefined);
  await revokeApprovalIndex(record);const gone=await readApprovalIndex(id);assert.ok(gone&&'deleted'in gone);
  await assert.rejects(()=>publishApprovalIndex(record));
  assert.deepEqual(await readApprovalIndex(id),gone);
  assert.equal(await readApprovalIndex(crypto.randomUUID()),null);
  console.log('PASS dedicated low-cost approval index: minimal public projection, revocation tombstone and no reactivation');
}
main().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>{process.chdir(root);fs.rmSync(tmp,{recursive:true,force:true});});
