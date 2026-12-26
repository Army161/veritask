// Public lookups must not read the application's full tenant database. The
// minimal, explicitly consented record uses its own private per-ID object.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {get as blobGet,put as blobPut} from '@vercel/blob';
import type {ApprovalRecord} from './approval';
type Index=ApprovalRecord|{deleted:true;revokedAt:string};
const dir=path.join(process.env.VERCEL?'/tmp':process.cwd(),'data','approval-index');
const key=(id:string)=>{
  if(!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(id))throw new Error('Invalid approval ID');
  return 'veritask-approvals/'+id+'.json';
};
function blob(){const enabled=Boolean(process.env.BLOB_READ_WRITE_TOKEN&&process.env.VERITASK_FORCE_LOCAL_DB!=='1');
  if(!enabled&&process.env.VERCEL)throw new Error('Persistent approval storage is required on Vercel');return enabled;}
function location(id:string){key(id);return path.join(dir,id+'.json');}
async function read(id:string):Promise<Index|null>{
  const name=key(id);
  if(blob()){
    const result=await blobGet(name,{access:'private',useCache:false});
    if(!result)return null;
    if(result.statusCode!==200||!result.stream)throw new Error('Approval index unavailable');
    const raw=await new Response(result.stream).text();
    if(raw.length>16000)throw new Error('Invalid approval index object');
    return JSON.parse(raw);
  }
  try{return JSON.parse(fs.readFileSync(location(id),'utf8'));}catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')return null;throw e;}
}
async function write(id:string,record:Index,overwrite:boolean){
  const text=JSON.stringify(record);
  if(blob()){await blobPut(key(id),text,{access:'private',contentType:'application/json',addRandomSuffix:false,allowOverwrite:overwrite});return;}
  fs.mkdirSync(dir,{recursive:true,mode:0o700});
  const destination=location(id),temp=destination+'.'+crypto.randomBytes(8).toString('hex')+'.tmp';
  try{
    fs.writeFileSync(temp,text,{mode:0o600,flag:'wx'});
    if(overwrite)fs.renameSync(temp,destination);else fs.linkSync(temp,destination);
  }finally{fs.rmSync(temp,{force:true});}
}
const projection=(a:ApprovalRecord):ApprovalRecord=>({statement:a.statement,sha256:a.sha256,signature:a.signature,...(a.revokedAt?{revokedAt:a.revokedAt}:{})});
export async function publishApprovalIndex(record:ApprovalRecord){
  if(record.revokedAt)throw new Error('Cannot publish revoked approval');
  // Create-only; a concurrent revoke/delete writes a tombstone that cannot
  // be overwritten by issuance or publication retry.
  try{await write(record.statement.id,projection(record),false);}
  catch(e){
    const current=await read(record.statement.id);
    if(current&&!('deleted'in current)&&!current.revokedAt&&current.sha256===record.sha256)return;
    throw e;
  }
}
export async function revokeApprovalIndex(record:ApprovalRecord,_erase=false){
  const revokedAt=record.revokedAt??new Date().toISOString();
  // Always retain only a minimal tombstone. Concurrent revoke/deletion can never resurrect public data.
  await write(record.statement.id,{deleted:true,revokedAt},true);
}
export async function readApprovalIndex(id:string):Promise<Index|null>{ return read(id); }
