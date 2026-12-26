import fs from 'node:fs';
import crypto from 'node:crypto';
import { hashCanonical, fingerprint, signWorker, workerPayloadSchema } from '../src/lib/audits/worker';
import { reviewStatementFor, type ReviewStatement } from '../src/lib/audits/approval';
import type { ReportEnvelope } from '../src/lib/audits/model';

const [mode, input, keyFile, output] = process.argv.slice(2);
if (!['worker','reviewer','unsigned-worker'].includes(mode) || !input || !output || (mode !== 'unsigned-worker' && !keyFile)) {
  console.error('Usage: node --import tsx scripts/sign-audit-evidence.ts worker|reviewer input.json key.pem output.json\nFor unsigned pack: unsigned-worker input.json - output.json');
  process.exit(2);
}
try {
  if(fs.statSync(input).size>12_000_000)throw new Error('Input exceeds evidence size limit');
  const data=JSON.parse(fs.readFileSync(input,'utf8'));
  const pem=mode==='unsigned-worker'?undefined:fs.readFileSync(keyFile,'utf8');
  let result:unknown;
  if(mode==='reviewer'){
    const key=crypto.createPrivateKey(pem!);
    // The reviewer must have examined the report, exact source version and raw evidence before this step.
    const statement:ReviewStatement=reviewStatementFor(data as ReportEnvelope,fingerprint(key),new Date().toISOString());
    const sha256=hashCanonical(statement);
    result={statement,sha256,signature:crypto.sign(null,Buffer.from(sha256,'hex'),key).toString('base64')};
  }else result=signWorker(workerPayloadSchema.parse(data),pem);
  fs.writeFileSync(output,JSON.stringify(result,null,2)+'\n',{flag:'wx',mode:0o600});
  console.log('Wrote evidence envelope. Protect key and report files; never upload private keys.');
}catch(error){console.error(error instanceof Error?error.message:'Signing failed');process.exitCode=1;}
