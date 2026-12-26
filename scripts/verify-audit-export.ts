import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {hashCanonical} from '../src/lib/audits/worker';
const [dir,pemPath]=process.argv.slice(2);
if(!dir||!pemPath){console.error('Usage: node --import tsx scripts/verify-audit-export.ts extracted-export-directory separately-trusted-issuer-public.pem');process.exit(2);}
try{
  const read=(name:string,max=25_000_000)=>{const p=path.join(dir,name);const st=fs.lstatSync(p);if(!st.isFile()||st.isSymbolicLink()||st.size>max)throw new Error('Invalid file '+name);return fs.readFileSync(p);};
  const record=JSON.parse(read('export-manifest.json',100_000).toString('utf8'));
  if(record.manifest?.schema!=='veritask-export-manifest-v1'||record.sha256!==hashCanonical(record.manifest)||record.signature?.algorithm!=='Ed25519')throw new Error('Unsigned or invalid manifest');
  const trusted=crypto.createPublicKey(fs.readFileSync(pemPath,'utf8'));
  if(trusted.asymmetricKeyType!=='ed25519'||!crypto.verify(null,Buffer.from(record.sha256,'hex'),trusted,Buffer.from(record.signature.value,'base64')))throw new Error('Signature not valid under separately trusted key');
  const expected=['report.md','report.pdf','report.docx','evidence.json'];
  if(Object.keys(record.manifest.files).sort().join(',')!==expected.slice().sort().join(','))throw new Error('Manifest files do not match expected export files');
  for(const name of expected){const buffer=read(name);const entry=record.manifest.files[name];if(buffer.length!==entry.bytes||crypto.createHash('sha256').update(buffer).digest('hex')!==entry.sha256)throw new Error('File digest mismatch: '+name);}
  console.log('All four exported files match the signed manifest. This confirms document integrity, not security certification or live seal validity.');
}catch(error){console.error(error instanceof Error?error.message:'Verification failed');process.exitCode=1;}
