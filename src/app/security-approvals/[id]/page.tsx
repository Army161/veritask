'use client';
import {Suspense,use,useEffect,useState} from 'react';
import type {ApprovalRecord} from '@/lib/audits/approval';

export default function PublicApproval({params}:{params:Promise<{id:string}>}){
  return <Suspense fallback={<main className="min-h-screen bg-[#0B111D] text-white p-6">Checking approval…</main>}><ApprovalContent params={params}/></Suspense>;
}
function ApprovalContent({params}:{params:Promise<{id:string}>}){
  const {id}=use(params);
  const [result,setResult]=useState<{status:string;approval:ApprovalRecord;issuerPublicKey:string}|null>(null);
  const [error,setError]=useState('');
  useEffect(()=>{
    fetch('/api/security-approvals/'+encodeURIComponent(id),{cache:'no-store'}).then(async r=>{
      const data=await r.json();if(!r.ok)throw new Error(data.error||'Verification failed');return data;
    }).then(setResult).catch(e=>setError(e.message));
  },[id]);
  const record=result?.approval, s=record?.statement;
  return <main className="min-h-screen bg-[#0B111D] text-white p-6"><div className="max-w-2xl mx-auto space-y-5">
    <p className="text-[#25E3A2] text-sm font-bold uppercase tracking-wide">VeriTask Security</p>
    <h1 className="text-3xl font-bold">Security approval verification</h1>
    {error?<p role="alert" className="vt-card p-5 text-red-200">{error}. Do not rely on a badge without active verification.</p>:!s||!result?<p>Checking signed record…</p>:<>
      <div className="vt-card p-5 space-y-3"><div className={'text-xl font-semibold '+(result.status==='active'?'text-[#25E3A2]':'text-red-300')}>{result.status.toUpperCase()}</div>
        {result.status==='active'?<p>{s.claim}</p>:<p>This record is not currently an active approval.</p>}
        <p className="text-[#A2AFC0] text-sm">{s.limitation}</p>
        <dl className="space-y-3 text-sm">{Object.entries({'Approval ID':s.id,Version:s.version,'Source SHA-256':s.archiveSha256,'Manifest SHA-256':s.manifestSha256,
          'Git commit':s.commitSha??'Not supplied','Scope digest':s.scopeSha256,'Report digest':s.reportSha256,'Issuer key fingerprint':s.issuerKeyId,
          Issued:s.issuedAt,Expires:s.expiresAt,Policy:s.policy}).map(([k,v])=><div key={k}><dt className="text-[#A2AFC0]">{k}</dt><dd className="break-all">{v}</dd></div>)}</dl></div>
      <p className="text-sm text-[#A2AFC0]">Compare the source SHA-256 with the exact archive you are using, and request the audit report and scope from the owner. A changed version requires a new review. This verification page does not disclose private findings.</p>
      <a className="vt-btn-secondary inline-block px-4 py-2" href={'/api/security-approvals/'+encodeURIComponent(id)}>Signed public record (JSON)</a>
      {result.status==='active'&&<a className="vt-btn-secondary inline-block px-4 py-2" href={'/api/security-approvals/'+encodeURIComponent(id)+'/badge'} download="veritask-approved.svg">Download badge (SVG)</a>}
    </>}
  </div></main>;
}
