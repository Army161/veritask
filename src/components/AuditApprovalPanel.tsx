'use client';
import {useEffect,useState} from 'react';
import type {Engagement} from '@/lib/audits/model';
import type {ApprovalRecord} from '@/lib/audits/approval';

export function AuditApprovalPanel({audit,onUpdate}:{audit:Engagement;onUpdate:(audit:Engagement)=>void}){
  const [blockers,setBlockers]=useState<string[]|null>(null);
  const [proof,setProof]=useState<unknown>(null);
  const [consent,setConsent]=useState(false);
  const [error,setError]=useState('');
  const [busy,setBusy]=useState(false);
  const [approval,setApproval]=useState<ApprovalRecord|null>(audit.approval??null);
  const url='/api/security-audits/'+audit.id+'/approval';
  useEffect(()=>{
    let cancelled=false;
    fetch(url,{cache:'no-store'}).then(async res=>{const d=await res.json();if(!res.ok)throw new Error(d.error);return d;})
      .then(d=>{if(!cancelled){setBlockers(d.blockers);setApproval(d.approval);}})
      .catch(e=>{if(!cancelled)setError(e.message||'Unable to load eligibility');});
    return()=>{cancelled=true;};
  },[url,audit.approval]);
  async function mutate(method:'POST'|'DELETE'|'PUT'){
    setBusy(true);setError('');
    try{
      const r=await fetch(url,{method,...(method==='POST'?{headers:{'Content-Type':'application/json'},body:JSON.stringify({reviewerProof:proof,publicConsent:consent})}:{})});
      const data=await r.json();if(!r.ok)throw new Error(data.error||'Operation failed');
      setApproval(data.audit.approval);onUpdate(data.audit);setProof(null);setConsent(false);
    }catch(e){setError(e instanceof Error?e.message:'Operation failed');try{const r=await fetch(url,{cache:'no-store'}),d=await r.json();if(r.ok){setApproval(d.approval);setBlockers(d.blockers);}}catch{/* preserve original error */}}finally{setBusy(false);}
  }
  return <section className="vt-card p-5 space-y-4">
    <div><h3 className="text-lg font-bold text-white">VeriTask scoped audit approval</h3><p className="text-xs text-[#A2AFC0] mt-1">Separate from report completion and not an accredited certificate.</p></div>
    {error&&<div role="alert" className="text-red-200 text-sm">{error}</div>}
    {approval?<div className="space-y-3">
      <p className="text-sm text-[#CBD5E1]">{approval.revokedAt?'Revoked':new Date(approval.statement.expiresAt).getTime()<=Date.now()?'Expired':'Issued — check live verification status'}</p>
      <p className="text-xs text-[#A2AFC0] break-all">Approval ID: {approval.statement.id} · Expires {approval.statement.expiresAt.slice(0,10)}</p>
      <a className="vt-btn-secondary inline-block px-4 py-2 text-sm" href={'/security-approvals/'+approval.statement.id} target="_blank" rel="noreferrer">Public verification record</a>
      {!approval.revokedAt&&<div className="flex flex-wrap gap-2">{([['md','Approval Markdown'],['pdf','Approval PDF'],['docx','Approval Word'],['zip','Approval export package']] as const).map(([f,label])=><a key={f} className="vt-btn-secondary px-3 py-2 text-xs" href={url+'/export?format='+f}>{label}</a>)}</div>}
      {!approval.revokedAt&&<button className="text-xs text-[#25E3A2] ml-3" type="button" disabled={busy} onClick={()=>void mutate('PUT')}>Retry publication</button>}
      {!approval.revokedAt&&<button className="text-xs text-red-300 ml-3" type="button" disabled={busy} onClick={()=>{if(window.confirm('Revoke this public approval permanently?'))void mutate('DELETE');}}>Revoke approval</button>}
    </div>:<>
      <div className="rounded-xl border border-[#334155] bg-[#0D1522] p-4"><p className="text-xs font-bold text-[#A2AFC0] tracking-wide">VERITASK SECURITY</p><p className="text-lg font-semibold text-white">Approval not issued</p><p className="text-xs text-[#A2AFC0]">No public badge exists until policy, trusted evidence, signing and independent reviewer gates are satisfied.</p></div>
      {blockers===null?<p className="text-xs text-[#A2AFC0]">Checking issuance requirements…</p>:blockers.length?<ul className="list-disc pl-5 text-xs text-[#CBD5E1] space-y-1">{blockers.map((b,i)=><li key={i}>{b}</li>)}</ul>:<>
        <p className="text-sm text-[#CBD5E1]">Eligible for independent signed review. Ask your enrolled reviewer to examine the report, raw evidence and final source version, then sign the report using the documented offline tool.</p>
        <label className="block text-sm text-[#CBD5E1]">Signed reviewer proof (.json)<input type="file" accept=".json" className="vt-input w-full" onChange={async e=>{
          const f=e.target.files?.[0];if(!f)return;setProof(null);
          try{if(f.size>16000)throw new Error('Proof is too large');setProof(JSON.parse(await f.text()));}catch(err){setError(err instanceof Error?err.message:'Invalid proof');}
        }}/></label>
        <label className="flex items-start gap-2 text-xs text-[#CBD5E1]"><input type="checkbox" checked={consent} onChange={e=>setConsent(e.target.checked)}/> I authorize publishing the approved source version, exact artifact fingerprints, scope/report digests, issuer and reviewer key fingerprints, and validity dates. No private report contents will be published.</label>
        <button type="button" className="vt-btn-primary px-4 py-2 text-sm" disabled={busy||!proof||!consent} onClick={()=>void mutate('POST')}>Issue signed scoped approval</button>
      </>}
    </>}
  </section>;
}
