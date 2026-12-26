'use client';

import { useEffect, useState, type FormEvent } from 'react';
import Link from 'next/link';
import { AppShell } from '@/components/AppShell';
import { AuditApprovalPanel } from '@/components/AuditApprovalPanel';
import { AUDIT_STAGES, type Engagement } from '@/lib/audits/model';
import type { VerificationRun } from '@/lib/types';

type Summary = Pick<Engagement, 'id' | 'title' | 'revision' | 'createdAt' | 'projectId'>;
const fieldClass = 'vt-input w-full text-sm';
async function api<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { cache: 'no-store', ...init });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? 'Request failed.');
  return data as T;
}
function template(audit: Engagement): Record<string, unknown> {
  const step = audit.revision + 1;
  const reviews = (audit.stages[4]?.payload.reviews ?? []) as { id: string; disposition: string }[];
  switch (step) {
    case 1: return { build: 'not_run', tests: 'not_run', coveragePercent: null };
    case 2: return { components: '', dependencies: '', integrations: '', sbom: 'not_available' };
    case 3: return { assets: '', trustBoundaries: '', threats: '', invariants: '' };
    case 4: return { importedCandidates: [], coverage: { sast: 'limited', sca: 'not_run', secrets: 'limited', iac: 'not_run' } };
    case 5: return { humanReviewed: false, reviews: audit.candidates.map(c => ({ id: c.id, disposition: 'unresolved', severity: c.severity, rationale: '' })) };
    case 6: return { labAuthorization: '', labMode: 'not_run', validations: reviews.filter(r => r.disposition === 'confirmed').map(r => ({ id: r.id, outcome: 'not_run', rationale: '' })) };
    case 7: return { peerReviewer: '', peerReviewed: false, reportSummary: '', remediationPlan: '' };
    case 8: return { retestRunId: null, riskAcknowledged: false, resolutions: reviews.filter(r => r.disposition !== 'false_positive').map(r => ({ id: r.id, outcome: 'unresolved', rationale: '' })) };
    default: return {};
  }
}
const instructions = [
  'Build/tests: passed, failed, or not_run. Supply actual build/test report digests for any reported results. Coverage is optional; use null if unknown.',
  'Describe included components, dependency sources and external integrations. Set sbom to provided only with a completed evidence record. Import a local inventory report below.',
  'Describe assets, trust boundaries, threats and invariants; attach a threat-model document digest. Include explicit assumptions.',
  'Coverage for sast, sca, secrets and iac: completed, limited, or not_run. Import normalized SARIF candidates with matching completed tool evidence; review all candidates at step 5.',
  'For each finding, set disposition to confirmed, false_positive or unresolved; severity to critical/high/medium/low. Provide rationale and evidenceSha256 for confirmed/dismissed findings; optional cwe (e.g. CWE-79). Set humanReviewed to true only after actual review.',
  'For each confirmed finding: reproduced, not_reproduced, not_run or tool_error. Reproductions require isolated_authorized_lab, scope reference and evidenceSha256. Never mark tool failures as exploits.',
  'Record a distinct peer reviewer if independently reviewed, otherwise use peerReviewed: false and explain the limitation. Completed peer review requires an evidence reference.',
  'For each non-dismissed finding: fixed, accepted, unresolved. Fixed needs a changed same-project retest run and its evidenceSha256; accepted needs riskOwner. Acknowledge residual risk explicitly. Finalized records cannot be edited.',
];
export default function SecurityAuditsPage() {
  const [audits, setAudits] = useState<Summary[]>([]);
  const [runs, setRuns] = useState<VerificationRun[]>([]);
  const [selected, setSelected] = useState<Engagement | null>(null);
  const [runId, setRunId] = useState('');
  const [title, setTitle] = useState('');
  const [authorization, setAuthorization] = useState('');
  const [scope, setScope] = useState('');
  const [exclusions, setExclusions] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [reviewer, setReviewer] = useState('');
  const [note, setNote] = useState('');
  const [payload, setPayload] = useState('{}');
  const [artifacts, setArtifacts] = useState('[]');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [showHistory, setShowHistory] = useState(false);

  function open(audit: Engagement | null) {
    setSelected(audit); setReviewer(''); setNote(''); setArtifacts('[]');
    setPayload(JSON.stringify(audit ? template(audit) : {}, null, 2));
    setShowHistory(false);
  }
  useEffect(() => {
    Promise.all([api<{ audits: Summary[] }>('/api/security-audits'), api<{ runs: VerificationRun[] }>('/api/runs')])
      .then(([a,r]) => { setAudits(a.audits); setRuns(r.runs); })
      .catch(e => setError(e.message));
  }, []);
  async function act(fn: () => Promise<void>) {
    setBusy(true); setError('');
    try { await fn(); } catch (e) { setError(e instanceof Error ? e.message : 'Operation failed.'); }
    finally { setBusy(false); }
  }
  async function create(e: FormEvent) {
    e.preventDefault();
    await act(async () => {
      const { audit } = await api<{ audit: Engagement }>('/api/security-audits', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, runId, authorization, scope, exclusions, authorized }),
      });
      setAudits(old => [audit, ...old]); open(audit);
    });
  }
  async function advance(e: FormEvent) {
    e.preventDefault();
    if (!selected) return;
    await act(async () => {
      const { audit } = await api<{ audit: Engagement }>('/api/security-audits/' + selected.id, {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ revision: selected.revision, stage: {
          ...JSON.parse(payload), step: selected.revision + 1, reviewer, note, artifacts: JSON.parse(artifacts),
        } }),
      });
      setAudits(old => old.map(a => a.id === audit.id ? audit : a)); open(audit);
    });
  }
  function exportReport() {
    if (!selected?.report) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(selected.report, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a'); link.href = url; link.download = 'veritask-audit-' + selected.id + '.json'; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  async function importWorker(file:File,step:number){
    if(!selected)return;
    setError('');
    try{
      if(file.size>1_500_000)throw new Error('Import is too large.');
      const data=JSON.parse(await file.text()), pack=data.payload;
      if(!pack||pack.schema!=='veritask-worker-v1'||!Array.isArray(pack.artifacts)||!Array.isArray(pack.importedCandidates))throw new Error('Expected a worker evidence envelope created by the signing helper.');
      const details=JSON.parse(payload), existing=JSON.parse(artifacts);
      const target=step===8?runs.find(r=>r.id===details.retestRunId)?.archiveSha256:selected.baseline.archiveSha256;
      if(pack.targetSha256!==target)throw new Error('Worker evidence references the wrong source archive. Select the correct retest run if needed.');
      const add=(rows:unknown[],more:unknown[])=>[...rows,...more.filter(x=>!rows.some(y=>JSON.stringify(x)===JSON.stringify(y)))];
      if(step===2){
        const sbom=pack.artifacts.filter((a:{kind:string})=>a.kind==='sbom');
        if(!sbom.length)throw new Error('Worker did not supply a completed Syft SBOM.');
        setArtifacts(JSON.stringify(add(existing,sbom),null,2));setPayload(JSON.stringify({...details,sbom:'provided'},null,2));
      }else if(step===4){
        setPayload(JSON.stringify({...details,workerBundle:data,importedCandidates:add(details.importedCandidates??[],pack.importedCandidates),coverage:pack.coverage},null,2));
        setArtifacts(JSON.stringify(add(existing,pack.artifacts),null,2));
      }else if(step===8){
        setPayload(JSON.stringify({...details,retestWorkerBundle:data},null,2));setArtifacts(JSON.stringify(add(existing,pack.artifacts),null,2));
      }
    }catch(e){setError(e instanceof Error?e.message:'Worker import failed');}
  }
  const eligible = runs.filter(r => !r.isSampleFixture && ['zip','folder','github'].includes(r.inputMethod));
  return <AppShell>
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div><h1 className="text-2xl font-bold text-white">Security Audit Workspace</h1>
          <p className="text-sm text-[#A2AFC0] mt-1">Eight evidence-gated stages · authorized source review · scoped final report</p></div>
        <Link href="/verify" className="vt-btn-secondary text-xs px-4 py-2">Create source baseline →</Link>
      </div>
      <div className="vt-card p-4 text-sm text-[#CBD5E1] border-l-4 border-l-[#25E3A2]">
        VeriTask automates workflow and native static checks. External tool reports, manual reviews, and lab results must be supplied by an authorized reviewer.
        It does not execute uploaded code or perform active penetration tests here. An evidence review is not a security certification.
      </div>
      {error && <div role="alert" className="rounded-lg bg-red-950/50 border border-red-600/50 p-3 text-sm text-red-200">{error}</div>}
      <div className="grid lg:grid-cols-[250px_1fr] gap-4">
        <aside className="vt-card p-4 space-y-3 self-start">
          <button className="vt-btn-primary w-full text-xs p-2" disabled={busy} onClick={() => open(null)}>+ New engagement</button>
          <h2 className="text-xs font-semibold uppercase text-[#A2AFC0]">Engagements</h2>
          {audits.length === 0 && <p className="text-xs text-[#A2AFC0]">No engagements yet.</p>}
          {audits.map(a => <button key={a.id} disabled={busy} onClick={() => act(async () => open((await api<{ audit: Engagement }>('/api/security-audits/' + a.id)).audit))}
            className={'w-full text-left p-3 rounded-lg border text-sm '+(selected?.id === a.id ? 'border-[#25E3A2] bg-[#10382F]' : 'border-[#2D3B4D] bg-[#0D1522]')}>
            <span className="block font-medium text-white break-words">{a.title}</span>
            <span className="text-xs text-[#A2AFC0]">{a.revision}/8 stages</span>
          </button>)}
        </aside>
        {!selected ? <form onSubmit={create} className="vt-card p-5 space-y-4">
          <h2 className="text-lg font-bold text-white">Start an authorized audit</h2>
          <label className="block text-sm text-[#CBD5E1]">Source verification baseline<select className={fieldClass} required value={runId} onChange={e => setRunId(e.target.value)}>
            <option value="">Select an existing source scan</option>{eligible.map(r => <option key={r.id} value={r.id}>{r.projectName} · {r.projectVersion} · {r.createdAt.slice(0,10)} ({r.filesScanned} files)</option>)}</select></label>
          {!eligible.length && <p className="text-xs text-[#A2AFC0]">Run an actual ZIP, folder or commit-pinned GitHub verification first.</p>}
          {[[title,setTitle,'Engagement name'],[authorization,setAuthorization,'Written permission / authorization reference'],[scope,setScope,'Authorized assets and test scope'],[exclusions,setExclusions,'Exclusions and testing constraints']].map(([v,set,label]) =>
            <label key={String(label)} className="block text-sm text-[#CBD5E1]">{String(label)}<textarea required className={fieldClass} rows={2} value={String(v)} onChange={e => (set as (s:string)=>void)(e.target.value)} /></label>)}
          <label className="flex items-start gap-2 text-sm text-[#CBD5E1]"><input required type="checkbox" checked={authorized} onChange={e => setAuthorized(e.target.checked)} /> I own the assets or have explicit written authorization for this scope. I will not submit secrets or test third parties without consent.</label>
          <button className="vt-btn-primary px-4 py-2 text-sm" disabled={busy || !eligible.length}>Pin baseline &amp; start</button>
        </form> : <div className="space-y-4">
          <div className="vt-card p-5 space-y-3">
            <div className="flex justify-between items-center gap-2"><h2 className="text-lg font-bold text-white break-words">{selected.title}</h2><span className="text-sm text-[#25E3A2]">{selected.revision}/8</span></div>
            <div className="h-2 rounded bg-[#2D3B4D] overflow-hidden"><div className="h-full bg-[#25E3A2]" style={{ width: (selected.revision/8*100)+'%' }}/></div>
            <div className="text-xs text-[#A2AFC0] space-y-1"><div>Version: {selected.baseline.version} · {selected.baseline.filesScanned} scanned / {selected.baseline.filesSkipped} skipped</div>
              <div className="break-all">Archive SHA-256: <code>{selected.baseline.archiveSha256}</code></div>
              <div className="break-all">Manifest SHA-256: <code>{selected.baseline.manifestSha256}</code></div>
              {selected.baseline.commitSha && <div className="break-all">Git commit: {selected.baseline.commitSha}</div>}
              <div>Native/imported candidates: {selected.candidates.length}</div></div>
            <div className="grid sm:grid-cols-2 gap-2">
              {AUDIT_STAGES.map((s,i) => <div key={s.name} className={'border rounded-lg p-3 '+(i === selected.revision ? 'border-[#25E3A2] bg-[#10382F]' : 'border-[#2D3B4D]')}>
                <div className="text-sm text-white">{i+1}. {s.name}</div><div className="text-xs text-[#A2AFC0]">{s.owner} · {i < selected.revision ? 'Recorded' : i === selected.revision ? 'Current' : 'Pending'}</div></div>)}
            </div>
          </div>
          {selected.report ? <div className="vt-card p-5 space-y-3">
            <h2 className="text-lg font-bold text-white">Finalized {selected.report.report.status === 'limited_review' ? 'limited review' : 'scoped evidence review'}</h2>
            <p className="text-xs text-[#CBD5E1] break-all">Report SHA-256: {selected.report.sha256}</p>
            <p className="text-sm text-[#A2AFC0]">{selected.report.signature ? 'Ed25519 signed. Verify using a separately trusted public key.' : 'Unsigned report. No signing key configured.'}</p>
            <ul className="list-disc pl-5 text-sm text-[#CBD5E1]">{selected.report.report.limitations.map((l,i) => <li key={i}>{l}</li>)}</ul>
            <div className="flex flex-wrap gap-2">
              <button className="vt-btn-primary px-4 py-2 text-sm" onClick={exportReport}>Original evidence (JSON)</button>
              {([['md','Markdown'],['pdf','PDF'],['docx','Word'],['zip','Signed export package']] as const).map(([format,label]) => <a key={format} className="vt-btn-secondary px-4 py-2 text-sm" href={'/api/security-audits/'+selected.id+'/export?format='+format}>{label}</a>)}
            </div><p className="text-xs text-[#A2AFC0]">The export ZIP contains the three document formats, canonical JSON and an exact-file hash manifest (Ed25519 signed when configured).</p>
          </div> : <form onSubmit={advance} className="vt-card p-5 space-y-4">
            <h3 className="text-lg font-bold text-white">{AUDIT_STAGES[selected.revision].name}</h3>
            <p className="text-sm text-[#CBD5E1]">{instructions[selected.revision]}</p>
            {selected.revision >= 4 && selected.candidates.length > 0 && <details className="text-sm text-[#CBD5E1]"><summary className="cursor-pointer text-[#25E3A2]">Finding IDs and source locations ({selected.candidates.length})</summary><div className="max-h-60 overflow-y-auto space-y-2 mt-2">{selected.candidates.map(c => <div key={c.id} className="p-2 border border-[#2D3B4D] rounded"><b>{c.severity} · {c.title}</b><div className="break-all text-xs">{c.id} · {c.path}:{c.line ?? '?'}</div><p className="text-xs">{c.impact}</p></div>)}</div></details>}
            <label className="block text-sm text-[#CBD5E1]">Reviewer / operator name<input required className={fieldClass} value={reviewer} onChange={e => setReviewer(e.target.value)} /></label>
            <label className="block text-sm text-[#CBD5E1]">Review notes and limitations<textarea required rows={3} className={fieldClass} value={note} onChange={e => setNote(e.target.value)} /></label>
            <label className="block text-sm text-[#CBD5E1]">Stage details (structured JSON)<textarea spellCheck={false} rows={12} className={fieldClass+' font-mono'} value={payload} onChange={e => setPayload(e.target.value)} /></label>
            <div className="flex items-center justify-between flex-wrap gap-2"><label className="text-sm text-[#CBD5E1]">Evidence references (JSON array)</label>
              <button type="button" className="vt-btn-secondary text-xs px-3 py-1" onClick={() => {
                try { setArtifacts(JSON.stringify([...JSON.parse(artifacts), { kind: 'other', label: '', sha256: '', targetSha256: selected.baseline.archiveSha256, tool: '', version: '', status: 'completed' }],null,2)); } catch { setError('Fix evidence JSON first.'); }
              }}>+ Evidence reference</button></div>
            <textarea aria-label="Evidence references" spellCheck={false} rows={7} className={fieldClass+' font-mono'} value={artifacts} onChange={e => setArtifacts(e.target.value)} />
            <p className="text-xs text-[#A2AFC0]">Set kind to build, tests, coverage, sbom, threat_model, sast, sca, secrets, iac, review, lab, peer_review, retest or other. Provide real artifact SHA-256, tool/version and exact target archive SHA-256. Only references are stored; keep raw evidence in your secured evidence vault.</p>
            {[1,3,7].includes(selected.revision)&&<div className="rounded-lg border border-[#2D3B4D] p-3 space-y-2">
              <p className="text-sm text-white font-semibold">Isolated worker evidence</p>
              <p className="text-xs text-[#A2AFC0]">Run the documented worker on an authorized, isolated Linux workstation. Import its signed or unsigned envelope. Only an enrolled worker signature can qualify for approval. The web app never launches scanners.</p>
              {selected.revision===7&&<p className="text-xs text-[#A2AFC0]">Set retestRunId to the changed source scan before importing its pack.</p>}
              <input type="file" accept=".json" aria-label="Import worker evidence envelope" className={fieldClass} onChange={e=>{const f=e.target.files?.[0];if(f)void importWorker(f,selected.revision+1);}}/>
            </div>}
            {[1,2,3,5,6,7].includes(selected.revision)&&<label className="block text-sm text-[#CBD5E1]">Import operator-attested external evidence reference
              <input type="file" accept=".json" className={fieldClass} onChange={async e=>{
                const file=e.target.files?.[0];if(!file)return;
                try{if(file.size>100_000)throw new Error('Reference too large');const data=JSON.parse(await file.text());if(!data.artifact||typeof data.artifact.sha256!=='string')throw new Error('Expected an external lab intake reference');
                  const found=Array.isArray(data.importedCandidates)?data.importedCandidates:[];
                  if(found.length&&![3,5,7].includes(selected.revision))throw new Error('Import candidates at stage 4, or record newly discovered candidates in stage 6/8.');
                  const previous=JSON.parse(artifacts);setArtifacts(JSON.stringify([...previous,data.artifact],null,2));
                  if(found.length){const details=JSON.parse(payload);const key=selected.revision===3?'importedCandidates':'discoveredCandidates';setPayload(JSON.stringify({...details,[key]:[...(details[key]??[]),...found]},null,2));
                    if(selected.revision!==3)setError('New lab/retest candidates recorded. The audit will be limited until another review is performed.');
                  }
                }catch(err){setError(err instanceof Error?err.message:'Import failed');}
              }}/></label>}
            {selected.revision === 3 && <label className="block text-sm text-[#CBD5E1]">Import normalized SARIF JSON from local worker<input type="file" accept=".json" className={fieldClass} onChange={async e => {
              const file = e.target.files?.[0]; if (!file) return;
              try {
                if (file.size > 1_500_000) throw new Error('Import is too large.');
                const data = JSON.parse(await file.text());
                if (!Array.isArray(data.importedCandidates) || !Array.isArray(data.artifacts)) throw new Error('Expected worker candidate and artifact arrays.');
                setPayload(JSON.stringify({ ...JSON.parse(payload), importedCandidates: data.importedCandidates },null,2));
                setArtifacts(JSON.stringify(data.artifacts,null,2));
              } catch (err) { setError(err instanceof Error ? err.message : 'Import failed.'); }
            }}/></label>}
            {selected.revision === 7 && <details className="text-sm text-[#CBD5E1]"><summary className="cursor-pointer">Same-project retest run IDs</summary>{eligible.filter(r => r.projectId === selected.projectId && r.id !== selected.baseline.runId).map(r => <div key={r.id} className="text-xs break-all py-1">{r.projectVersion}: {r.id}<br/>{r.archiveSha256}</div>)}</details>}
            <button className="vt-btn-primary px-4 py-2 text-sm" disabled={busy}>{selected.revision === 7 ? 'Finalize audit report' : 'Record stage & continue'}</button>
          </form>}
          {selected.report&&<AuditApprovalPanel key={selected.id} audit={selected} onUpdate={setSelected}/>}
          <div className="vt-card p-4 space-y-3">
            <button className="text-sm text-[#25E3A2]" onClick={() => setShowHistory(!showHistory)}>{showHistory ? 'Hide' : 'Show'} evidence ledger</button>
            {showHistory && selected.stages.map(r => <details key={r.hash} className="text-xs text-[#CBD5E1]"><summary className="cursor-pointer">{r.step}. {AUDIT_STAGES[r.step-1].name} · {r.completedAt}</summary><pre className="overflow-auto max-h-60 whitespace-pre-wrap break-all">{JSON.stringify(r,null,2)}</pre></details>)}
            <div><button className="text-xs text-red-300" disabled={busy} onClick={() => {
              if (!window.confirm('Delete this engagement and its saved report? Export it first if needed.')) return;
              void act(async () => { await api('/api/security-audits/'+selected.id,{ method:'DELETE' }); setAudits(old=>old.filter(a=>a.id!==selected.id)); open(null); });
            }}>Delete engagement</button></div>
          </div>
        </div>}
      </div>
    </div>
  </AppShell>;
}
