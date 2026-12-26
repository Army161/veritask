import {getPublicSecurityApproval} from '@/lib/store';
import {verifyApproval} from '@/lib/audits/approval';

export async function GET(_request:Request,{params}:{params:Promise<{id:string}>}){
  const id=(await params).id,key=process.env.VERITASK_APPROVAL_TRUSTED_PUBLIC_KEY;
  if(!key||!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(id))return new Response('Not found',{status:404});
  try{
    const record=await getPublicSecurityApproval(id);
    if(!record||'deleted'in record||verifyApproval(record,key)!=='active')return new Response('No active approval',{status:410,headers:{'Cache-Control':'no-store'}});
    // SVG contains fixed design and server-validated hexadecimal and ISO date only.
    const hex=record.statement.archiveSha256;
    const date=record.statement.expiresAt.slice(0,10);
    if(!/^[a-f0-9]{64}$/.test(hex)||!/^\d{4}-\d{2}-\d{2}$/.test(date))return new Response('Invalid record',{status:422});
    const svg='<svg xmlns="http://www.w3.org/2000/svg" width="440" height="116" viewBox="0 0 440 116"><rect width="440" height="116" rx="13" fill="#102337"/><rect x="1" y="1" width="438" height="114" rx="12" fill="none" stroke="#35d9ad" stroke-width="2"/><path d="M27 35l24-11 24 11v23c0 18-12 31-24 37-12-6-24-19-24-37z" fill="#08786a" stroke="#35d9ad" stroke-width="2"/><path d="m39 58 9 9 16-21" fill="none" stroke="#fff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/><g fill="#fff" font-family="Arial,sans-serif"><text x="91" y="29" font-size="12" font-weight="700" fill="#35d9ad">VERITASK SECURITY</text><text x="91" y="51" font-size="18" font-weight="700">SCOPED AUDIT APPROVED</text><text x="91" y="72" font-size="12">Source '+hex.slice(0,12)+'… · Expires '+date+'</text><text x="91" y="92" font-size="11" fill="#c9d3de">Verify scope and live status · Not accreditation</text></g></svg>';
    return new Response(svg,{headers:{'Content-Type':'image/svg+xml','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; style-src 'none'; sandbox"}});
  }catch{return new Response('Verification temporarily unavailable',{status:503});}
}
