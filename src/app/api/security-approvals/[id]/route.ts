import {getPublicSecurityApproval} from '@/lib/store';
import {verifyApproval} from '@/lib/audits/approval';

export async function GET(_request:Request,{params}:{params:Promise<{id:string}>}){
  const id=(await params).id;
  const publicKey=process.env.VERITASK_APPROVAL_TRUSTED_PUBLIC_KEY;
  if(!publicKey||!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(id))return Response.json({error:'Approval not found'},{status:404});
  try{
    const record=await getPublicSecurityApproval(id);
    if(!record)return Response.json({error:'Approval not found'},{status:404});
    if('deleted'in record)return Response.json({status:'revoked',error:'Approval revoked or removed. Do not rely on this seal.'},{status:410,headers:{'Cache-Control':'no-store'}});
    const status=verifyApproval(record,publicKey);
    const publicRecord={statement:record.statement,sha256:record.sha256,signature:record.signature,...(record.revokedAt?{revokedAt:record.revokedAt}:{})};
    return Response.json({status,approval:publicRecord,issuerPublicKey:publicKey.replace(/\\n/g,'\n')},{headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
  }catch{return Response.json({error:'Verification temporarily unavailable'},{status:503});}
}
