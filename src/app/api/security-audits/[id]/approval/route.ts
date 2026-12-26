import {getAuthenticatedUser} from '@/lib/auth';
import {getSecurityAudit,issueSecurityApproval,revokeSecurityApproval,publishSecurityApproval} from '@/lib/store';
import {approvalBlockers,approvalConfig,issueSchema} from '@/lib/audits/approval';
import {auditError,readAuditJson} from '@/lib/audits/http';
type Context={params:Promise<{id:string}>};
const missing=()=>Response.json({error:'Engagement not found'},{status:404});
export async function GET(request:Request,{params}:Context){
  try{
    const user=await getAuthenticatedUser(request);
    if(!user)return Response.json({error:'Unauthorized'},{status:401});
    const a=await getSecurityAudit(user.id,(await params).id);
    return a?Response.json({blockers:approvalBlockers(a,approvalConfig()),approval:a.approval??null},{headers:{'Cache-Control':'no-store'}}):missing();
  }catch(e){return auditError(e);}
}
export async function POST(request:Request,{params}:Context){
  try{
    const user=await getAuthenticatedUser(request);
    if(!user)return Response.json({error:'Unauthorized'},{status:401});
    const input=issueSchema.parse(await readAuditJson(request,16000));
    const a=await issueSecurityApproval(user.id,(await params).id,input);
    return a?Response.json({audit:a},{status:201}):missing();
  }catch(e){return auditError(e);}
}
export async function DELETE(request:Request,{params}:Context){
  try{
    const user=await getAuthenticatedUser(request);
    if(!user)return Response.json({error:'Unauthorized'},{status:401});
    const origin=request.headers.get('origin');
    if(origin&&origin!==new URL(request.url).origin)return Response.json({error:'Cross-origin mutation rejected'},{status:403});
    const a=await revokeSecurityApproval(user.id,(await params).id);
    return a?Response.json({audit:a}):missing();
  }catch(e){return auditError(e);}
}

export async function PUT(request:Request,{params}:Context){
  try{
    const user=await getAuthenticatedUser(request);
    if(!user)return Response.json({error:'Unauthorized'},{status:401});
    const origin=request.headers.get('origin');
    if(origin&&origin!==new URL(request.url).origin)return Response.json({error:'Cross-origin mutation rejected'},{status:403});
    const a=await publishSecurityApproval(user.id,(await params).id);
    return a?Response.json({audit:a}):missing();
  }catch(e){return auditError(e);}
}
