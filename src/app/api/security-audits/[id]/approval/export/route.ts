import {getAuthenticatedUser} from '@/lib/auth';
import {getSecurityAudit,getPublicSecurityApproval} from '@/lib/store';
import {verifyApproval} from '@/lib/audits/approval';
import {approvalDocument} from '@/lib/reports/document';
import {documentResponse,isExportFormat} from '@/lib/reports/render';
export async function GET(request:Request,{params}:{params:Promise<{id:string}>}){
  const user=await getAuthenticatedUser(request);
  if(!user)return Response.json({error:'Unauthorized'},{status:401});
  const format=new URL(request.url).searchParams.get('format');
  if(!isExportFormat(format))return Response.json({error:'Choose md, pdf, docx or zip.'},{status:400});
  try{
    const audit=await getSecurityAudit(user.id,(await params).id);
    if(!audit?.approval)return Response.json({error:'Approval not found'},{status:404});
    const record=await getPublicSecurityApproval(audit.approval.statement.id);
    if(!record||'deleted'in record||verifyApproval(record,process.env.VERITASK_APPROVAL_TRUSTED_PUBLIC_KEY??'')!=='active')
      return Response.json({error:'No active public approval'},{status:410});
    return await documentResponse(approvalDocument(record),format);
  }catch(e){console.error('Approval export failed',e instanceof Error?e.name:'unknown');return Response.json({error:'Unable to render approval.'},{status:422});}
}
