import { getAuthenticatedUser } from '@/lib/auth';
import { getSecurityAudit } from '@/lib/store';
import { auditDocument } from '@/lib/reports/document';
import { documentResponse, isExportFormat } from '@/lib/reports/render';

export async function GET(request:Request,{params}:{params:Promise<{id:string}>}) {
  const user=await getAuthenticatedUser(request);
  if(!user)return Response.json({error:'Unauthorized'},{status:401});
  const format=new URL(request.url).searchParams.get('format');
  if(!isExportFormat(format))return Response.json({error:'Choose md, pdf, docx or zip.'},{status:400});
  try{
    const a=await getSecurityAudit(user.id,(await params).id);
    if(!a?.report)return Response.json({error:'Finalized report not found.'},{status:404});
    return await documentResponse(auditDocument(a.report),format);
  }catch(error){console.error('Audit export failed',error instanceof Error ? error.name : 'unknown');return Response.json({error:'Unable to render report. Try Markdown or download the original JSON.'},{status:422});}
}
