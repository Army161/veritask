import { getAuthenticatedUser } from '@/lib/auth';
import { getRunForUser } from '@/lib/store';
import { receiptDocument } from '@/lib/reports/document';
import { documentResponse, isExportFormat } from '@/lib/reports/render';

export async function GET(request:Request,{params}:{params:Promise<{id:string}>}) {
  const user=await getAuthenticatedUser(request);
  if(!user)return Response.json({error:'Unauthorized'},{status:401});
  const format=new URL(request.url).searchParams.get('format');
  if(!isExportFormat(format))return Response.json({error:'Choose md, pdf, docx or zip.'},{status:400});
  try{
    const run=await getRunForUser(user.id,(await params).id);
    return run ? await documentResponse(receiptDocument(run),format) : Response.json({error:'Run not found.'},{status:404});
  }catch(error){console.error('Receipt export failed',error instanceof Error ? error.name : 'unknown');return Response.json({error:'Unable to render receipt. Try Markdown or original JSON.'},{status:422});}
}
