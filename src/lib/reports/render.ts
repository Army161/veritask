import crypto from 'node:crypto';
import type { SecurityDocument } from './document';
import { sha } from '../audits/workflow';

export type ExportFormat = 'md' | 'pdf' | 'docx' | 'zip';
const formats: Record<ExportFormat,string> = { md:'text/markdown; charset=utf-8',pdf:'application/pdf',docx:'application/vnd.openxmlformats-officedocument.wordprocessingml.document',zip:'application/zip' };
export function isExportFormat(v: string | null): v is ExportFormat { return v !== null && Object.hasOwn(formats,v); }
const digest = (b: Uint8Array) => crypto.createHash('sha256').update(b).digest('hex');
// Keep arbitrary source text literal, prevent markdown/raw HTML/link injection.
function mdText(s: string) { return s.replace(/[\\`*_{}\[\]()#+.!|>~<]/g,'\\$&').replace(/\r?\n/g,'\n    '); }
export function markdown(doc:SecurityDocument): Uint8Array {
  return Buffer.from(['# VeriTask | '+mdText(doc.title),'',mdText(doc.subtitle),'', '**Status:** '+mdText(doc.status),
    '**Reference:** '+mdText(doc.reference),'**Issued (UTC):** '+mdText(doc.date),'', ...doc.blocks.map(b=>
    (b.kind === 'heading' ? '## ' : b.kind === 'subheading' ? '### ' : b.kind === 'fact' ? '- ' : '')+mdText(b.text)+'\n')].join('\n'));
}
async function pdf(doc:SecurityDocument): Promise<Uint8Array> {
  const { PDFDocument, StandardFonts, rgb } = await import('pdf-lib');
  const out=await PDFDocument.create(), font=await out.embedFont(StandardFonts.Helvetica), bold=await out.embedFont(StandardFonts.HelveticaBold);
  const navy=rgb(.07,.13,.21), teal=rgb(.02,.44,.36), ink=rgb(.12,.19,.27), muted=rgb(.32,.40,.48);
  out.setTitle('VeriTask '+doc.title);out.setAuthor('VeriTask');out.setSubject(doc.status);
  out.setCreationDate(new Date(doc.date));out.setModificationDate(new Date(doc.date));
  const W=612,H=792,M=46, bottom=54, width=W-2*M;
  type Page=ReturnType<typeof out.addPage>; let page:Page, y=0;
  const printable=(s:string)=>Array.from(s.replace(/\r/g,'')).map(c=>{
    if(c==='\n')return c;
    try{font.encodeText(c);return c;}catch{return c==='\t'?' ':'[U+'+c.codePointAt(0)!.toString(16).toUpperCase()+']';}
  }).join('');
  function newPage(){
    if(out.getPageCount()>=300) throw new Error('PDF exceeds 300-page export limit; download Markdown or JSON.');
    page=out.addPage([W,H]);page.drawRectangle({x:0,y:H-47,width:W,height:47,color:navy});
    page.drawText('VERITASK  /  SECURITY ASSURANCE',{x:M,y:H-29,size:11,font:bold,color:rgb(1,1,1)});
    page.drawRectangle({x:0,y:H-50,width:W,height:3,color:teal});
    page.drawLine({start:{x:M,y:37},end:{x:W-M,y:37},color:rgb(.82,.86,.89)});
    page.drawText('Confidential  |  '+doc.reference.slice(0,44),{x:M,y:22,size:8,font,color:muted});
    page.drawText('Page '+out.getPageCount(),{x:W-M-42,y:22,size:8,font,color:muted});y=H-75;
  }
  function wrap(text:string,size:number,f:typeof font){
    const lines:string[]=[];
    for(const paragraph of printable(text).split('\n')){
      let line='';
      for(const word of paragraph.split(/\s+/)){
        const proposed=line?line+' '+word:word;
        if(f.widthOfTextAtSize(proposed,size)<=width){line=proposed;continue;}
        if(line){lines.push(line);line='';}
        if(f.widthOfTextAtSize(word,size)<=width){line=word;continue;}
        for(const char of word){if(f.widthOfTextAtSize(line+char,size)>width){lines.push(line);line='';}line+=char;}
      }
      lines.push(line);
    }return lines;
  }
  function draw(text:string,size:number,f:typeof font,color:ReturnType<typeof rgb>,gap:number){
    const lines=wrap(text,size,f),height=size+5;
    if(f===bold && y-bottom<height*3)newPage();
    for(const line of lines){if(y<bottom+height)newPage();page.drawText(line,{x:M,y,size,font:f,color});y-=height;}y-=gap;
  }
  newPage();draw(doc.title,25,bold,navy,4);draw(doc.subtitle,15,bold,ink,5);draw(doc.status,12,bold,teal,6);
  draw('Reference: '+doc.reference+' | UTC: '+doc.date,9,font,muted,18);
  for(const b of doc.blocks)draw(b.text,b.kind==='heading'?16:b.kind==='subheading'?12:10,b.kind==='heading'||b.kind==='subheading'?bold:font,b.kind==='heading'?teal:ink,b.kind==='heading'?8:4);
  draw('Unicode glyphs unavailable in the embedded standard font are encoded as [U+…]. Markdown, DOCX and JSON retain original text.',8,font,muted,2);
  return out.save();
}
async function word(doc:SecurityDocument):Promise<Uint8Array> {
  const {Document, Packer, Paragraph, TextRun, HeadingLevel, Header, Footer, AlignmentType, PageNumber}=await import('docx');
  // XML 1.0 excludes certain control characters; preserve their code points as visible notation.
  const xml=(t:string)=>t.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g,c=>'[U+'+c.charCodeAt(0).toString(16)+']');
  const p=(text:string,bold=false,color='243446',size=21)=>new Paragraph({spacing:{after:85},children:[new TextRun({text:xml(text),bold,color,size})]});
  const d=new Document({creator:'VeriTask',title:doc.title,description:doc.status,sections:[{
    properties:{page:{margin:{top:900,bottom:900,left:900,right:900}}},
    headers:{default:new Header({children:[p('VERITASK  /  SECURITY ASSURANCE',true,'08786A',22)]})},
    footers:{default:new Footer({children:[new Paragraph({alignment:AlignmentType.RIGHT,children:[new TextRun('CONFIDENTIAL  |  Page '),new TextRun({children:[PageNumber.CURRENT]})]})]})},
    children:[new Paragraph({heading:HeadingLevel.TITLE,children:[new TextRun({text:doc.title,bold:true,color:'102337'})]}),p(doc.subtitle,true,'102337',32),p(doc.status,true,'08786A',24),p('Reference: '+doc.reference+' | UTC: '+doc.date,false,'64748B',18),
      ...doc.blocks.map(b=>b.kind==='heading'||b.kind==='subheading'?new Paragraph({heading:b.kind==='heading'?HeadingLevel.HEADING_1:HeadingLevel.HEADING_2,keepNext:true,children:[new TextRun({text:xml(b.text),color:b.kind==='heading'?'08786A':'102337',bold:true})]}):p(b.text))],
  }]});return Packer.toBuffer(d);
}
export async function renderDocument(doc:SecurityDocument, format:ExportFormat) {
  const chars=doc.blocks.reduce((n,b)=>n+b.text.length,0);
  if(chars>1_500_000||doc.blocks.length>20_000)throw new Error('Report exceeds rendering limits; export canonical JSON or narrow scope.');
  if(format==='md')return markdown(doc);
  if(format==='pdf')return pdf(doc);
  if(format==='docx')return word(doc);
  const JSZip=(await import('jszip')).default, zip=new JSZip();
  const files:Record<string,Uint8Array>={'report.md':markdown(doc),'report.pdf':await pdf(doc),'report.docx':await word(doc),'evidence.json':Buffer.from(JSON.stringify(doc.evidence,null,2))};
  const manifest={schema:'veritask-export-manifest-v1',reference:doc.reference,issuedAt:new Date().toISOString(),files:Object.fromEntries(Object.entries(files).map(([name,bytes])=>[name,{sha256:digest(bytes),bytes:bytes.byteLength}]))};
  const commitment=sha(manifest),pem=process.env.VERITASK_AUDIT_SIGNING_PRIVATE_KEY;
  const key=pem?crypto.createPrivateKey(pem.replace(/\\n/g,'\n')):null;
  if(key&&key.asymmetricKeyType!=='ed25519')throw new Error('Audit export key must be Ed25519.');
  const signature=key?{algorithm:'Ed25519',publicKey:crypto.createPublicKey(key).export({type:'spki',format:'pem'}).toString(),value:crypto.sign(null,Buffer.from(commitment,'hex'),key).toString('base64')}:null;
  for(const [name,bytes]of Object.entries(files))zip.file(name,bytes);
  zip.file('export-manifest.json',JSON.stringify({manifest,sha256:commitment,signature},null,2));
  return zip.generateAsync({type:'uint8array',compression:'DEFLATE',compressionOptions:{level:4}});
}
export async function documentResponse(doc:SecurityDocument,format:ExportFormat) {
  const bytes=await renderDocument(doc,format);
  const safe=doc.reference.replace(/[^a-zA-Z0-9-]/g,'').slice(0,64)||'record';
  return new Response(new Uint8Array(bytes),{headers:{'Content-Type':formats[format],'Content-Disposition':'attachment; filename="veritask-'+safe+'.'+format+'"','Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff','X-VeriTask-Document-Sha256':digest(bytes)}});
}
