import json, re, io
from fastapi import APIRouter, UploadFile, File, HTTPException
from email.utils import parseaddr
from fastapi.responses import StreamingResponse
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from xml.sax.saxutils import escape
from app.models.database import get_connection
from app.services.email_parser import parse_email_bytes
from app.services.header_analyzer import analyze_headers
from app.services.intelligence import extract_iocs, verify_domain_auth, enrich_iocs
from app.services.threat_analyzer import assess
from app.services.campaign_analyzer import correlate

router=APIRouter()

def json_safe(obj):
 return json.loads(json.dumps(obj,default=str))

@router.get('/health')
def health(): return {"status":"ok","service":"MailTrace AI"}

@router.post('/analyze')
async def analyze_email(file: UploadFile=File(...)):
 if not file.filename.lower().endswith('.eml'):
  raise HTTPException(400,'Upload an .eml file only.')
 content=await file.read()
 if len(content)>5*1024*1024: raise HTTPException(413,'Email exceeds 5 MB limit.')
 if not content: raise HTTPException(400,'The uploaded email is empty.')
 if b'\x00' in content[:8192]: raise HTTPException(400,'The uploaded file does not look like a valid email message.')
 try: email=parse_email_bytes(content)
 except Exception as e: raise HTTPException(400,'Could not parse this email file.')
 headers=analyze_headers(email); iocs=extract_iocs(email)
 envelope_sender=parseaddr(email.get('return_path',''))[1].lower()
 auth=verify_domain_auth(email.get('from_domain'), source_ip=None, envelope_from=envelope_sender or email.get('from_address'), raw_bytes=content, header_items=email.get('header_items', []))
 threat=assess(email,headers,iocs,auth)
 enrich=enrich_iocs(iocs,headers['ips'])
 campaign=correlate(headers['ips'],iocs['domains'])
 result={"email":{k:v for k,v in email.items() if k not in ('raw_bytes','headers_raw','header_items')},"headers":headers,"iocs":iocs,"authentication":auth,"threat":threat,"geolocation":enrich['geolocation'],"domain_intelligence":enrich['domains'],"campaign":campaign}
 with get_connection() as c:
  cur=c.execute('INSERT INTO emails(filename,sender,subject,threat_score,threat_level,campaign_status,campaign_score,source_ips,domains,report_json) VALUES(?,?,?,?,?,?,?,?,?,?)',
   (file.filename,email['from'],email['subject'],threat['score'],threat['level'],campaign['status'],campaign['score'],json.dumps(headers['ips']),json.dumps(iocs['domains']),json.dumps(json_safe(result))))
  result['investigation_id']=cur.lastrowid
 return json_safe(result)

@router.get('/emails')
def history():
 with get_connection() as c: rows=c.execute('SELECT id,filename,sender,subject,threat_score,threat_level,campaign_status,campaign_score,created_at FROM emails ORDER BY id DESC LIMIT 100').fetchall()
 return [dict(r) for r in rows]

@router.get('/emails/{email_id}')
def detail(email_id:int):
 with get_connection() as c: r=c.execute('SELECT report_json FROM emails WHERE id=?',(email_id,)).fetchone()
 if not r: raise HTTPException(404,'Investigation not found')
 return json.loads(r['report_json'])

@router.get('/emails/{email_id}/report.pdf')
def pdf_report(email_id:int):
 with get_connection() as c: r=c.execute('SELECT report_json,filename FROM emails WHERE id=?',(email_id,)).fetchone()
 if not r: raise HTTPException(404,'Investigation not found')
 data=json.loads(r['report_json']); buf=io.BytesIO(); doc=SimpleDocTemplate(buf,pagesize=A4); styles=getSampleStyleSheet(); story=[]
 story += [Paragraph('MailTrace AI — Forensic Investigation Report',styles['Title']),Spacer(1,12)]
 e=data['email']; t=data['threat']
 rows=[['File',r['filename']],['From',e.get('from','')],['To',e.get('to','')],['Subject',e.get('subject','')],['Risk',f"{t['level']} ({t['score']}/100)"],['Campaign',data['campaign']['status']],['SPF policy',data.get('authentication',{}).get('spf',{}).get('status','unknown')],['SPF evaluation',data.get('authentication',{}).get('spf',{}).get('evaluation','not_checked')],['DKIM signature',data.get('authentication',{}).get('dkim',{}).get('status','unknown')],['DKIM detail',data.get('authentication',{}).get('dkim',{}).get('detail','')],['DMARC policy',data.get('authentication',{}).get('dmarc',{}).get('status','unknown')],['DMARC authentication',data.get('authentication',{}).get('dmarc',{}).get('authentication_result','not_evaluated')],['DMARC alignment',data.get('authentication',{}).get('dmarc',{}).get('alignment_status','not_evaluated')]]
 table=Table(rows,colWidths=[100,390]); table.setStyle(TableStyle([('BACKGROUND',(0,0),(0,-1),colors.lightgrey),('GRID',(0,0),(-1,-1),.4,colors.grey),('VALIGN',(0,0),(-1,-1),'TOP'),('PADDING',(0,0),(-1,-1),6)])); story.append(table); story.append(Spacer(1,14))
 for title,items in [('Threat indicators',t.get('indicators',[])),('URLs',data['iocs'].get('urls',[])),('Domains',data['iocs'].get('domains',[])),('Infrastructure geolocation',data.get('geolocation',[])),('Campaign matches',data['campaign'].get('matches',[]))]:
  story.append(Paragraph(title,styles['Heading2']))
  if not items: story.append(Paragraph('None recorded.',styles['BodyText']))
  for item in items:
   story.append(Paragraph(escape(str(item)[:1200]),styles['BodyText']))
  story.append(Spacer(1,8))
 story.append(Paragraph('Limitations: triage assistance only. SPF is not evaluated without trusted connecting IP, MAIL FROM and HELO evidence; DKIM uses original message bytes and DNS public keys; DMARC policy publication is separate from authentication and alignment; Authentication-Results headers may be forged; IP location is approximate; campaign overlap is not attribution.',styles['Italic']))
 doc.build(story); buf.seek(0)
 return StreamingResponse(buf,media_type='application/pdf',headers={'Content-Disposition':f'attachment; filename="mailtrace-report-{email_id}.pdf"'})
