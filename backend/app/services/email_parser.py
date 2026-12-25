from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
import re

MAX_BODY_CHARS = 100_000
class LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__(); self.links=[]; self.text=[]
    def handle_starttag(self, tag, attrs):
        if tag.lower() in ('a','area'):
            href=dict(attrs).get('href')
            if href: self.links.append(href)
    def handle_data(self, data): self.text.append(data)

def parse_email_bytes(content: bytes):
    msg = BytesParser(policy=policy.default).parsebytes(content)
    text_parts, html_parts, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart(): continue
        name = part.get_filename()
        if name:
            payload=part.get_payload(decode=True) or b''
            attachments.append({'filename':name,'content_type':part.get_content_type(),'size':len(payload)})
            continue
        try:
            payload=part.get_content()
            if isinstance(payload,str):
                if part.get_content_type()=='text/html': html_parts.append(payload)
                elif part.get_content_type()=='text/plain': text_parts.append(payload)
        except Exception: continue
    links=[]; html_text=[]
    for html in html_parts:
        parser=LinkExtractor()
        try: parser.feed(html); links.extend(parser.links); html_text.extend(parser.text)
        except Exception: pass
    body='\n'.join(text_parts) or '\n'.join(html_text)
    body=re.sub(r'\s+',' ',body).strip()[:MAX_BODY_CHARS]
    from_name,from_addr=parseaddr(str(msg.get('From','')))
    reply_name,reply_addr=parseaddr(str(msg.get('Reply-To','')))
    return {
        'from':str(msg.get('From','')),'from_address':from_addr.lower(),'from_name':from_name,
        'to':str(msg.get('To','')),'subject':str(msg.get('Subject','(no subject)')),
        'reply_to':str(msg.get('Reply-To','')),'reply_to_address':reply_addr.lower(),
        'return_path':str(msg.get('Return-Path','')),'message_id':str(msg.get('Message-ID','')),
        'date':str(msg.get('Date','')),'body':body,'html_links':links,'attachments':attachments,
        'headers_raw':{k:str(v) for k,v in msg.items()},'header_items':[(k,str(v)) for k,v in msg.items()],
        'raw_bytes':content,'from_domain':from_addr.rsplit('@',1)[-1].lower() if '@' in from_addr else ''
    }
