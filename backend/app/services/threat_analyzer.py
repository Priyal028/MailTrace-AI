from urllib.parse import urlparse
from app.services.ml_detector import predict

SUSPICIOUS_WORDS=('verify your account','account will be suspended','within 24 hours','immediately','confirm your credentials','claim your reward','urgent action','password','payment failed')
def assess(email, headers, iocs, auth):
    text=(email.get('subject','')+' '+email.get('body','')).lower()
    ml=predict(email.get('subject','')+' '+email.get('body',''))
    points=[]; score=0
    def add(label,weight,detail):
        nonlocal score
        score+=weight; points.append({'indicator':label,'weight':weight,'detail':detail})
    if headers['reply_to_mismatch']: add('Reply-To domain mismatch',22,'Reply-To uses a different domain from the From address; legitimate services can also use separate support domains.')
    # Reported auth results are only medium-confidence evidence unless trusted receiver provenance is known.
    if headers['spf_header_status']=='fail': add('Reported SPF failure',12,'Reported in Authentication-Results; this header is not independently trusted by this prototype.')
    if headers['dkim_header_status']=='fail': add('Reported DKIM failure',12,'Reported in Authentication-Results; cryptographic verification is a separate check.')
    if headers['dmarc_header_status']=='fail': add('Reported DMARC failure',12,'Reported in Authentication-Results; this header is not independently trusted by this prototype.')
    if iocs['urls']:
        add('URL present',min(8,2+len(iocs['urls'])) ,f"{len(iocs['urls'])} URL(s) found; URL presence alone is not malicious.")
    if iocs['attachments']: add('Attachment present',5,f"{len(iocs['attachments'])} attachment(s); contents are not executed or scanned.")
    suspicious=[w for w in SUSPICIOUS_WORDS if w in text]
    if len(suspicious)>=2: add('Urgency / credential language',12,'Detected phrases: '+', '.join(suspicious[:5]))
    url_flags=[]
    for u in iocs['urls']:
        p=urlparse(u); host=(p.hostname or '').lower()
        if p.username or p.password: url_flags.append('URL contains user-info')
        if host and (host.replace('.','').isdigit() or p.netloc.startswith('[')): url_flags.append('URL uses an IP-literal host')
        if host.startswith('xn--') or '.xn--' in host: url_flags.append('Punycode hostname')
        if host and email.get('from_domain') and host!=email['from_domain'] and not host.endswith('.'+email['from_domain']):
            # This is a review clue, not a verdict: legitimate emails commonly link to third parties.
            pass
    for flag in sorted(set(url_flags)): add(flag,12,'URL structure warrants manual review; no URL was opened or contacted.')
    if ml['score']>=80: add('ML text signal',12,f"Demonstration model phishing-like score: {ml['score']}%; this is not a calibrated probability.")
    elif ml['score']>=65: add('ML text signal',6,f"Demonstration model phishing-like score: {ml['score']}%; this is not a calibrated probability.")
    score=min(100,score); level='HIGH' if score>=60 else 'MEDIUM' if score>=30 else 'LOW'
    return {'score':score,'level':level,'indicators':points,'ml':ml,'method':'Explainable indicators plus a small demonstration text classifier','disclaimer':'Triage assistance only. The bundled model is not production-grade and its score is not a probability. Verify evidence before action.'}
