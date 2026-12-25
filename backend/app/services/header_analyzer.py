import ipaddress, re
IP_RE = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')

def analyze_headers(email):
    items = email.get('header_items', list(email.get('headers_raw', {}).items()))
    received = [v for k, v in items if k.lower() == 'received']
    ips = []
    for header in received:
        for candidate in IP_RE.findall(header):
            try:
                ip = ipaddress.ip_address(candidate)
                if ip.is_global and candidate not in ips:
                    ips.append(candidate)
            except ValueError:
                pass
    auth = ' '.join(v for k, v in items if k.lower() == 'authentication-results').lower()
    def status(name):
        m = re.search(r'\b' + name + r'\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)', auth)
        return m.group(1) if m else 'not_found'
    sender = email.get('from_address', '')
    reply = email.get('reply_to_address', '')
    mismatch = bool(sender and reply and sender.split('@')[-1].lower() != reply.split('@')[-1].lower())
    return {
        'ips': ips, 'received_headers': received, 'reply_to_mismatch': mismatch,
        'authentication_results_present': bool(auth),
        'spf_header_status': status('spf'), 'dkim_header_status': status('dkim'),
        'dmarc_header_status': status('dmarc'),
        'header_note': 'Authentication-Results is untrusted unless it was added by a trusted receiving mail system. Received headers can also contain untrusted upstream entries.'
    }
