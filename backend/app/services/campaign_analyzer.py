"""Conservative indicator correlation; shared mail-provider infrastructure is weak evidence."""
import json
import ipaddress
import socket
from app.models.database import get_connection

COMMON_MAIL_DOMAINS = {
    'google.com','gmail.com','googlemail.com','outlook.com','hotmail.com','live.com',
    'microsoft.com','office365.com','amazonses.com','amazon.com','yahoo.com',
    'icloud.com','apple.com','protection.outlook.com'
}
COMMON_RDNS_SUFFIXES = (
    '.google.com', '.googleusercontent.com', '.outlook.com', '.protection.outlook.com',
    '.amazonses.com', '.yahoo.com', '.icloud.com'
)

def _is_common_mail_ip(ip):
    try:
        name = socket.gethostbyaddr(ip)[0].lower().rstrip('.')
        return name.endswith(COMMON_RDNS_SUFFIXES)
    except Exception:
        return False

def _is_common_domain(domain):
    d = domain.lower().strip('.')
    return any(d == x or d.endswith('.' + x) for x in COMMON_MAIL_DOMAINS)

def correlate(ips, domains):
    current_ips = set(ips)
    current_domains = {d.lower() for d in domains}
    matches = []
    with get_connection() as c:
        rows = c.execute('SELECT id,sender,subject,source_ips,domains,threat_score FROM emails ORDER BY id DESC LIMIT 200').fetchall()
    for r in rows:
        old_ips = set(json.loads(r['source_ips'] or '[]'))
        old_domains = {d.lower() for d in json.loads(r['domains'] or '[]')}
        common_ips = sorted(current_ips & old_ips)
        common_domains = sorted(current_domains & old_domains)
        if not common_ips and not common_domains:
            continue
        strong_domains = [d for d in common_domains if not _is_common_domain(d)]
        common_provider_ips = [ip for ip in common_ips if _is_common_mail_ip(ip)]
        other_ips = [ip for ip in common_ips if ip not in common_provider_ips]
        # Generic hosting/mail relay overlap is deliberately low-weight.
        points = len(strong_domains) * 30 + len(other_ips) * 8 + len(common_provider_ips) * 2
        points += min(10, max(0, int(r['threat_score'] or 0)) // 10)
        matches.append({
            'email_id': r['id'], 'sender': r['sender'], 'subject': r['subject'],
            'shared_ips': common_ips, 'shared_domains': common_domains,
            'strong_shared_domains': strong_domains,
            'common_provider_ips': common_provider_ips,
            'previous_score': r['threat_score'], 'overlap_score': min(100, points),
            'interpretation': 'Shared common-provider IPs are weak evidence; repeated non-provider domains are stronger evidence.'
        })
    score = max((m['overlap_score'] for m in matches), default=0)
    meaningful = [m for m in matches if m['overlap_score'] >= 30]
    return {
        'status': 'POSSIBLE_LINK' if meaningful else 'NO_MATCH_FOUND',
        'score': score,
        'matches': matches,
        'note': 'Only stronger indicator overlap is labelled a possible link. Shared cloud or email-provider infrastructure is weak evidence and does not prove a campaign or actor.'
    }
