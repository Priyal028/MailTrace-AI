"""Passive IOC enrichment and standards-aware SPF/DKIM/DMARC diagnostics.

Security boundary: an uploaded .eml file does not prove the SMTP peer IP or
which Authentication-Results/Received headers were added by a trusted MTA.
Therefore SPF is not evaluated from an uploaded message alone, and those
headers are displayed only as untrusted reported evidence.
"""
import ipaddress
import re
import time
from urllib.parse import urlparse

import requests

try:
    import dns.resolver
    import dns.exception
    import dns.name
    import dns.rdatatype
except Exception:  # DNS enrichment is optional for offline/local use.
    dns = None

URL_RE = re.compile(r'https?://[^\s<>"\']+', re.I)
DKIM_TAG_RE = re.compile(r'(?:^|;)\s*([a-zA-Z][a-zA-Z0-9_]*)\s*=\s*([^;]*)')


def extract_iocs(email):
    text = email.get('body', '') + ' ' + str(email.get('headers_raw', {}))
    candidates = URL_RE.findall(text) + email.get('html_links', [])
    urls = []
    for raw in candidates:
        u = raw.strip().rstrip(').,;!]}')
        if u and u not in urls:
            urls.append(u)
    domains = []
    for u in urls:
        try:
            d = (urlparse(u).hostname or '').lower().rstrip('.')
            if d and d not in domains:
                domains.append(d)
        except Exception:
            pass
    return {'urls': urls, 'domains': domains, 'attachments': email.get('attachments', [])}


def dns_records(domain, kind):
    if not dns:
        return []
    try:
        return [str(x).strip('"') for x in dns.resolver.resolve(domain, kind, lifetime=3)]
    except Exception:
        return []


def _dkim_signature_tags(value):
    return {k.lower(): v.strip() for k, v in DKIM_TAG_RE.findall(value or '')}


def _txt_rdata_bytes(answer):
    """Join the character-strings within ONE TXT RR, not separate RRs."""
    chunks = getattr(answer, 'strings', None)
    if chunks is not None:
        return b''.join(chunks)
    # dnspython compatibility fallback. TXT RDATA quoting is presentation-only.
    return str(answer).strip('"').encode('utf-8')


def _dns_txt_records(name, timeout=5):
    """Return one bytes item per DNS TXT RR, as required by dkimpy dnsfunc."""
    if dns is None:
        raise RuntimeError('dnspython is unavailable')
    if isinstance(name, bytes):
        name = name.decode('ascii', 'strict')
    answers = dns.resolver.resolve(name, 'TXT', lifetime=timeout)
    return [_txt_rdata_bytes(answer) for answer in answers]

# Backwards-compatible name retained for callers/tests from v2.2.
def _dns_txt_bytes(name, timeout=5):
    return _dns_txt_records(name, timeout)


def _verify_dkim_signatures(raw_bytes, header_items):
    """Verify each DKIM signature using original message bytes and DNS TXT RR data."""
    signatures = [v for k, v in header_items if k.lower() == 'dkim-signature']
    if not signatures:
        return {'status': 'none', 'detail': 'No DKIM-Signature header is present in this message.', 'signatures': []}
    if not raw_bytes:
        return {'status': 'not_checked', 'detail': 'Raw message bytes are unavailable for DKIM verification.', 'signatures': []}
    if dns is None:
        return {'status': 'not_checked', 'detail': 'dnspython is unavailable; DKIM public keys cannot be checked.', 'signatures': []}

    parsed = []
    for index, signature in enumerate(signatures):
        tags = _dkim_signature_tags(signature)
        domain = tags.get('d', '').rstrip('.').lower()
        selector = tags.get('s', '').rstrip('.').lower()
        if not domain or not selector or not tags.get('b') or not tags.get('bh'):
            parsed.append({'index': index, 'domain': domain, 'selector': selector, 'status': 'permerror', 'detail': 'DKIM signature is missing a required d=, s=, b= or bh= tag.'})
            continue
        # DKIM x= is an absolute Unix-time expiry. An expired signature is
        # invalid evidence, not a transient verifier exception.
        if 'x' in tags:
            try:
                expires_at = int(tags['x'])
            except (TypeError, ValueError):
                parsed.append({'index': index, 'domain': domain, 'selector': selector, 'status': 'permerror', 'detail': 'DKIM signature has a malformed x= expiration timestamp.'})
                continue
            if expires_at <= int(time.time()):
                parsed.append({'index': index, 'domain': domain, 'selector': selector, 'status': 'expired', 'expires_at': expires_at, 'detail': 'DKIM signature has expired (x= timestamp is in the past); it cannot authenticate this message now.'})
                continue
        qname = f'{selector}._domainkey.{domain}'
        try:
            key_records = _dns_txt_records(qname, timeout=5)
            key_records = [record for record in key_records if re.search(rb'(?:^|;)\s*p\s*=', record, re.I)]
            if not key_records:
                parsed.append({'index': index, 'domain': domain, 'selector': selector, 'status': 'permerror', 'detail': f'No usable DKIM public-key TXT record was found at {qname}.'})
                continue
            if len(key_records) > 1:
                parsed.append({'index': index, 'domain': domain, 'selector': selector, 'status': 'permerror', 'detail': f'Multiple DKIM public-key TXT records were found at {qname}; the selector is ambiguous.'})
                continue
            if any(re.search(rb'(?:^|;)\s*p\s*(?:;|$)', record, re.I) for record in key_records):
                parsed.append({'index': index, 'domain': domain, 'selector': selector, 'status': 'permerror', 'detail': 'The published DKIM key has an empty p= value (revoked key).'})
                continue
        except Exception as exc:
            if dns and isinstance(exc, (dns.exception.Timeout, getattr(dns.resolver, 'LifetimeTimeout', dns.exception.Timeout))):
                status, detail = 'temperror', 'DNS lookup timed out; signature validity could not be determined.'
            elif dns and isinstance(exc, getattr(dns.resolver, 'NXDOMAIN', Exception)):
                status, detail = 'permerror', f'No DNS name exists for {qname}.'
            else:
                status, detail = 'indeterminate', f'DKIM DNS lookup could not complete ({type(exc).__name__}); no cryptographic failure is asserted.'
            parsed.append({'index': index, 'domain': domain, 'selector': selector, 'status': status, 'detail': detail})
            continue

        try:
            import dkim
            verifier = dkim.DKIM(raw_bytes)
            valid = bool(verifier.verify(idx=index, dnsfunc=_dns_txt_records))
            parsed.append({'index': index, 'domain': domain, 'selector': selector, 'status': 'pass' if valid else 'fail', 'detail': 'Cryptographic DKIM signature verification succeeded.' if valid else 'The DNS public key was retrieved, but cryptographic verification failed.'})
        except ImportError:
            parsed.append({'index': index, 'domain': domain, 'selector': selector, 'status': 'not_checked', 'detail': 'dkimpy is not installed; install backend requirements to enable cryptographic verification.'})
        except Exception as exc:
            parsed.append({'index': index, 'domain': domain, 'selector': selector, 'status': 'indeterminate', 'detail': f'dkimpy could not complete verification ({type(exc).__name__}: {str(exc)[:180]}).'})

    statuses = [item['status'] for item in parsed]
    if 'pass' in statuses:
        overall = 'pass'
    elif statuses and all(s in ('fail', 'expired') for s in statuses):
        overall = 'fail'
    elif 'temperror' in statuses:
        overall = 'temperror'
    elif statuses and all(s in ('permerror', 'fail', 'expired') for s in statuses) and 'permerror' in statuses:
        overall = 'permerror'
    elif 'not_checked' in statuses:
        overall = 'not_checked'
    else:
        overall = 'indeterminate'
    detail = 'At least one DKIM signature passed cryptographic verification.' if overall == 'pass' else 'Per-signature diagnostics are shown below; inconclusive results are not treated as confirmed forgery.'
    return {'status': overall, 'detail': detail, 'signatures': parsed}


def _dmarc_tags(records):
    matches = [record for record in records if re.match(r'^\s*v\s*=\s*DMARC1\s*;', record, re.I)]
    if len(matches) != 1:
        return {}
    tags = {}
    for item in matches[0].split(';'):
        if '=' in item:
            key, value = item.split('=', 1)
            tags[key.strip().lower()] = value.strip().lower()
    if not tags.get('p') or tags.get('p') not in ('none', 'quarantine', 'reject'):
        return {}
    if tags.get('adkim', 'r') not in ('r', 's') or tags.get('aspf', 'r') not in ('r', 's'):
        return {}
    return tags


def _organizational_domain(domain):
    try:
        from publicsuffix2 import get_sld
        value = get_sld(domain, strict=True)
        return value.lower().rstrip('.') if value else None
    except Exception:
        # Exact-domain matching remains safe; do not guess suffix boundaries.
        return domain.lower().rstrip('.')


def _aligned(auth_domain, from_domain, mode='r'):
    if not auth_domain or not from_domain:
        return False
    a, f = auth_domain.lower().rstrip('.'), from_domain.lower().rstrip('.')
    if mode == 's':
        return a == f
    org_a, org_f = _organizational_domain(a), _organizational_domain(f)
    return bool(org_a and org_f and org_a == org_f)


def _discover_dmarc(from_domain):
    """Discover a From-domain DMARC record, then organizational-domain policy."""
    exact_records = dns_records('_dmarc.' + from_domain, 'TXT')
    exact_candidates = [r for r in exact_records if re.match(r'^\s*v\s*=\s*DMARC1(?:\s*;|\s*$)', r, re.I)]
    exact_tags = _dmarc_tags(exact_candidates)
    if exact_tags:
        return exact_records, exact_tags, from_domain, 'domain'
    # A present-but-invalid or duplicate DMARC record is an error, not a
    # reason to silently inherit an organizational-domain policy.
    if exact_candidates:
        return exact_records, {}, from_domain, 'invalid_domain_record'
    org_domain = _organizational_domain(from_domain)
    if org_domain and org_domain != from_domain:
        org_records = dns_records('_dmarc.' + org_domain, 'TXT')
        org_tags = _dmarc_tags(org_records)
        if org_tags:
            return org_records, org_tags, org_domain, 'organizational_domain'
    return exact_records, {}, from_domain, 'none'


def verify_domain_auth(domain, source_ip=None, envelope_from=None, raw_bytes=None, header_items=None, helo_domain=None):
    """Discover sender policies and independently evaluate available evidence.

    source_ip/envelope_from/helo_domain must come from trusted SMTP ingress,
    never from untrusted Received or Authentication-Results headers.
    """
    result = {
        'spf': {'status': 'not_checked', 'evaluation': 'not_checked', 'detail': 'SPF requires a trusted connecting IP and SMTP MAIL FROM identity from the receiving MTA.'},
        'dkim': {'status': 'not_checked', 'detail': 'DKIM verification requires a signature and its DNS public key.'},
        'dmarc': {'status': 'not_evaluated', 'alignment_status': 'not_evaluated', 'detail': 'DMARC requires policy discovery plus aligned SPF or DKIM authentication.'},
    }
    if not domain:
        result['spf'] = {'status': 'unknown', 'evaluation': 'not_checked', 'detail': 'Visible From domain unavailable.'}
        result['dkim'] = {'status': 'not_checked', 'detail': 'Visible From domain unavailable.'}
        result['dmarc'] = {'status': 'not_evaluated', 'alignment_status': 'not_evaluated', 'detail': 'Visible From domain unavailable.'}
        return result

    from_domain = domain.lower().rstrip('.')
    txt = dns_records(from_domain, 'TXT')
    spf_records = [record for record in txt if record.lower().startswith('v=spf1')]
    if len(spf_records) > 1:
        result['spf'] = {'status': 'multiple_records', 'evaluation': 'permerror', 'authentication_result': 'permerror', 'records': spf_records, 'detail': 'Multiple SPF records were published for this domain; SPF evaluation is a permanent error.'}
    else:
        result['spf'] = {'status': 'published' if spf_records else 'missing', 'records': spf_records, 'evaluation': 'not_checked', 'detail': 'SPF policy discovery only. Evaluation requires a trusted connecting IP and SMTP MAIL FROM identity.'}

    dmarc_records, dmarc_tags, policy_domain, policy_source = _discover_dmarc(from_domain)
    if dmarc_tags:
        applied_policy = dmarc_tags.get('sp', dmarc_tags.get('p')) if policy_domain != from_domain else dmarc_tags.get('p')
        result['dmarc'] = {'status': 'published', 'records': [r for r in dmarc_records if re.match(r'^\s*v\s*=\s*DMARC1\s*;', r, re.I)], 'alignment_status': 'not_evaluated', 'policy': dmarc_tags.get('p'), 'applied_policy': applied_policy, 'policy_domain': policy_domain, 'policy_source': policy_source, 'adkim': dmarc_tags.get('adkim', 'r'), 'aspf': dmarc_tags.get('aspf', 'r'), 'detail': 'DMARC policy discovered. Authentication/alignment is evaluated separately.'}
    else:
        result['dmarc'] = {'status': 'missing', 'records': [], 'alignment_status': 'not_evaluated', 'detail': 'No valid DMARC policy was discovered at the From domain or its organizational domain.'}

    # Uploaded .eml does not prove the SMTP peer or HELO. Do not infer these
    # values from Received headers, which may contain attacker-supplied lines.
    if source_ip and envelope_from and helo_domain:
        try:
            import spf
            code, explanation = spf.check2(i=source_ip, s=envelope_from, h=helo_domain)
            result['spf'].update({'evaluation': code, 'authentication_result': code, 'evaluation_detail': str(explanation)})
        except Exception as exc:
            result['spf']['evaluation'] = 'temperror'
            result['spf']['authentication_result'] = 'temperror'
            result['spf']['evaluation_detail'] = f'SPF evaluation could not complete ({type(exc).__name__}).'
    elif source_ip or envelope_from or helo_domain:
        result['spf']['evaluation_detail'] = 'Trusted SPF evaluation requires all three values: connecting IP, SMTP MAIL FROM and HELO domain.'

    result['dkim'] = _verify_dkim_signatures(raw_bytes, header_items or [])

    # Evaluate DMARC only from independently verified aligned identities.
    dkim_pass_aligned = any(
        sig.get('status') == 'pass' and _aligned(sig.get('domain'), from_domain, dmarc_tags.get('adkim', 'r'))
        for sig in result['dkim'].get('signatures', [])
    )
    spf_pass_aligned = False
    if result['spf'].get('evaluation') == 'pass' and envelope_from and '@' in envelope_from:
        spf_domain = envelope_from.rsplit('@', 1)[-1].lower().rstrip('.')
        spf_pass_aligned = _aligned(spf_domain, from_domain, dmarc_tags.get('aspf', 'r'))

    if not dmarc_tags:
        alignment, dmarc_status = 'not_evaluated', 'not_evaluated'
        detail = 'No valid DMARC policy was discovered; DMARC policy evaluation is unavailable.'
    elif dkim_pass_aligned or spf_pass_aligned:
        alignment, dmarc_status = 'pass', 'pass'
        detail = 'At least one independently authenticated identifier aligns with the visible From domain.'
    else:
        dkim_conclusive_no_pass = result['dkim'].get('status') in ('fail', 'permerror', 'none') or any(sig.get('status') == 'expired' for sig in result['dkim'].get('signatures', []))
        spf_conclusive_no_pass = result['spf'].get('evaluation') in ('fail', 'softfail', 'permerror', 'neutral', 'none')
        if dkim_conclusive_no_pass and spf_conclusive_no_pass:
            alignment, dmarc_status = 'fail', 'fail'
            detail = 'Neither DKIM nor SPF produced an aligned pass.'
        else:
            alignment, dmarc_status = 'not_evaluated', 'not_evaluated'
            detail = 'A DMARC policy exists, but the available evidence is insufficient to establish pass or fail.'
    result['dmarc'].update({'alignment_status': alignment, 'authentication_result': dmarc_status, 'dkim_aligned_pass': dkim_pass_aligned, 'spf_aligned_pass': spf_pass_aligned, 'detail': detail})
    return result


def enrich_iocs(iocs, ips):
    domains = []
    for domain in iocs['domains']:
        domains.append({'domain': domain, 'a_records': dns_records(domain, 'A'), 'mx_records': dns_records(domain, 'MX'), 'ns_records': dns_records(domain, 'NS')})
    geo = []
    for ip in ips:
        try:
            obj = ipaddress.ip_address(ip)
            if not obj.is_global:
                continue
            response = requests.get('https://ipwho.is/' + ip, timeout=4)
            data = response.json() if response.ok else {}
            ok = bool(data.get('success'))
            geo.append({'ip': ip, 'status': 'resolved' if ok else 'unavailable', 'country': data.get('country'), 'region': data.get('region'), 'city': data.get('city'), 'isp': (data.get('connection') or {}).get('isp'), 'org': (data.get('connection') or {}).get('org'), 'asn': (data.get('connection') or {}).get('asn'), 'note': 'Approximate network infrastructure location, not an attacker physical location.'})
        except Exception:
            geo.append({'ip': ip, 'status': 'unavailable', 'note': 'Lookup unavailable; no location inferred.'})
    return {'domains': domains, 'geolocation': geo}
