import sys
import types
import unittest
from unittest.mock import patch

from app.services import intelligence as intel


class DkimDiagnosticTests(unittest.TestCase):
    def test_no_signature_is_not_a_failure(self):
        result = intel._verify_dkim_signatures(b'Subject: test\r\n\r\nhello', [('Subject', 'test')])
        self.assertEqual(result['status'], 'none')

    def test_malformed_signature_is_permerror_not_crypto_fail(self):
        result = intel._verify_dkim_signatures(
            b'Subject: test\r\n\r\nhello',
            [('DKIM-Signature', 'v=1; a=rsa-sha256; b=abc;')],
        )
        self.assertEqual(result['status'], 'permerror')

    def test_expired_dkim_signature_is_reported_as_expired(self):
        class Resolver:
            @staticmethod
            def resolve(name, kind, lifetime):
                return []
        fake_dns = types.SimpleNamespace(resolver=Resolver())
        signature = 'v=1; a=rsa-sha256; d=example.com; s=s; b=ABC; bh=HASH; x=100'
        with patch.object(intel, 'dns', fake_dns), patch.object(intel.time, 'time', return_value=200):
            result = intel._verify_dkim_signatures(b'Subject: test\r\n\r\nhello', [('DKIM-Signature', signature)])
        self.assertEqual(result['status'], 'fail')
        self.assertEqual(result['signatures'][0]['status'], 'expired')

    def test_dmarc_tags_parse_alignment_modes(self):
        tags = intel._dmarc_tags(['v=DMARC1; p=reject; adkim=s; aspf=r'])
        self.assertEqual(tags['p'], 'reject')
        self.assertEqual(tags['adkim'], 's')
        self.assertEqual(tags['aspf'], 'r')

    def test_invalid_or_duplicate_dmarc_records_are_rejected(self):
        self.assertEqual(intel._dmarc_tags(['v=DMARC1; p=bogus']), {})
        self.assertEqual(intel._dmarc_tags(['v=DMARC1; p=reject', 'v=DMARC1; p=none']), {})

    def test_strict_alignment_requires_exact_domain(self):
        self.assertTrue(intel._aligned('example.com', 'example.com', 's'))
        self.assertFalse(intel._aligned('mail.example.com', 'example.com', 's'))

    def test_relaxed_alignment_uses_organizational_domain(self):
        with patch.object(intel, '_organizational_domain', side_effect=lambda d: 'example.com' if d.endswith('example.com') else 'example.net'):
            self.assertTrue(intel._aligned('mail.example.com', 'example.com', 'r'))
            self.assertFalse(intel._aligned('example.net', 'example.com', 'r'))

    def test_txt_resolver_keeps_resource_records_separate(self):
        class RR:
            def __init__(self, strings): self.strings = strings
        class Resolver:
            @staticmethod
            def resolve(name, kind, lifetime):
                return [RR((b'v=DKIM1; p=abc', b'def')), RR((b'v=DKIM1; p=xyz',))]
        fake_dns = types.SimpleNamespace(resolver=Resolver())
        with patch.object(intel, 'dns', fake_dns):
            records = intel._dns_txt_records('s._domainkey.example.com')
        self.assertEqual(records, [b'v=DKIM1; p=abcdef', b'v=DKIM1; p=xyz'])
        self.assertEqual(len(records), 2)

    def test_dkim_verifier_receives_list_of_txt_records(self):
        class RR:
            strings = (b'v=DKIM1; p=PUBLICKEY',)
        class Resolver:
            @staticmethod
            def resolve(name, kind, lifetime): return [RR()]
        fake_dns = types.SimpleNamespace(resolver=Resolver())
        observed = {}
        class FakeDKIM:
            def __init__(self, raw): observed['raw'] = raw
            def verify(self, idx, dnsfunc):
                observed['records'] = dnsfunc(b's._domainkey.example.com')
                return True
        fake_dkim = types.SimpleNamespace(DKIM=FakeDKIM)
        signature = 'v=1; a=rsa-sha256; d=example.com; s=s; b=ABC; bh=HASH'
        with patch.object(intel, 'dns', fake_dns), patch.dict(sys.modules, {'dkim': fake_dkim}):
            result = intel._verify_dkim_signatures(b'Subject: test\r\n\r\nbody', [('DKIM-Signature', signature)])
        self.assertEqual(result['status'], 'pass')
        self.assertEqual(observed['records'], [b'v=DKIM1; p=PUBLICKEY'])
        self.assertTrue(observed['raw'].startswith(b'Subject: test'))


class DmarcEvaluationTests(unittest.TestCase):
    def test_org_domain_policy_fallback_for_subdomain(self):
        def records(name, kind):
            if name == '_dmarc.example.com':
                return ['v=DMARC1; p=reject; sp=quarantine; adkim=s; aspf=r']
            return []
        with patch.object(intel, 'dns_records', side_effect=records), patch.object(intel, '_organizational_domain', return_value='example.com'):
            raw, tags, policy_domain, source = intel._discover_dmarc('mail.example.com')
        self.assertEqual(policy_domain, 'example.com')
        self.assertEqual(source, 'organizational_domain')
        self.assertEqual(tags['sp'], 'quarantine')

    def test_invalid_subdomain_record_does_not_fall_back(self):
        def records(name, kind):
            if name == '_dmarc.mail.example.com':
                return ['v=DMARC1; p=invalid']
            if name == '_dmarc.example.com':
                return ['v=DMARC1; p=reject']
            return []
        with patch.object(intel, 'dns_records', side_effect=records), patch.object(intel, '_organizational_domain', return_value='example.com'):
            _, tags, policy_domain, source = intel._discover_dmarc('mail.example.com')
        self.assertEqual(tags, {})
        self.assertEqual(policy_domain, 'mail.example.com')
        self.assertEqual(source, 'invalid_domain_record')

    def test_policy_publication_is_separate_from_authentication_result(self):
        with patch.object(intel, 'dns_records', side_effect=lambda name, kind: ['v=spf1 -all'] if name == 'example.com' else (['v=DMARC1; p=reject'] if name == '_dmarc.example.com' else [])), patch.object(intel, '_verify_dkim_signatures', return_value={'status': 'none', 'detail': 'No signature', 'signatures': []}):
            result = intel.verify_domain_auth('example.com', raw_bytes=b'raw', header_items=[])
        self.assertEqual(result['spf']['status'], 'published')
        self.assertEqual(result['spf']['evaluation'], 'not_checked')
        self.assertEqual(result['dmarc']['status'], 'published')
        self.assertEqual(result['dmarc']['authentication_result'], 'not_evaluated')

    def test_uploaded_email_does_not_trigger_spf_without_trusted_ingress(self):
        with patch.object(intel, 'dns_records', return_value=[]), patch.object(intel, '_verify_dkim_signatures', return_value={'status': 'none', 'detail': 'No signature', 'signatures': []}):
            result = intel.verify_domain_auth('example.com', raw_bytes=b'raw', header_items=[])
        self.assertEqual(result['spf']['evaluation'], 'not_checked')


if __name__ == '__main__':
    unittest.main()
