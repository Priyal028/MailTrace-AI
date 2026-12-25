"""Smoke test for the current parser and analysis pipeline."""
from pathlib import Path
import unittest

from app.services.email_parser import parse_email_bytes
from app.services.header_analyzer import analyze_headers
from app.services.intelligence import extract_iocs
from app.services.threat_analyzer import assess


class EmailParserSmokeTests(unittest.TestCase):
    def test_all_sample_emails_run_through_analysis(self):
        samples = Path(__file__).resolve().parent.parent / 'sample_emails'
        for sample in samples.glob('*.eml'):
            with self.subTest(sample=sample.name):
                email = parse_email_bytes(sample.read_bytes())
                headers = analyze_headers(email)
                iocs = extract_iocs(email)
                # Header-reported results are not treated as independently verified.
                auth = {
                    'spf': {'status': 'not_checked', 'evaluation': 'not_checked'},
                    'dkim': {'status': 'none', 'signatures': []},
                    'dmarc': {'status': 'not_evaluated', 'authentication_result': 'not_evaluated'},
                }
                threat = assess(email, headers, iocs, auth)
                self.assertTrue(email['subject'])
                self.assertIn('urls', iocs)
                self.assertGreaterEqual(threat['score'], 0)
                self.assertLessEqual(threat['score'], 100)
                if 'synthetic_bank_phishing' in sample.name:
                    self.assertGreaterEqual(threat['score'], 60)


if __name__ == '__main__':
    unittest.main()
