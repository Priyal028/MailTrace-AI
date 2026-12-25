# MailTrace AI — Hackathon Prototype v2.3

A local `.eml` email triage and forensic-intelligence prototype for controlled demonstrations and authorized email analysis. It is not a production SOC platform and does not identify an attacker's physical location or identity.

## v2.3 authentication-engine corrections

- **DKIM TXT handling corrected:** the DNS callback now returns a list containing one byte string per TXT resource record. TXT character-string chunks are joined only within their own record. This avoids accidentally merging separate DNS records before dkimpy verifies the signature.
- **Original message bytes preserved:** cryptographic verification is performed against the exact uploaded `.eml` bytes, not reconstructed/refolded headers.
- **Per-signature DKIM diagnostics:** no signature, malformed signature, expired `x=` timestamp, missing/revoked/ambiguous key, DNS timeout, cryptographic failure, pass and indeterminate verifier errors remain distinct. Expired signatures are explicitly reported as expired rather than being hidden as a generic verifier exception.
- **DMARC organizational-domain fallback:** if a subdomain has no DMARC record, discovery checks its organizational domain and applies the `sp=` policy where applicable. A present-but-invalid or duplicate subdomain DMARC record is not silently bypassed.
- **DMARC alignment:** relaxed and strict DKIM/SPF alignment are handled separately. DMARC passes only when at least one independently verified aligned mechanism passes. It fails only when both mechanisms are conclusively non-passing; otherwise the result remains `not_evaluated`.
- **Policy vs authentication separated:** SPF/DMARC policy publication is not overwritten by authentication results. The dashboard and PDF show policy, mechanism evaluation, DMARC authentication and alignment as separate fields.
- **SPF safety boundary:** SPF evaluation requires trusted SMTP connecting IP, MAIL FROM and HELO values. An uploaded `.eml` cannot establish these reliably; values are never inferred from attacker-controlled `Received` or `Authentication-Results` headers.
- Updated dashboard version label to v2.3 and aligned PDF diagnostics with the API response.

## Other prototype capabilities

- Parses raw `.eml` files and preserves duplicate headers.
- Extracts plain-text and HTML links without opening them.
- Displays sender, reply-to, header-authentication claims, URLs, domains, attachments and approximate public-IP infrastructure geolocation.
- Uses explainable weighted indicators plus a small demonstration text classifier.
- Correlates repeated indicators across locally stored investigations.
- Generates downloadable forensic PDF reports.

## Requirements

- Python 3.10+
- Node.js 20.19+ or 22.12+
- Internet/DNS access for live DNS lookups and IP enrichment.

## Run on Windows / VS Code

1. Extract the ZIP and open the `mailtrace-ai` folder in VS Code.
2. In Terminal 1:
   ```powershell
   cd backend
   .\\run_windows.bat
   ```
   Wait for Uvicorn at `http://127.0.0.1:8000`.
3. In Terminal 2:
   ```powershell
   cd frontend
   npm install
   npm run dev
   ```
4. Open the Vite URL, normally `http://localhost:5173`.
5. API docs: `http://127.0.0.1:8000/docs`.

The Windows launcher creates a virtual environment and installs `backend/requirements.txt`, including `dkimpy`, `dnspython`, `publicsuffix2` and `pyspf`.

## Run automated backend tests

From the `backend` folder:

```powershell
.venv\\Scripts\\activate
python -m unittest discover -v
```

The suite covers DKIM DNS TXT record boundaries and callback contract, DKIM status handling, DMARC tag validation, strict/relaxed alignment, organizational-domain fallback, policy/authentication separation, SPF trust requirements, and both bundled `.eml` samples.

## Test emails

- `sample_emails/test_email.eml` — benign-style demo message.
- `sample_emails/synthetic_bank_phishing_test.eml` — fictional phishing-style training sample. It must not be sent to anyone; its example domains and reserved IP are not real threat infrastructure.

Only inspect messages you are authorized to analyze. Do not upload messages containing passwords, OTPs, recovery codes or confidential content. Do not click extracted links or open attachments.

## Important limitations

- **No real Gmail DKIM result is claimed by the automated tests.** A real signature still requires the user's actual `.eml`, live DNS availability, installed dkimpy and successful cryptographic verification. If verification cannot complete, the correct outcome is `indeterminate`/`temperror`/`not_checked`, not a guessed pass or fail.
- SPF remains `not_checked` in the current upload workflow because it has no trusted receiving-MTA SMTP peer metadata. A raw email's `Received` and `Authentication-Results` fields may be forged or inserted upstream.
- DMARC alignment is only as strong as the independently verified DKIM and trusted-ingress SPF evidence available to the tool.
- The bundled text classifier has a tiny illustrative training corpus. Its output is not a calibrated probability and must not be marketed as measured detection accuracy.
- URL extraction is passive: no redirects are followed and no suspicious URLs are visited or detonated. URL reputation verdicts are not implemented.
- IP geolocation is approximate network-infrastructure context, not attribution.
- Attachments are listed by metadata only; they are not extracted, executed or malware-scanned.
- Campaign correlation is an investigative lead, not proof of a common actor.
- This local prototype has no user authentication, multi-tenant isolation, retention workflow, malware sandbox or hardened production deployment. Do not expose it to the public internet.
