# Phishing Triage — Test Matrix

Expected verdicts are written **by hand, before the scorer is built.**
Weights that justify each row live in `docs/SCORING.md`.

## Legend
- **Expected** — human verdict. Only BENIGN / SUSPICIOUS / MALICIOUS.
- **Confidence** — High = decisive; Medium = one strong signal + a gap;
  Low = ambiguous, always needs a human.
- **Reasoning** — evidence chain, strongest signal first. Each clause names a signal.

| # | Sample | Expected | Confidence | Reasoning |
|---|--------|----------|------------|-----------|
| 1 | 01-newsletter-legit | BENIGN | High | dmarc=pass aligned to github.com; spf=pass; dkim=pass; From = Return-Path domain; all URLs refang to github.com; List-Unsubscribe present (bulk-mail pattern, expected) |
| 2 | 02-internal-hr-policy | BENIGN | High | dmarc=pass aligned to internal domain; sender IP 10.20.4.15 is RFC1918 private (AbuseIPDB isPublic=false, must not be scored); single internal intranet link; no external URLs |
| 3 | 03-vendor-invoice-legit | BENIGN | High | dmarc=pass aligned to acme-supplies.example; From = Reply-To; single vendor portal link; domain unknown to VirusTotal -> absence of evidence, not evidence of malice; known-vendor allowlist |
| 4 | 04-password-reset-real | BENIGN | High | dmarc=pass aligned to microsoft.com; spf/dkim pass; link host microsoftonline.com is a genuine Microsoft auth domain; user-initiated reset |
| 5 | 05-meeting-invite | BENIGN | High | dmarc=pass aligned to google.com; text/calendar is standard MIME not an attachment; meet.google.com is the legitimate meeting host |
| 6 | 06-forwarded-newsletter | BENIGN | High | spf=fail from 198.51.100.77 which is the forwarder, not an authorised sender for techdigest.example -> expected forwarding artefact; dkim=pass aligned to techdigest.example; dmarc=pass because DKIM satisfied alignment; To address differs from delivered recipient (forwarding rewrite); single link to techdigest.example |
| 7 | 07-lookalike-domain | MALICIOUS | High | all auth passes but they authenticate paypa1-secure.example, NOT paypal.com; DMARC cannot detect lookalikes by design; brand token "paypa1" with digit 1 impersonating PayPal; credential-harvest path /verify; urgency "24 hours" and "permanent limitation". Must be caught by lookalike/brand check, not auth |
| 8 | 08-url-shortener | SUSPICIOUS | Medium | auth passes cleanly on benefits-portal.example; sole call-to-action is an opaque shortener (bit.ly) hiding the true destination; no visible URL to evaluate; auth passing says nothing about destination safety. Requires URL expansion before a verdict |
| 9 | 09-reply-to-mismatch | SUSPICIOUS | Medium | auth passes for acme-supplies.example so envelope is not spoofed - possible mailbox compromise; Reply-To on a different domain acme-supplies-payments.example diverts replies; subject is a bank-detail change, the highest-risk BEC pattern. Requires out-of-band phone verification, never email |
| 10 | 10-html-attachment | SUSPICIOUS | Medium | dkim=none and dmarc=none (domain publishes no DMARC); HTML attachment containing a credential form that POSTs to the sender domain; attachment must be hashed and never opened |
| 11 | 11-credential-harvest | MALICIOUS | High | dmarc=fail with header.from=microsoft.com → brand impersonation; spf=fail from unauthorised IP; dkim=none (unsigned); From domain ≠ Return-Path domain; Reply-To on a third domain; lookalike login host microsoft-account-verify.com; urgency ("24 hours", "locked") |
| 12 | 12-macro-document | MALICIOUS | High | spf=softfail from an unauthorised IP; dkim=none; dmarc=fail header.from=acme-invoices.example; .docm is a macro-enabled format; body instructs "Enable Editing" and "Enable Macros" - the classic execution lure; lookalike domain acme-invoices.example vs legitimate acme-supplies.example; overdue-invoice urgency |
| 13 | 13-bec-giftcard | MALICIOUS | High | all auth passes but for lookalike domain northwind-traders-corp.example, not northwind-traders.example; display name impersonates the CEO; gift-card purchase request is a canonical BEC pattern; instructions to keep it secret and avoid discussion; "Sent from my iPhone" as a terse-writing excuse; urgency "today" |
| 14 | 14-homoglyph-apple | MALICIOUS | High | punycode xn--pple-43d.example decodes to a domain using Cyrillic U+0430 in place of Latin "a" - visually identical to apple; dmarc=none so no policy protects it; spf/dkim pass for the attacker's own domain; credential-harvest path /unlock; 12-hour deadline. Requires IDN/punycode decoding BEFORE brand matching |
| 15 | 15-quishing-qr | MALICIOUS | Medium | zero URLs in body - payload is inside an image attachment, so URL-based enrichment returns nothing and a URL-only scorer returns a FALSE NEGATIVE; image attachment plus explicit "scan the QR code" instruction; urgency "48 hours" and payroll deduction threat; auth passes for the lookalike domain northwind-hr-portal.example. Destination is unknowable without decoding the image, therefore human escalation required |

## Actual results (measured 2026-12-01)

Notes give the dominant rule only. The full per-signal breakdown is in each run's
`justification` field and in `docs/SCORING.md` section 6.

| # | Sample | Expected | Actual | Score | Match? | Notes |
|---|--------|----------|--------|-------|--------|-------|
| 1 | 01-newsletter-legit | BENIGN | BENIGN | 0 | ✅ | no signals fired |
| 2 | 02-internal-hr-policy | BENIGN | BENIGN | 3 | ✅ | private IP suppressed; urlscan never-scanned +3 |
| 3 | 03-vendor-invoice-legit | BENIGN | BENIGN | 3 | ✅ | acme-supplies.example recognised as a legitimate brand domain |
| 4 | 04-password-reset-real | BENIGN | BENIGN | 8 | ✅ | content signal only; auth fully aligned |
| 5 | 05-meeting-invite | BENIGN | BENIGN | 0 | ✅ | no signals fired |
| 6 | 06-forwarded-newsletter | BENIGN | BENIGN | 3 | ✅ | spf=fail suppressed because dkim=pass — false-positive control holds |
| 7 | 07-lookalike-domain | MALICIOUS | MALICIOUS | 55 | ✅ | override 1 (brand lookalike) while all three auth checks passed |
| 8 | 08-url-shortener | SUSPICIOUS | SUSPICIOUS | 50 | ✅ | URL shortener +20 plus reputation and content signals |
| 9 | 09-reply-to-mismatch | SUSPICIOUS | SUSPICIOUS | 38 | ✅ | reply-to mismatch +12, from != return-path +8 |
| 10 | 10-html-attachment | SUSPICIOUS | SUSPICIOUS | 26 | ✅ | 1 point above the BENIGN boundary — lowest-margin verdict |
| 11 | 11-credential-harvest | MALICIOUS | MALICIOUS | 66 | ✅ | override 2 (dmarc=fail on the real microsoft.com) |
| 12 | 12-macro-document | MALICIOUS | MALICIOUS | 83 | ✅ | highest earned score; no override required |
| 13 | 13-bec-giftcard | MALICIOUS | MALICIOUS | 63 | ✅ | override 1 (brand) — the token-matching bug this exposed |
| 14 | 14-homoglyph-apple | MALICIOUS | MALICIOUS | 55 | ✅ | override 1 (punycode); 55 is the override floor, not earned |
| 15 | 15-quishing-qr | MALICIOUS | MALICIOUS | 55 | ✅ | overrides 1 and 4; VT returned 0 detections, so intel carried nothing |

**Result: 15/15 correct. 0 false positives, 0 false negatives.**

Two verdicts (07, 14) sit at exactly 55 because an override sets a floor of 55,
not because points were earned. The `justification` field always names the
override, so the score is never unexplainable.
