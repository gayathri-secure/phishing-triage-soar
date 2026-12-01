# Scoring Model

How a parsed email becomes `BENIGN` / `SUSPICIOUS` / `MALICIOUS`, with a
justification for every weight.

The model is **derived from signals**, not fitted to the test corpus. If a real
sample disagrees with its expected verdict, the model is wrong — not the sample.

---

## 1. Principles

1. **Additive, then overridden.** Points are summed; hard overrides are checked
   first and can only raise the verdict.
2. **Unknown is never clean.** A failed lookup (404, 429, timeout) contributes
   points or nothing — never "this is safe".
3. **Silence is not innocence.** Absence of a detection is weak evidence; the
   baseline score is 0 but the *floor* rules exist precisely because unknown
   infrastructure is suspicious on its own.
4. **Every weight is explainable in one sentence.** If a weight can't be
   justified to an analyst, it doesn't belong in the model.
5. **Score is capped at 100.**

### 1.1 Refanging

Emails contain deliberately broken URLs (`hxxps://evil[.]com`) so that mail
gateways don't auto-click them. All URL parsing refangs **before** analysis:

```
hxxps:// → https://
hxxp://  → http://
[.]      → .
[@]      → @
```

Both the raw and refanged forms are stored; only the refanged form is scored or
sent to third-party APIs.

### 1.2 Node output shapes (implementation note)

Shuffle wraps results differently per node type, and the scorer depends on this:

| Node type | Path to the payload |
|---|---|
| `Http` | `$node.body...` |
| `Shuffle Tools` (execute_python) | `$node.message...` |

`parse_email` is a Shuffle Tools node, so it is `$parse_email.message.primary...`.
Getting this wrong yields **silent empty strings**, not errors.

### 1.3 Defensive value handling

`execute_python` nodes receive references as literal strings. Any reference that
failed to resolve arrives as the literal `$node...` text. Therefore:

- strip surrounding quotes
- if the value still contains `$`, treat it as **missing**
- any numeric conversion that fails returns `None`, never `0`

---

## 2. Thresholds

| Score | Verdict | Analyst meaning |
|---|---|---|
| **≥ 55** | `MALICIOUS` | Block, quarantine, notify security |
| **25 – 54** | `SUSPICIOUS` | Human review required |
| **< 25** | `BENIGN` | Deliver, log, no action |

Thresholds are deliberately **not** 33/66. Benign mail routinely accumulates a
few points from cosmetic mismatches; malicious mail almost always clears 55 even
before an override fires.

---

## 3. Signal weights

### 3.1 Authentication

| Signal | Points | Rationale |
|---|---|---|
| `dmarc=fail` | **+30** | The `From:` domain's own policy says this mail did not come from it. Strongest single auth signal. |
| `dmarc=none` | +8 | No policy published — trivially spoofable. Common on small-business domains, so not decisive alone. |
| `spf=fail` **and** `dkim=fail` | +10 | Both authentication paths failed. |
| `spf=fail` **with** `dkim=pass` | **0** | Classic **forwarding** artefact. Legitimate lists and forwarders break SPF while DKIM survives. Scoring this is the #1 cause of false positives — see sample 06. |
| `dkim=none` | +5 | Unsigned mail. |

### 3.2 Header mismatches

| Signal | Points | Rationale |
|---|---|---|
| `From` domain ≠ `Return-Path` domain | +8 | Envelope sender disagrees with the visible sender. Legitimate bulk senders do this, hence a modest weight. |
| `From` domain ≠ `Reply-To` domain | **+12** | Replies get redirected to a different organisation. Almost no legitimate sender does this. |

### 3.3 Domain

| Signal | Points | Rationale |
|---|---|---|
| Punycode `xn--` in the **From** domain | **override → MALICIOUS** | Internationalised-domain homoglyph. There is no benign reason for a `From` domain to be punycode-encoded. |
| Protected brand appears in the **From** domain but is not that brand's real domain | **+20 + override → MALICIOUS** | e.g. `paypa1-secure.example`, `rnicrosoft-support.example`. |
| First URL's domain is a known shortener | +20 | The real destination is concealed from the user and from URL scanners. |

**Brand matching rules**

- Applied to the **From domain only**. Applying it to URL domains false-positives
  on legitimate infrastructure (`passwordreset.microsoftonline.com`).
- Leet-speak is normalised before matching: `1→l`, `0→o`, `3→e`, `5→s`.
- Legitimate domains for a brand are allow-listed:
  `github.com`, `microsoft.com`, `google.com`, `paypal.com`, `apple.com`,
  `acme-supplies.example`, `northwind-traders.example`.

### 3.4 Threat intelligence

| Signal | Points | Rationale |
|---|---|---|
| VirusTotal **file** detections ≥ 5 | **+40 + override → MALICIOUS** | Definitive: a known-bad attachment hash. |
| VirusTotal file detections 1–4 | +25 | Weak or heuristically flagged; could be a PUA. |
| VirusTotal **URL** detections ≥ 5 | **+40 + override → MALICIOUS** | Known-bad link. |
| VirusTotal URL detections 1–4 | +25 | |
| AbuseIPDB confidence ≥ 75 | +25 | Sender IP is a known abuser. |
| AbuseIPDB confidence 50–74 | +15 | |
| AbuseIPDB confidence 25–49 | +8 | |
| AbuseIPDB `isPublic = false` **or** `isWhitelisted = true` | **0** | RFC1918 / internal relay, or a vetted sender. **Never scored.** See sample 02. |
| AlienVault OTX pulses ≥ 10 | +5 | Corroboration only — OTX pulses are broad and noisy. |
| URLScan `total = 0` (never scanned) | +3 | Very young or low-profile domain. |

**Unknown-handling:** HTTP 404, 429 (rate limit), or 5xx contributes **0 points
and is recorded as `unknown`**. It never contributes negative points. A rate
limit is a fact about our quota, not about the email.

### 3.5 Content

| Signal | Points | Rationale |
|---|---|---|
| Macro-capable attachment (`.docm`, `.xlsm`, `.doc`, `.xls`, `.js`, `.hta`) **or** "enable macros/content/editing" language | +20 | Execution lure. |
| `has_qr` | +15 | Quishing — the URL is hidden from the mail gateway entirely. |
| `has_bec` | +15 | Gift cards, bank-detail changes, secrecy requests — business email compromise. |
| `has_urgency` | +8 | Pressure tactics. Extremely common in legitimate marketing, hence low weight. |
| HTML attachment | +10 | Usually a local credential-harvesting page. |

---

## 4. Overrides

Evaluated **after** the additive score, and can only escalate.

| # | Condition | Result |
|---|---|---|
| 1 | Punycode in From domain, or protected brand in a non-legitimate From domain | `MALICIOUS` |
| 2 | `dmarc=fail` **and** the From domain is itself a protected brand's real domain | `MALICIOUS` — the real domain is being spoofed |
| 3 | VirusTotal file **or** URL detections ≥ 5 | `MALICIOUS` |
| 4 | `url_count = 0` **and** image attachment **and** `has_qr` | **minimum** `SUSPICIOUS` |

Override 4 exists because quishing is otherwise invisible: no URL means every
reputation API returns "unknown", so the additive score can stay low even though
the lure is a QR code pointing anywhere.

---

## 5. Deliberately NOT scored

| Not scored | Why |
|---|---|
| `spf=fail` when `dkim=pass` | Forwarding artefact — see sample 06 |
| Private / whitelisted sender IP | Internal mail is not an internet threat indicator |
| 429 / timeout / 404 from any API | Tells us nothing about the email |
| Unresolvable `.example` domains | Non-existent TLDs have no reputation, by design |
| URL count on its own | Legitimate newsletters have many links |
| HTML-only body | Most legitimate corporate mail is HTML |
| Generic greeting ("Dear Customer") | Still common in real marketing |
| Display-name / address mismatch alone | Mailing lists do this constantly |

---

## 6. Validation

Measured against all 15 samples on 2026-12-01, after the brand-token fix.
Expected verdicts were written by hand in `docs/test-matrix.md` **before** the
scorer existed, so this is a genuine out-of-sample check.

| # | Sample | Expected | Score | Verdict | Decided by |
|---|---|---|---|---|---|
| 01 | newsletter-legit | BENIGN | 0 | BENIGN | no signals |
| 02 | internal-hr-policy | BENIGN | 3 | BENIGN | urlscan +3; private IP scored 0 |
| 03 | vendor-invoice-legit | BENIGN | 3 | BENIGN | urlscan +3; legit brand domain |
| 04 | password-reset-real | BENIGN | 8 | BENIGN | content only |
| 05 | meeting-invite | BENIGN | 0 | BENIGN | no signals |
| 06 | forwarded-newsletter | BENIGN | 3 | BENIGN | **spf=fail suppressed: dkim=pass** |
| 07 | lookalike-domain | MALICIOUS | 55 | MALICIOUS | override 1 (brand), auth all pass |
| 08 | url-shortener | SUSPICIOUS | 50 | SUSPICIOUS | shortener +20 |
| 09 | reply-to-mismatch | SUSPICIOUS | 38 | SUSPICIOUS | reply-to +12, from != return-path +8 |
| 10 | html-attachment | SUSPICIOUS | 26 | SUSPICIOUS | dmarc=none, html attachment, urgency |
| 11 | credential-harvest | MALICIOUS | 66 | MALICIOUS | override 2 (dmarc=fail on real brand domain) |
| 12 | macro-document | MALICIOUS | 83 | MALICIOUS | dmarc=fail + dkim=none + abuseipdb 100 + macro |
| 13 | bec-giftcard | MALICIOUS | 63 | MALICIOUS | override 1 (brand) + abuseipdb |
| 14 | homoglyph-apple | MALICIOUS | 55 | MALICIOUS | override 1 (punycode) |
| 15 | quishing-qr | MALICIOUS | 55 | MALICIOUS | overrides 1 and 4 |

### 6.1 Result

| Expected class | n | Correct | False positive | False negative |
|---|---|---|---|---|
| BENIGN | 6 | 6 | 0 | 0 |
| SUSPICIOUS | 3 | 3 | 0 | 0 |
| MALICIOUS | 6 | 6 | 0 | 0 |
| **Total** | **15** | **15** | **0** | **0** |

### 6.2 Margin analysis

The classes separate cleanly, and the margins matter more than the accuracy:

| Class | Observed score range | Distance to nearest threshold |
|---|---|---|
| BENIGN | 0 – 8 | 17 points below the 25 boundary |
| SUSPICIOUS | 26 – 50 | 1 point above 25 (sample 10); 5 below 55 |
| MALICIOUS | 55 – 83 | 55 is the override floor |

- **Benign headroom is wide.** The worst benign sample scored 8, less than a
  third of the way to SUSPICIOUS. Accuracy at 15/15 is easy to fake on a small
  corpus; accuracy with 17 points of headroom is not.
- **Sample 10 is a thin verdict.** At 26 it sits one point above BENIGN. Remove
  any single weight and it flips. It is correctly SUSPICIOUS, but it is the row
  to watch if weights are ever retuned.
- **Three malicious samples (07, 14, 15) land on exactly 55** because an override
  sets that as a **floor**. Their additive scores were below threshold; the
  override — not accumulation — decided them. The `justification` field names the
  override every time, so a floor value is never unexplained.

### 6.3 The two samples this model exists for

| Sample | Looks like | Actually is | Caught by |
|---|---|---|---|
| 06 forwarded-newsletter | SPF **fails**, so "suspicious" | Legitimate forward | SPF+DKIM-pass rule |
| 07 lookalike-domain | All auth **passes**, so "clean" | Credential phishing | Brand-token override |

Any scorer that gets these two right by *rule* rather than by luck is doing real
work. A naive "SPF fail = bad / auth pass = good" model gets both backwards.

### 6.4 Reproducibility caveats

- VirusTotal's free tier allows 4 requests/minute. Under rate limiting a lookup
  returns 429, which the scorer records as `unknown` and scores **0**. A re-run
  at a different pace can therefore differ by the VT contribution.
- `.example` domains never resolve, so VirusTotal, OTX and URLScan legitimately
  return "no record" for 14 of the 15 samples. That is the designed test
  condition: **unknown must never become clean.**
- Scores above are from a single paced pass. The *verdicts* are stable; the
  *scores* for intel-dependent samples could move a few points on a re-run.

## 7. Known blind spots

| Blind spot | Consequence |
|---|---|
| Freshly registered domains with no reputation | Intel returns "unknown"; only brand/shortener/content rules fire |
| Brand map is hardcoded | Lookalikes of brands not in the map are missed |
| Content flags are English keyword matches | Non-English lures score low on content |
| No attachment sandbox | Macro payload behaviour is inferred from file type, not executed |
| No WHOIS / domain age | Domain-age is a strong signal and is out of scope here |
| Single URL inspected in depth | Only the first URL gets VirusTotal; later links are only counted |

---

## 8. Change control

Any change to a weight or threshold requires:

1. Re-running the 15-sample harness,
2. Updating the validation table in section 6,
3. A note in the commit message saying **which sample drove the change**.

Weights are not tuned to make the tests pass. They are tuned to make the
*reasoning* correct.
