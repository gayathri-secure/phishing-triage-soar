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

Hand-scored against the 15-sample corpus in `samples/`:

| Sample | Expected | Score | Rule that decided it |
|---|---|---|---|
| 01 newsletter-legit | BENIGN | ~5 | — |
| 02 internal-hr-policy | BENIGN | ~3 | private IP scored 0 |
| 03 vendor-invoice | BENIGN | ~3 | — |
| 04 password-reset | BENIGN | ~11 | — |
| 05 meeting-invite | BENIGN | ~3 | — |
| 06 forwarded-spf-fail | BENIGN | ~3 | **SPF fail + DKIM pass = 0** |
| 07 lookalike-domain | MALICIOUS | override | brand in non-legit From domain |
| 08 shortener | SUSPICIOUS | ~31 | shortener +20 |
| 09 reply-to-mismatch | SUSPICIOUS | ~38 | Reply-To mismatch +12 |
| 10 html-attachment | SUSPICIOUS | ~26 | HTML attachment +10 |
| 11 spoofed-sender | MALICIOUS | override | dmarc=fail on a protected brand |
| 12 macro-document | MALICIOUS | ~95 | macro ext + macro language |
| 13 bec-gift-card | MALICIOUS | override | dmarc=fail + BEC content |
| 14 homoglyph-domain | MALICIOUS | override | punycode in From domain |
| 15 quishing-qr | MALICIOUS | override | VT hash + quishing floor |

**15/15 on paper.** Samples 06 and 07 are the deliberate inverted pair: 06 looks
alarming (SPF fails) and is benign; 07 looks clean (all auth passes) and is
malicious. Any model that gets those two right by rule, rather than by luck, is
doing real work.

---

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
