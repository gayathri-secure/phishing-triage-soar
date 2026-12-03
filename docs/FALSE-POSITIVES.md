# False Positives, False Negatives, and Known Gaps

Where the model is wrong, where it is likely to be wrong next, and what it would take to know.

## 1. What the 15/15 result actually proves

Measured on 15 samples: 0 false positives, 0 false negatives.

That is a **smoke test**, not validation. The corpus was written by the same person who wrote the
scoring model, the domains are `.example` (so most enrichment returns *unknown*), and the samples
were chosen to exercise specific rules. A model tuned against a corpus it was designed alongside
will score well on it. Three things are missing before the number means anything:

| Missing | Consequence |
|---|---|
| Real-world prevalence (phishing is a tiny fraction of mail) | Precision is meaningless without a base rate. A 1% FP rate on 10,000 emails is 100 tickets a day. |
| Adversarial samples | Every sample was written to be catchable. Nobody has tried to evade the model. |
| Held-out data | No train/test split. The thresholds were chosen by looking at these 15 results. |

The honest claim is: **the model behaves as designed on 15 known cases.** Not: the model detects
phishing.

## 2. Known false-positive paths

Cases where a benign email could score MALICIOUS or SUSPICIOUS. Ordered by how likely they are to
happen in a real inbox.

### 2.1 Forwarded mail from a real brand

**The path.** A user forwards a legitimate newsletter from a real company. Forwarding breaks SPF
(the forwarder's server is not an authorised sender) and often DKIM (body modified). The auth
signals fire. If the body also contains the brand token, the brand override fires and the score is
floored at 55 → MALICIOUS.

**Why it didn't happen here.** Sample 06 is exactly this shape, and it is saved only by the
suppression rule: `dmarc=fail` combined with a passing DKIM signature from a forwarding service is
treated as "broken by forwarding", not "forged". The rule is narrow. A forwarder that also breaks
DKIM, or a brand that publishes no DKIM at all, defeats it.

**Mitigation in place.** Suppression on the auth signals only. The brand override is *not*
suppressed, so a forwarded brand newsletter with a broken DKIM signature is a false positive.

### 2.2 The brand token is a real company name

**The path.** `BRANDS` matches on tokens (`acme`, `northwind`), not full legal names, deliberately —
that was the fix for samples 13 and 15. The cost is that any unrelated organisation containing the
token matches. "Acme Plumbing" quoting a job is not impersonating Acme Corp.

**Mitigation in place.** None. This is the direct trade-off of the token fix. The alternative
(full-name matching) produced false negatives, which are worse.

### 2.3 Legitimate internationalised domains

**The path.** The punycode override fires on any `xn--` domain. Most `xn--` domains are legitimate
businesses using non-Latin scripts — a Japanese or Arabic company, a Cyrillic brand. They are not
lookalikes; they are just not ASCII.

**Mitigation in place.** None. The override assumes punycode implies deception, which is wrong for
most of the internet outside Latin script.

### 2.4 VirusTotal detections on shared infrastructure

**The path.** The `>= 5 detections` override treats vendor consensus as ground truth. URL shorteners,
shared hosting, marketing redirectors and CDNs accumulate detections from low-quality vendors. A
legitimate `bit.ly` link in a press release can clear five.

**Mitigation in place.** The override requires 5 detections, not 1, which filters single-vendor
noise. It does not distinguish "this URL is malicious" from "this domain hosts other people's
malware".

### 2.5 Quishing floor on legitimate QR codes

**The path.** Zero URLs + an image attachment + a "scan this" phrase floors the score at SUSPICIOUS.
A legitimate event invitation with a QR code in the poster image hits all three.

**Mitigation in place.** None. The floor only reaches SUSPICIOUS, so it does not trigger the approval
gate, but it does create a ticket.

## 3. Known false-negative paths

Cases where a malicious email scores below the threshold. This is the expensive direction.

### 3.1 Text-only business email compromise

**The path.** No URLs, no attachments, no brand token. "Hi, I'm the CFO, I'm in a meeting, please
buy gift cards." Nothing in the model fires: auth passes (often a real compromised mailbox), there is
no infrastructure to look up, and the content rules look for urgency and payment language that a
careful attacker avoids.

**Why it matters.** BEC is the highest-loss category of email fraud and it is the category this model
is weakest against. A URL-centric pipeline is structurally blind to it.

**Mitigation in place.** Content keywords only. This is a known, accepted gap.

### 3.2 Compromised legitimate account

**The path.** The attacker sends from a real mailbox on a real domain, with valid SPF, DKIM and DMARC.
Every auth signal passes. The domain has years of clean reputation. The URL points at the real
company's real site. Nothing in the model can distinguish this from a normal email, because at the
protocol level it *is* a normal email.

**Mitigation in place.** None. No content-based model solves this. Detection requires behavioural
baselines (first contact, unusual request, new recipient) that this project does not have.

### 3.3 Newly registered domains

**The path.** A domain registered yesterday has no VirusTotal history, no OTX pulses, no URLScan
result. Every lookup returns *unknown*. Unknown is scored as zero points, so a brand-new phishing
domain that avoids the brand token scores low.

**Mitigation in place.** Deliberately none — the alternative (scoring unknown as suspicious) would
flag most of the corpus, since 14 of 15 samples are `.example` domains. The correct fix is a domain
age lookup, which is out of scope.

### 3.4 Image-only email

**The path.** The entire message is a single JPEG of text. No URLs, no extractable keywords, no
attachment of a risky type. The parser returns an empty body and the score is near zero.

**Mitigation in place.** None. Would require OCR.

### 3.5 Homoglyphs in the display name only

**The path.** `Аcme Support` with a Cyrillic `А`. The domain is clean, the display name is spoofed,
and the model scores domains and URLs, not display names.

**Mitigation in place.** None.

## 4. Process gaps

These are not scoring errors; they are ways the system produces wrong records.

| Gap | Effect | Status |
|---|---|---|
| No deduplication | Two people reporting one email produce two tickets and two approval requests. Metrics double-count. | Accepted. `report_id` is a timestamp, not a `Message-ID`. |
| Workflow B does not validate `report_id` | A typo or a stale id writes a `Decisions` row with no matching `Tickets` row. | Accepted. Observed during the build. |
| Append-only sheet | A corrected decision is a second row. "Last row wins" is a convention, not enforced. | Accepted. |
| No analyst feedback loop | Approve/deny is recorded but never feeds back into the score. The model cannot learn from its mistakes. | Accepted. This is the single highest-value next feature. |
| Approval gate is MALICIOUS only | SUSPICIOUS tickets are recorded but never actioned. A real threat that lands at 40 is silently filed. | Deliberate. Gating everything would drown the analyst. |

## 5. What I would fix first, in order

1. **Deduplicate on `Message-ID` plus a fuzzy body hash.** Cheap, removes double-counting, and makes
   the ticket count mean something.
2. **Domain age via WHOIS.** Directly addresses §3.3, the most common real-world miss, and needs no
   model change — it is one more signal.
3. **Allowlist of known-good senders and forwarders.** Kills §2.1, the most likely false positive,
   without weakening the brand override.
4. **Attachment sandbox.** Detects macro and exploit documents that file-type heuristics miss.
5. **Feedback loop.** Use the `Decisions` tab as labels. Even a simple "this sender was approved 12
   times, stop alerting" rule would cut false positives materially.

## 6. How this would be measured properly

- **Corpus.** Real reported mail, labelled by an analyst, at real prevalence — not 15 hand-written files.
- **Split.** Thresholds chosen on one half, measured on the other.
- **Metrics.** Recall at a fixed analyst capacity ("what fraction of malicious mail is caught in the
  top 20 tickets per day"), not raw accuracy.
- **Cost weighting.** A false negative is worth roughly 100 false positives in analyst time, so the
  threshold should be tuned to that ratio rather than to F1.
- **Adversarial testing.** Attempt to evade the model deliberately: strip URLs, use a clean domain,
  write in plain text. §3 predicts the result; the test would confirm it.
