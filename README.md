# Phishing Triage & Auto-Response with SOAR

An email phishing triage pipeline built on [Shuffle](https://shuffler.io), four threat-intelligence
providers across five lookups, a Google Sheets ticket store, and a Splunk SIEM for campaign detection. A reported `.eml` is parsed, enriched, scored, and turned
into a ticket in under ten seconds. Anything scored **MALICIOUS** stops at a human approval gate
before an action is recorded.

Portfolio project. Lab environment, not production. See [What this is not](#what-this-is-not).

![Architecture and results](docs/screenshots/hero.png)

## Walkthrough

A reported `.eml` becomes a ticket, a decision, and a searchable log event.

| Step | What you're looking at |
|---|---|
| 1 | **Submit** — `report_phish.ps1` posts the raw email and returns a `report_id` |
| 2 | **Parse** — headers, auth results, body, URLs, attachments, received chain |
| 3 | **Enrich** — VirusTotal, URLScan, AbuseIPDB, AlienVault OTX, in parallel |
| 4 | **Score** — [55, MALICIOUS, justification](docs/screenshots/05-score-verdict-malicious.png) |
| 5 | **Ticket** — [one row per report](docs/screenshots/07-google-sheet-tickets.png) |
| 6 | **Gate** — [malicious stops for approval](docs/screenshots/06-discord-approval-request.png) |
| 7 | **Decide** — [recorded by a second workflow](docs/screenshots/08-discord-decision-recorded.png) |
| 8 | **Detect** — [same domain twice = a campaign](docs/screenshots/10-splunk-repeat-campaign.png) |

Steps 1–4 are automated. Step 6 is the only human action, and it never blocks the pipeline.

---

## The problem

Two emails arrive in the same inbox on the same morning.

| | Sample 06 | Sample 07 |
|---|---|---|
| SPF | **fail** | pass |
| DKIM | pass | pass |
| DMARC | fail | pass |
| Sender domain | lookalike | lookalike |
| Human verdict | "suspicious, forwarded newsletter" | "looks fine, all the checks passed" |
| **Actual** | **benign** (forwarded, auth broken by forwarding) | **malicious** (brand impersonation) |

Authentication results are the signal everyone trusts and the one an attacker can satisfy.
This pipeline scores the *content and infrastructure* of the email instead, and treats
"no reputation data" as **unknown**, never as clean.

## What it does

1. Accepts a reported email as base64 `.eml` over a webhook, with a `report_id` and the time it was reported.
2. Parses headers, authentication results, body, URLs, attachments, and the received chain.
3. Runs five enrichment lookups in parallel: VirusTotal (file hash + URL), AbuseIPDB (sender IP),
   AlienVault OTX (domain), URLScan.io (domain).
4. Scores the email with an additive model and hard overrides; emits a verdict, a numeric score,
   a justification string, and the list of signals that fired.
5. Always writes a ticket row. If the verdict is MALICIOUS, also posts an approval request to Discord.
6. A second, separate workflow consumes the analyst's approve/deny, writes a decision row, and
   posts the outcome. Triage never blocks waiting for a human.
7. Emits one structured JSON event per report to Splunk, where reports are aggregated into dashboards
   and a repeat-domain detection catches campaigns the workflow cannot see.

## Architecture

```mermaid
flowchart LR
    R["Reporter<br/>.eml"] --> WA["Workflow A<br/>Triage"]
    WA --> TI["5 threat-intel APIs"]
    WA --> GS[("Google Sheets<br/>Tickets")]
    WA -->|"MALICIOUS only"| DC["Discord<br/>approval request"]
    DC --> AN["Analyst"]
    AN --> WB["Workflow B<br/>Decision"]
    WB --> GS2[("Google Sheets<br/>Decisions")]
    WB --> DC
    WA -->|"JSON event"| SP["Splunk<br/>index=phishing"]
```

Full diagrams, data contracts and design rationale: **[docs/architecture.md](docs/architecture.md)**.

## Results

Scoring model 1.0, measured against 15 hand-labelled samples (6 benign, 3 suspicious, 6 malicious):

| Ground truth | Samples | BENIGN | SUSPICIOUS | MALICIOUS |
|---|---:|---:|---:|---:|
| Benign | 6 | **6** | 0 | 0 |
| Suspicious | 3 | 0 | **3** | 0 |
| Malicious | 6 | 0 | 0 | **6** |

**15/15 correct. 0 false positives, 0 false negatives.**

The samples are `.example` domains by design, so most enrichment returns *unknown* — the score has
to hold up without reputation data. Per-sample scores, the signals that fired, and the margin between
each verdict and its threshold are in [docs/test-matrix.md](docs/test-matrix.md).
Weights and overrides: [docs/SCORING.md](docs/SCORING.md).

| | |
|---|---|
| ![Approval request](docs/screenshots/06-discord-approval-request.png) | ![Ticket log](docs/screenshots/07-google-sheet-tickets.png) |
| Approval request in Discord | Append-only ticket log in Google Sheets |

## Repository layout

```
tools/
  parse_eml.py        # MIME -> structured JSON (reference copy of the Shuffle node)
  score_verdict.py    # scoring model 1.0 (reference copy of the Shuffle node)
  report_phish.ps1    # submit a .eml to Workflow A
  decide_phish.ps1    # submit approve/deny to Workflow B
  ticket_webapp.gs    # Apps Script endpoint that appends to Google Sheets
samples/
  benign/ suspicious/ malicious/    # 15 .eml files, fictional .example domains
docs/
  architecture.md     # diagrams + design decisions
  SCORING.md          # weights, overrides, thresholds
  test-matrix.md      # 15 samples, expected vs measured
  wiring.md           # every node, URL, secret and parent, in order
  RUNBOOK.md          # how to run and how to fix it
  FALSE-POSITIVES.md  # where the model is wrong, and why
  screenshots/
workflow/             # scrubbed Shuffle workflow exports
```

## Running it

Prerequisites: a Shuffle cloud account, free-tier API keys for the four intel sources, a Discord
webhook, and a Google Sheet with an Apps Script web app deployed against it.

```powershell
$env:SHUFFLE_WEBHOOK          = "https://shuffler.io/api/v1/hooks/webhook_..."
$env:SHUFFLE_DECISION_WEBHOOK = "https://shuffler.io/api/v1/hooks/webhook_..."

.\tools\report_phish.ps1 -Path .\samples\malicious\12-payroll-update.eml
.\tools\decide_phish.ps1 -ReportId RPT-20261201090000 -Decision approve -Analyst "gayathri"
```

Node-by-node rebuild order, the secret matrix, and a failure-to-first-check table are in
[docs/wiring.md](docs/wiring.md). Nothing in this repo contains a live key; every secret is read
from an environment variable or a Shuffle credential.

## What this is not

- **No mail gateway.** Quarantine is recorded as an action, not executed against a real mailbox.
- **No attachment sandbox.** Macro risk is inferred from file type and body text.
- **No WHOIS or domain-age lookup.** A three-day-old domain scores the same as a three-year-old one.
- **No deduplication.** `report_id` is a timestamp, so two people reporting the same email produce
  two tickets.
- **No ML.** Fifteen rules and a lookup table, deliberately, so every point is attributable.

Known failure modes and the reasoning behind each gap: [docs/FALSE-POSITIVES.md](docs/FALSE-POSITIVES.md).

## License

MIT.
