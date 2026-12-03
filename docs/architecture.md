# Architecture

How a reported email becomes a decision, and why it is built this way.

## 1. System context

```mermaid
flowchart LR
    R["Reporter<br/>(Outlook: Report Phishing)"]
    subgraph SH["Shuffle - cloud orchestrator"]
        WA["Workflow A<br/>Phishing Triage v1"]
        WB["Workflow B<br/>Phishing Decision v1"]
    end
    subgraph TI["Threat intelligence - read only"]
        VT["VirusTotal"]
        AB["AbuseIPDB"]
        OT["AlienVault OTX"]
        US["URLScan.io"]
    end
    AS["Apps Script Web App<br/>shared-secret endpoint"]
    GS[("Google Sheets<br/>Tickets / Decisions")]
    DC["Discord #phishing-alerts"]
    AN["SOC analyst"]
    SP["Splunk<br/>index=phishing"]

    R -->|"JSON + base64 .eml"| WA
    WA -->|"file hash / URL id"| VT
    WA -->|"sender IP"| AB
    WA -->|"sender domain"| OT
    WA -->|"sender domain"| US
    WA -->|"ticket row"| AS
    AS --> GS
    WA -->|"approval request if MALICIOUS"| DC
    DC --> AN
    AN -->|"decide_phish.ps1"| WB
    WB -->|"decision row"| AS
    WB -->|"outcome"| DC
    WA -->|"one JSON event per report"| SP
```

Two workflows, not one. The triage workflow never waits for a human; the decision
workflow is a separate, tiny pipeline that consumes the human's answer. State
lives in the sheet, joined on `report_id`.

## 2. Workflow A - triage pipeline

```mermaid
flowchart LR
    W["Webhook"] --> P["parse_email"]
    P --> VH["vt_hash"]
    P --> VU["vt_url"]
    P --> AB["abuseipdb"]
    P --> OT["otx"]
    P --> US["urlscan"]
    VH --> S["score_verdict"]
    VU --> S
    AB --> S
    OT --> S
    US --> S
    S --> T["ticket_log<br/>(always)"]
    S --> SP["splunk_log<br/>(always)"]
    S -->|"verdict == MALICIOUS"| D["discord_approval"]
```

`parse_email` is the only node that touches raw MIME. Everything downstream
consumes its structured output, so the five enrichment nodes and the scorer can
be reasoned about (and tested) without an email parser in the loop.

Fan-out is deliberate: the five lookups are independent and run in parallel.
Fan-in is a hard dependency: `score_verdict` has six parents.

The branch to `discord_approval` is a **condition on the connection line**,
not a node. Shuffle models branching as a property of edges; a node without a
satisfied condition is skipped, not failed.

## 3. Scoring model

```mermaid
flowchart TD
    A["Parsed email<br/>+ 5 enrichment results"] --> B["Additive score<br/>auth / headers / domain / intel / content"]
    B --> C{"Hard override?"}
    C -->|"punycode domain, brand lookalike,<br/>dmarc=fail on the real brand domain,<br/>VirusTotal >= 5 detections"| M["MALICIOUS<br/>score floored at 55"]
    C -->|"no"| D{"Additive score"}
    D -->|">= 55"| M
    D -->|"25 - 54"| S["SUSPICIOUS"]
    D -->|"< 25"| E{"Quishing floor?<br/>0 URLs + image attachment + QR lure"}
    E -->|"yes"| S
    E -->|"no"| N["BENIGN"]
```

Overrides can only **escalate**. They never downgrade a high additive score, so a
malicious email cannot escape a verdict by being otherwise tidy.

Weights, thresholds and the justification for each are in
[SCORING.md](SCORING.md). Measured results are in
[test-matrix.md](test-matrix.md).

## 4. A malicious report, end to end

```mermaid
sequenceDiagram
    autonumber
    participant R as Reporter
    participant A as Shuffle - Workflow A
    participant T as Threat intel
    participant E as Apps Script
    participant G as Google Sheets
    participant D as Discord
    participant H as Analyst
    participant B as Shuffle - Workflow B

    R->>A: POST .eml (base64) via report_phish.ps1
    A->>A: parse_email
    A->>T: 5 parallel lookups
    T-->>A: reputation, or "unknown"
    A->>A: score_verdict
    A->>E: append Tickets row
    E->>G: appendRow
    A->>D: [APPROVAL REQUIRED] + justification
    D-->>H: notification
    H->>H: reads the justification, not the raw email
    H->>B: POST decision via decide_phish.ps1
    B->>B: evaluate_decision
    B->>E: append Decisions row
    E->>G: appendRow
    B->>D: [DECISION RECORDED] APPROVED
```

## 5. Data contract

| Boundary | Shape | Defined in |
|---|---|---|
| Reporter -> Workflow A | `{report_id, received_at, filename, reporter, eml_b64}` | `tools/report_phish.ps1` |
| `parse_email` -> enrichment | `{headers, auth, primary, summary, content, urls, attachments, received_chain}` | `tools/parse_eml.py` |
| `score_verdict` -> downstream | `{score, verdict, justification, signals, suppressed, unknowns, indicators}` | `tools/score_verdict.py` |
| Workflow A -> sheet | 15 columns, A..O | `docs/wiring.md` §3 |
| Workflow A -> Splunk HEC | `{report_id, received_at, workflow, verdict, score, url_domain, reporter}` | §7 of `docs/RUNBOOK.md` |
| Analyst -> Workflow B | `{report_id, decision, analyst, note}` | `tools/decide_phish.ps1` |
| Workflow B -> sheet | 6 columns, A..F | `docs/wiring.md` §4 |

## 6. Design decisions

Six choices that are not obvious, and the reasoning behind each.

| Decision | Alternative rejected | Why |
|---|---|---|
| **Event-driven approval**: triage ends, a second workflow records the decision | Block the workflow until someone clicks | A paused execution can time out or be garbage-collected; the ticket then has no owner. Stateless halves are recoverable. |
| **Conditions on connection lines** | A separate branch/if node | It is Shuffle's native model. One less node, and the condition is visible on the edge it guards. |
| **Apps Script web app as the sheet writer** | Shuffle's native Google Sheets app | Google blocks Shuffle's shared OAuth client ("This app is blocked"). A script endpoint removes OAuth entirely and replaces it with a shared secret we control. Also adds input validation and formula-injection protection. |
| **Unknown is never clean** | Treat a 404 as "no detections, therefore safe" | 14 of the 15 samples are `.example` domains with no reputation by design. Scoring unknown as clean would mark real phishing safe. |
| **Additive score + override floors** | Weighted rules or ML | Every point is attributable to one signal, and the justification string names it. An analyst can argue with a number they can read. |
| **`report_id` is a timestamp, not the email Message-ID** | Dedupe on `Message-ID` | A submission is an event; two people reporting the same email are two events. Deduplication is a known gap (see `docs/FALSE-POSITIVES.md`). |
| **SIEM downstream of the orchestrator** | Score-only, no log retention | Shuffle sees one email per execution and has no memory, so it cannot detect a campaign. Splunk aggregates across reports and is the only component that can answer "has this domain been reported before". |

## 7. Out of scope

Stated plainly, because a portfolio project that claims everything is not
credible:

- No mail gateway or MTA integration. Quarantine is recorded as an action, not
  executed against a real mailbox.
- No attachment sandbox. Macro risk is inferred from file type and body text.
- No WHOIS / domain-age lookup.
- No machine learning. The model is 15 rules and a table.
- No multi-tenant auth. The webhook secret is the only control on the write path.
