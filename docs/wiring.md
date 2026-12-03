# Wiring Map

Where every credential, URL and piece of code lives. Read this before touching
anything, and after coming back to the project in a month.

## 1. The six systems

| System | Role | Where it runs |
|---|---|---|
| **Shuffle** | orchestrator: 2 workflows | cloud (shuffler.io) |
| **Apps Script** | ticket store endpoint -> Google Sheet | Google |
| **Google Sheets** | system of record: `Tickets` + `Decisions` | Google |
| **Discord** | analyst interface: alerts + approval requests | Discord |
| **Splunk** | SIEM: one JSON event per report, campaign detection | Splunk Cloud (trial stack) |
| **PowerShell scripts** | the "user actions": report / decide | your machine |

## 2. Secrets matrix

Every value below is a credential. None of them belong in Git.

| Secret | Value looks like | Stored in | Used by |
|---|---|---|---|
| VirusTotal API key | 64 hex chars | Shuffle node headers (`x-apikey`) on `vt_hash`, `vt_url` | both VT nodes |
| AbuseIPDB API key | long hex | Shuffle headers on `abuseipdb` (`Key`) | `abuseipdb` |
| AlienVault OTX key | long hex | Shuffle headers on `otx` (`X-OTX-API-KEY`) | `otx` |
| Discord webhook URL | `https://discord.com/api/webhooks/...` | Shuffle node URL on `discord_approval`, `discord_decided` | both Discord nodes |
| Apps Script shared secret | 64 chars | `SHARED_SECRET` in Apps Script **and** the `token` field in `ticket_log` + `log_decision` bodies | ticket store |
| Spreadsheet ID | URL fragment | `SHEET_ID` in Apps Script only | Apps Script |
| Workflow A webhook | `https://shuffler.io/api/v1/hooks/webhook_<uuid>` | `$env:SHUFFLE_WEBHOOK` (machine env var) | `report_phish.ps1` |
| Workflow B webhook | `https://shuffler.io/api/v1/hooks/webhook_<uuid>` | `$env:SHUFFLE_DECISION_WEBHOOK` | `decide_phish.ps1` |
| VT / AbuseIPDB / OTX URLs | public | `docs/` | reference only |
| Splunk HEC token | UUID | `Authorization: Splunk <token>` header on `splunk_log` | `splunk_log` |

**Set the three URLs once, per user, so they survive new terminals:**

```powershell
[Environment]::SetEnvironmentVariable('SHUFFLE_WEBHOOK', 'https://shuffler.io/api/v1/hooks/webhook_...', 'User')
[Environment]::SetEnvironmentVariable('SHUFFLE_DECISION_WEBHOOK', 'https://shuffler.io/api/v1/hooks/webhook_...', 'User')
[Environment]::SetEnvironmentVariable('TICKET_WEBAPP_URL', 'https://script.google.com/macros/s/<id>/exec', 'User')
```

Open a new terminal afterwards. Check with `$env:SHUFFLE_WEBHOOK`.

## 3. Workflow A - `Phishing Triage v1`

Trigger: **Webhook** (URL = `$env:SHUFFLE_WEBHOOK`)

| # | Node | Type / action | URL or body | Parents |
|---|---|---|---|---|
| 1 | `parse_email` | Shuffle Tools -> execute_python | code = `tools/parse_eml.py` | webhook |
| 2 | `vt_hash` | Http GET | `https://www.virustotal.com/api/v3/files/$parse_email.message.primary.first_hash` | parse_email |
| 3 | `vt_url` | Http GET | `https://www.virustotal.com/api/v3/urls/$parse_email.message.primary.first_url_vt_id` | parse_email |
| 4 | `abuseipdb` | Http GET | `https://api.abuseipdb.com/api/v2/check?ipAddress=$parse_email.message.primary.sender_ip&maxAgeInDays=90` | parse_email |
| 5 | `otx` | Http GET | `https://otx.alienvault.com/api/v1/indicators/domain/$parse_email.message.primary.first_domain/general` | parse_email |
| 6 | `urlscan` | Http GET | `https://urlscan.io/api/v1/search/?q=domain%3A$parse_email.message.primary.first_domain&size=5` | parse_email |
| 7 | `score_verdict` | Shuffle Tools -> execute_python | code = `tools/score_verdict.py` | parse_email + 2-6 |
| 8 | `ticket_log` | Http POST | Apps Script `/exec`, body `{"token","sheet":"Tickets","row":[...15]}` | score_verdict |
| 9 | `discord_approval` | Http POST | Discord webhook, body `{"content":"..."}` | score_verdict, **line condition: `$score_verdict.message.verdict` EQUALS `MALICIOUS`** |
| 10 | `splunk_log` | Http POST | `https://<stack>.splunkcloud.com:8088/services/collector/event`, header `Authorization: Splunk <token>` | score_verdict |

Headers for 2-4: `{"Content-Type":"application/json"}` not needed (GET).
Headers for 8-9: `{"Content-Type":"application/json"}` - **required**, or Discord returns 400.
Headers for 10: `Content-Type: application/json` **and** `Authorization: Splunk <token>` - both required, or HEC returns 400/403.

### Ticket row order (15 columns, A..O)

`report_id, received_at, filename, reporter, from_domain, sender_ip, first_url,
attachment_sha256, verdict, score, top_signal, justification, decided_by,
decided_at, decision_note`

## 4. Workflow B - `Phishing Decision v1`

Trigger: **Webhook** (URL = `$env:SHUFFLE_DECISION_WEBHOOK`)

| # | Node | Type / action | URL or body | Parents |
|---|---|---|---|---|
| 1 | `evaluate_decision` | Shuffle Tools -> execute_python | normalises approve/deny, server-side UTC timestamp | webhook |
| 2 | `log_decision` | Http POST | Apps Script `/exec`, `sheet":"Decisions","row":[...6]` | evaluate_decision |
| 3 | `discord_decided` | Http POST | Discord webhook, body `{"content":"..."}` | log_decision |

### Decision row order (6 columns, A..F)

`report_id, decided_at, analyst, decision, note, final_action`

## 5. Report id lifecycle

```
report_phish.ps1            RPT-yyyyMMddHHmmss  (client clock, local offset)
        -> $exec.report_id
        -> Tickets!A          (row created at triage)
        -> Discord approval   ("Report: RPT-...")
decide_phish.ps1 -ReportId  <- copied by hand from one of the above
        -> $exec.report_id
        -> Decisions!A        (row created at decision)
```

Not the email's Message-ID. One report = one submission.

## 6. Repo <-> Shuffle correspondence

These pairs must stay in sync. Edit one, edit the other.

| Repo file | Runs as |
|---|---|
| `tools/parse_eml.py` | `parse_email` node (differs only in how it gets bytes: `$exec.eml_b64`) |
| `tools/score_verdict.py` | `score_verdict` node |
| `tools/ticket_webapp.gs` | Apps Script deployment (repo copy has placeholders) |

Local scripts that only run on your machine: `tools/report_phish.ps1`, `tools/decide_phish.ps1`.

## 7. Rebuild order

1. Google Sheet: tabs `Tickets` (15 headers) and `Decisions` (6 headers)
2. Apps Script: paste `tools/ticket_webapp.gs`, fill `SHEET_ID` + secret, deploy **Web app / Execute as me / Anyone**, then **Deploy > Manage deployments > New version** after any edit
3. Discord: one channel webhook
4. Shuffle workflow A: nodes in the order above, webhook trigger started
5. Shuffle workflow B: same
6. Splunk: create index phishing, create HEC token (_json, index phishing), endpoint https://<stack>.splunkcloud.com:8088/services/collector/event
7. Machine env vars: `SHUFFLE_WEBHOOK`, `SHUFFLE_DECISION_WEBHOOK`, `TICKET_WEBAPP_URL`
8. Verify: `report_phish.ps1` on `samples/benign/01-...` -> row appears, no Discord; then `samples/malicious/07-...` -> row + approval message

## 8. Failure -> first thing to check

| Symptom | Check first |
|---|---|
| Apps Script returns `{"ok":false,"error":"unauthorized"}` | `token` in the node body vs `SHARED_SECRET` - copy from the node that works |
| Apps Script returns HTML / 401 | deployment access is not **Anyone**, or you edited without **New version** |
| `{"ok":false,"error":"expected N columns, got M"}` | the `row` array length |
| API returns 400/422 with an empty-looking value | resolved URL - the `$reference` became empty |
| Reference is silently blank | wrong shape: `message` for Shuffle Tools, `body` for Http |
| Discord returns 400 | missing `Content-Type: application/json` header |
| Discord `204` but no message | wrong channel on the webhook |
| Node skipped unexpectedly | the line condition; check with "Show Skipped actions" |
| Nothing happens on webhook POST | workflow not saved, or trigger not "Started" |

## 9. Known issues and TODOs

- Workflow B trusts the `report_id` it receives: it does not verify the ticket
  exists, is open, or is MALICIOUS. Foreign keys are unenforced.
- No deduplication: the same email reported twice creates two tickets. Should
  key on the email's `Message-ID`.
- `Tickets.received_at` is client local time with offset; `Decisions.decided_at`
  is server UTC. Both are unambiguous ISO-8601, but they should be unified.
- Shuffle's shared Google OAuth client is blocked by Google, so the sheet is
  written through an Apps Script Web App instead of the native Sheets app.
- `score` in `Tickets` is stored as text by the JSON template; sort with
  `=VALUE(J2)` or coerce in the endpoint.
