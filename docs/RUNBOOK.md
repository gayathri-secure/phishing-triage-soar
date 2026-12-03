# Runbook

How to tell the pipeline is healthy, how to find out why it isn't, and how to fix it.
Every entry here is a failure that occurred during the build.

## 1. Where the truth lives

Debug in this order. Each step is cheaper than the next.

| # | Look at | Answers |
|---|---|---|
| 1 | **Shuffle → Executions → click the execution** | Did it run? Which node failed? What did each node actually return? |
| 2 | **The failing node's output panel** | Is the value there, or is it an empty string? |
| 3 | **Apps Script → Executions** (left sidebar) | Did the sheet write happen? What was the exception? |
| 4 | **The Google Sheet tab** | Is the row there? Right tab? Right column count? |
| 5 | **Discord channel** | Did the message post? Is it blank? |

Rule of thumb: **a node that produces an empty string is not an error.** Shuffle writes missing
keys as-is and marks the node green. An empty value almost always means you referenced the wrong
path — see §3.

## 2. The five-minute smoke test

Run after any change to a workflow, a credential, or the Apps Script.

```powershell
# 1. Endpoint is alive and on the expected version
Invoke-RestMethod -Uri $env:TICKET_WEBAPP_URL -Method Get

# 2. A known-malicious sample
.\tools\report_phish.ps1 -Path .\samples\malicious\12-payroll-update.eml
```

Expected, in order:

- [ ] Shuffle shows one new execution, all nodes green.
- [ ] `score_verdict` output contains `"verdict": "MALICIOUS"` and a non-zero `score`.
- [ ] A new row appears in `Tickets` with 15 populated columns.
- [ ] A `[APPROVAL REQUIRED]` message appears in `#phishing-alerts` with a `Report:` line.

If all four pass, the write path is healthy. Then close the loop:

```powershell
.\tools\decide_phish.ps1 -ReportId RPT-<the id from the Discord message> -Decision approve -Analyst "gayathri"
```

- [ ] A new row appears in `Decisions` with 6 columns.
- [ ] `[DECISION RECORDED] APPROVED` appears in Discord.

## 3. Failure catalogue

### 3.1 No execution appears in Shuffle

| Check | Detail |
|---|---|
| Workflow is started | The toggle must be **on**. A stopped workflow returns 404 to the webhook. |
| URL is the hook URL | `https://shuffler.io/api/v1/hooks/webhook_<uuid>` — not the workflow editor URL. |
| Body is valid JSON | `report_phish.ps1` builds it; a hand-rolled `curl` with single quotes will break on Windows. |
| Response was 200 | A 404 means wrong URL or stopped workflow; a 401 means the hook was rotated. |

### 3.2 Execution runs, but every enrichment returns `unknown`

| Cause | First check | Fix |
|---|---|---|
| Rate limit | VirusTotal free tier is **4 requests/minute**; this pipeline makes 2 calls per email | Space submissions ~16s apart. A 429 is recorded as `unknown` — **never** as clean. |
| Key rejected | Node output `body` contains `"error"` or `"quota"` | Rotate the key in the Shuffle credential, not in the node. |
| Wrong output path | Output has data, but the scorer reads empty | §3.4 |

### 3.3 `score_verdict` returns empty or errors

| Cause | Detail |
|---|---|
| Missing parent | `score_verdict` has **six** parents. If one enrichment was deleted and re-added, the new node is not connected to the scorer. |
| Python exception | Open the node output; `success: false` plus a traceback means the input shape changed. |
| Wrong input reference | The scorer reads `$parse_email.*` and the enrichment nodes. Renaming a node breaks every `$node_name` reference silently. |

### 3.4 Empty value where data should be

The single most common bug in this project. The output shape differs by node type:

| Node type | Shape | Correct reference |
|---|---|---|
| `Http` (VirusTotal, AbuseIPDB, OTX, URLScan, Discord, Apps Script) | `{status, body, headers, url}` | `$vt_hash.body.data.attributes.last_analysis_stats.malicious` |
| Shuffle Tools `execute_python` | `{success, message}` | `$parse_email.message.headers.from` |

`$node.data...` does not exist. `$node.message` on an Http node returns nothing. There is no error —
just an empty string downstream.

### 3.5 No row in Google Sheets

| Symptom | Cause | Fix |
|---|---|---|
| 401 with an HTML body | Web app access is not **Anyone** | Deploy → Manage deployments → **Who has access: Anyone** |
| Old behaviour after a code edit | Apps Script does not hot-reload | Deploy → Manage deployments → pencil → **Version: New version** → Deploy |
| Calls the `/dev` URL | `/dev` requires a logged-in Google session | Use the `/exec` URL only |
| `{"ok":false,"error":"bad secret"}` | Shared secret mismatch | Re-copy the secret into the Shuffle node; no whitespace, no quotes |
| `{"ok":false,"error":"column count"}` | Row has the wrong number of columns | `Tickets` needs 15, `Decisions` needs 6 |
| Row appears, values look like `=HYPERLINK(...)` | Formula injection guard stripped it | Working as intended — see `tools/ticket_webapp.gs` `safe()` |

`success: true` on the node means **the HTTP call completed**. It never means it succeeded. Always
read `body`.

### 3.6 Discord message missing

| Cause | Fix |
|---|---|
| Line condition not satisfied | Verdict must be exactly `MALICIOUS`. Check the condition on the **connection line**, not the node. |
| Missing header | Discord requires `Content-Type: application/json`. Without it the call 400s. |
| "It returned nothing" | Correct. Discord returns **204 with an empty body** on success. |
| Webhook deleted in Discord | Channel settings → Integrations → Webhooks → recreate, update the Shuffle node. |

### 3.7 Discord message is blank

You ran **Test Action**. That executes a node alone with no execution context, so every
`$node.*` reference resolves to an empty string. The blank `[DECISION RECORDED]` message posted at
15:03 during the build was this exact mistake.

Test Action is only valid for nodes with no upstream references. To test a dependent node, run the
whole workflow.

### 3.8 Decision recorded but no matching ticket

Workflow B does not verify that `report_id` exists or is still open. A typo'd or stale id produces a
`Decisions` row with no `Tickets` row. This is a documented limitation, not a bug to chase — see
`docs/FALSE-POSITIVES.md`.

## 4. Routine operations

### Rotate an API key

1. Issue the new key at the provider.
2. Shuffle → Credentials → edit the credential value. **Do not** paste keys into node fields.
3. Run the smoke test (§2).
4. Revoke the old key at the provider.

### Change a scoring threshold

1. Edit the constant in the `score_verdict` node (and `tools/score_verdict.py`).
2. Re-run all 15 samples.
3. Update `docs/SCORING.md` and the measured table in `docs/test-matrix.md`.
4. Never change a threshold without re-measuring — the 15/15 result is only true for model 1.0.

### Add a new sample

1. Save as `.eml`, lowercase, `NN-short-description.eml`, into the matching `samples/` folder.
2. Add the expected verdict to `docs/test-matrix.md` **before** running it.
3. Submit, record the measured score, and confirm the verdict matches. A new sample that fails is
   either a bad label or a real model gap — decide which before touching the model.

### Redeploy the Apps Script

1. Edit `tools/ticket_webapp.gs` (or the live editor).
2. Deploy → Manage deployments → pencil → **New version** → Deploy.
3. The `/exec` URL stays the same; the version changes.
4. `Invoke-RestMethod` the URL and confirm the `version` field moved.

## 5. Recovery

| Situation | Action |
|---|---|
| A report failed mid-pipeline | Re-run `report_phish.ps1` on the same file. A new `report_id` is generated; the failed attempt left no ticket row. |
| Ticket row written, Discord message lost | Nothing to backfill — the sheet is the record of truth. Post manually if the analyst needs to see it. |
| Decision submitted twice | Two `Decisions` rows for one `report_id`. The tab is append-only; treat the **last** row as authoritative. |
| Sheet write succeeded but the node reported an error | Check the sheet first. The row may exist; re-running creates a duplicate. |

## 6. Known limitations

Not fixed by design. Reasoning in `docs/FALSE-POSITIVES.md`.

- No deduplication on `report_id` or `Message-ID`.
- Workflow B accepts any `report_id` without validation.
- Unknown reputation is scored as unknown, which under-scores genuinely new malicious infrastructure.
- Quarantine is recorded, not executed.

## 7. Splunk

### Where HEC lives

The endpoint is **port 8088 on the stack host**, not the `http-inputs-` hostname used by some
Splunk Cloud generations:

```
https://<stack>.splunkcloud.com:8088/services/collector/event
```

`<stack>.splunkcloud.com:443` is Splunk Web and will return an HTML 404 for `/services/collector`.
If a hostname doesn't resolve, check DNS before editing the string.

### Token requirements

| Setting | Value |
|---|---|
| Source type | `_json` |
| Default index | `phishing` |
| Allowed indexes | `phishing` |

### HEC response codes

| Code | Text | Meaning |
|---|---|---|
| 0 | Success | Accepted |
| 3 | Invalid authorization | Header isn't exactly `Splunk <token>` — usually an Authentication block in the Shuffle node overriding the manual header |
| 4 | Invalid token | Token deleted or copied with whitespace |
| 7 | Invalid index | Token not allowed to write to `phishing` |

Test auth alone with `GET /services/collector/health` — returns `HEC is healthy` when the header is
right, without indexing anything.

### Query gotchas

- **Do not use `spath`.** Search-time JSON extraction already produces the fields; `spath`
  re-extracts them and doubles every value. Symptom: `stats count by verdict` reports exactly twice
  the true count.
- **Count reports, not values.** `| dedup report_id` removes retry duplicates before aggregating.
  Without it, a retried POST becomes a second event under the same report id.
- The HEC envelope is metadata: the object under `event` becomes the indexed event, so field names
  are `verdict`, `score`, `url_domain` — never `event.verdict`.

### Saved searches

| Name | Purpose |
|---|---|
| Splunk - Verdict Mix | Reports per verdict |
| Splunk - Top Malicious Domains | Highest-volume attack payload domains |
| Splunk - Repeat Campaign | Any `url_domain` reported 2+ times, with first/last seen |
