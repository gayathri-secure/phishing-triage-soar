# Shuffle workflow exports

Two Shuffle workflows, exported as JSON. Secrets are replaced with
`PASTE_*` placeholders — you must supply your own before importing.

| File | Role |
|---|---|
| `phishing-triage-v1.json` | Intake: parse → enrich (4 providers, 5 lookups) → score → ticket → Splunk → approval gate |
| `phishing-decision-v1.json` | Decision: evaluate analyst input → write Decisions row → post to Discord |

## Import

1. Shuffle → **Workflows** → **Import** → upload the JSON
2. Replace every placeholder:

| Placeholder | Where it goes |
|---|---|
| `PASTE_DISCORD_WEBHOOK` | Discord channel → Integrations → Webhooks |
| `Splunk PASTE_HEC_TOKEN` | Splunk → Settings → Data Inputs → HTTP Event Collector |
| `PASTE_TICKET_WEBAPP_URL` | Apps Script → Deploy → Manage deployments → Web app URL (`/exec`) |
| `PASTE_WEBAPP_SECRET` | The shared secret constant inside `ticket_webapp.gs` |
| `webhook_PASTE_WORKFLOW_HOOK` | Regenerated automatically when you re-add a Webhook trigger |

Per-node URLs, parent nodes and rebuild order are in [`../docs/wiring.md`](../docs/wiring.md).

## Note on TLS

HTTP nodes in both exports have certificate verification set to `false`.
This is required for the Splunk HEC endpoint on port 8088, whose certificate
is not publicly trusted on the trial stack. Deliberate lab trade-off — see
[`../docs/RUNBOOK.md`](../docs/RUNBOOK.md) §7.
