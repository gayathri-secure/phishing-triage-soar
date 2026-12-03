<#
.SYNOPSIS
  Records a human decision on a phishing report.

.DESCRIPTION
  Posts an approve/deny to the Phishing Decision workflow, which appends a row
  to the Decisions tab and announces the outcome in Discord.

  In a production deployment this is a Teams adaptive card or a Slack button.
  Here it is a one-liner because the lab has no hosted approval UI.

.EXAMPLE
  $env:SHUFFLE_DECISION_WEBHOOK = "https://shuffler.io/api/v1/hooks/webhook_xxx"
  .\tools\decide_phish.ps1 -ReportId RPT-20261202134106 -Decision approve
#>

param(
    [Parameter(Mandatory = $true)]
    [string]$ReportId,

    [Parameter(Mandatory = $true)]
    [ValidateSet('approve', 'deny')]
    [string]$Decision,

    [string]$Analyst = "priya.sharma@northwind-traders.example",
    [string]$Note    = ""
)

if (-not $env:SHUFFLE_DECISION_WEBHOOK) {
    throw "SHUFFLE_DECISION_WEBHOOK is not set. Run:  `$env:SHUFFLE_DECISION_WEBHOOK = 'https://...'"
}

$payload = @{
    report_id = $ReportId
    decision  = $Decision
    analyst   = $Analyst
    note      = $Note
} | ConvertTo-Json -Compress

Invoke-RestMethod -Uri $env:SHUFFLE_DECISION_WEBHOOK -Method Post `
    -ContentType "application/json" -Body $payload
