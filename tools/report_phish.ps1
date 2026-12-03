<#
.SYNOPSIS
  Simulates the "Report Phishing" button: posts a .eml file to the Shuffle webhook.

.DESCRIPTION
  The raw email is base64-encoded so it travels safely inside JSON and can be
  substituted into the Shuffle Python node without breaking string literals.

  The webhook URL comes from $env:SHUFFLE_WEBHOOK and is never stored in this
  file, so this script is safe to commit.

.EXAMPLE
  $env:SHUFFLE_WEBHOOK = "https://shuffler.io/api/v1/hooks/webhook_xxx"
  .\tools\report_phish.ps1 -Path samples\malicious\07-lookalike-domain.eml
#>

param(
    [Parameter(Mandatory = $true)]
    [string]$Path
)

if (-not $env:SHUFFLE_WEBHOOK) {
    throw "SHUFFLE_WEBHOOK is not set. Run:  `$env:SHUFFLE_WEBHOOK = 'https://...'"
}

$resolved = Resolve-Path $Path -ErrorAction Stop
$b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($resolved))

$payload = @{
    report_id = "RPT-" + (Get-Date -Format "yyyyMMddHHmmss")
    received_at = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    filename  = (Split-Path $resolved -Leaf)
    reporter  = "priya.sharma@northwind-traders.example"
    eml_b64   = $b64
} | ConvertTo-Json -Compress

Invoke-RestMethod -Uri $env:SHUFFLE_WEBHOOK -Method Post -ContentType "application/json" -Body $payload
