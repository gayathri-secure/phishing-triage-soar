# Scoring Decisions

Why each weight exists. Every number here must be defensible out loud.

## 1. Defang / refang rule

Samples are **defanged** so nobody can click or accidentally resolve them:

    hxxp://   ->  http://
    [.]       ->  .
    [@]       ->  @

**The parser must refang before enrichment.**

VirusTotal and URLScan do not understand `hxxps://login[.]evil[.]com`.
They return "no match", which reads as *clean* — a silent FALSE NEGATIVE.

Rule: refang exactly once, at parse time, into a separate `urls_clean[]`
field. Keep the original defanged string for display in the ticket.
Never defang an IOC you have already refanged.

## 2. Signal weights  (filled in during Phase 4)
