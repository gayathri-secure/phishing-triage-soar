#!/usr/bin/env python3
"""Parse a .eml file into the JSON contract used by the triage playbook."""

import hashlib
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

URL_RE = re.compile(r'(?:hxxps?|https?)://[^\s<>"\')]+', re.IGNORECASE)


def refang(url: str) -> str:
    """Undo defanging so threat-intel APIs can be queried."""
    return (url.replace("hxxps://", "https://")
               .replace("hxxp://", "http://")
               .replace("[.]", ".")
               .replace("[@]", "@"))


def domain_of(addr: str) -> str:
    _, email_addr = parseaddr(addr)
    return email_addr.split("@")[-1].lower() if "@" in email_addr else ""


def parse_auth(msg) -> dict:
    """Extract spf/dkim/dmarc verdicts from Authentication-Results."""
    raw = str(msg.get("Authentication-Results", "") or "")

    def grab(pattern: str) -> str:
        m = re.search(pattern, raw, re.IGNORECASE)
        return m.group(1).lower() if m else "none"

    return {
        "spf":          grab(r"spf=(\w+)"),
        "dkim":         grab(r"dkim=(\w+)"),
        "dmarc":        grab(r"dmarc=(\w+)"),
        "spf_domain":   grab(r"smtp\.mailfrom=([^\s;()]+)"),
        "dkim_domain":  grab(r"header\.d=([^\s;()]+)"),
        "dmarc_from":   grab(r"header\.from=([^\s;()]+)"),
    }


def collect_urls(text: str, raw: list, clean: list) -> None:
    for url in URL_RE.findall(text):
        url = url.rstrip(".,;:)")
        if url not in raw:
            raw.append(url)
            clean.append(refang(url))


def parse_file(path: Path) -> dict:
    with path.open("rb") as fh:
        msg = BytesParser(policy=policy.default).parse(fh)

    from_hdr = str(msg.get("From", ""))
    rp_hdr   = str(msg.get("Return-Path", ""))
    rt_hdr   = str(msg.get("Reply-To", ""))

    urls_raw: list = []
    urls_clean: list = []
    attachments: list = []

    for part in msg.walk():
        if part.get_content_maintype() == "multipart":
            continue

        ctype = part.get_content_type()
        disp  = part.get_content_disposition()

        if disp == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename":     part.get_filename() or "unnamed",
                "content_type": ctype,
                "size":         len(payload),
                "sha256":       hashlib.sha256(payload).hexdigest(),
            })
            # attachments can carry links too (html/docm lures)
            if ctype in ("text/plain", "text/html"):
                collect_urls(payload.decode("utf-8", "ignore"), urls_raw, urls_clean)
            continue

        if ctype in ("text/plain", "text/html"):
            collect_urls(part.get_content() or "", urls_raw, urls_clean)

    return {
        "file": path.name,
        "headers": {
            "from_display":     parseaddr(from_hdr)[0],
            "from_addr":        parseaddr(from_hdr)[1],
            "from_domain":      domain_of(from_hdr),
            "return_path":      rp_hdr.strip("<>"),
            "return_path_domain": domain_of(rp_hdr.strip("<>")),
            "reply_to":         rt_hdr.strip("<>"),
            "reply_to_domain":  domain_of(rt_hdr.strip("<>")),
            "subject":          str(msg.get("Subject", "")),
            "date":             str(msg.get("Date", "")),
            "message_id":       str(msg.get("Message-ID", "")),
        },
        "auth": parse_auth(msg),
        "received_chain": [str(h) for h in (msg.get_all("Received") or [])],
        "urls": {
            "raw":     urls_raw,
            "clean":   urls_clean,
            "domains": sorted({
                re.sub(r"^https?://", "", u).split("/")[0] for u in urls_clean
            }),
        },
        "attachments": attachments,
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python parse_eml.py <file.eml>")
    print(json.dumps(parse_file(Path(sys.argv[1])), indent=2))
