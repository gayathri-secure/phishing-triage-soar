import base64, hashlib, json, re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlsplit
import os
_local = os.environ.get("EML_PATH")

raw = open(_local, "rb").read() if _local else base64.b64decode("$exec.eml_b64")
msg = BytesParser(policy=policy.default).parsebytes(raw)

URL_RE = re.compile(r'(?:hxxps?|https?)://[^\s<>"\')]+', re.I)
IP_RE  = re.compile(r'\[(\d{1,3}(?:\.\d{1,3}){3})\]')

def refang(u):
    return (u.replace("hxxps://", "https://").replace("hxxp://", "http://")
             .replace("[.]", ".").replace("[@]", "@"))

def dom(a):
    _, e = parseaddr(a)
    return e.split("@")[-1].lower() if "@" in e else ""

def vt_id(u):
    return base64.urlsafe_b64encode(u.encode()).decode().rstrip("=")

ar = str(msg.get("Authentication-Results", "") or "")

def g(p):
    m = re.search(p, ar, re.I)
    return m.group(1).lower() if m else "none"

urls_raw, urls_clean, atts, body_texts = [], [], [], []

for part in msg.walk():
    if part.get_content_maintype() == "multipart":
        continue
    ct = part.get_content_type()
    if part.get_content_disposition() == "attachment":
        payload = part.get_payload(decode=True) or b""
        atts.append({
            "filename": part.get_filename() or "unnamed",
            "content_type": ct,
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        })
        continue
    if ct in ("text/plain", "text/html"):
        text = part.get_content() or ""
        body_texts.append(text)
        for u in URL_RE.findall(text):
            u = u.rstrip(".,;:)")
            if u not in urls_raw:
                urls_raw.append(u)
                urls_clean.append(refang(u))

received = [str(h) for h in (msg.get_all("Received") or [])]
sender_ip = ""
for hop in reversed(received):
    m = IP_RE.search(hop)
    if m:
        sender_ip = m.group(1)
        break

from_domain = dom(str(msg.get("From", "")))
first_url = urls_clean[0] if urls_clean else ""
first_att = atts[0] if atts else {}
att_ext = first_att["filename"].rsplit(".", 1)[-1].lower() if atts else ""

body = " ".join(body_texts).lower()

def has_any(keys):
    return any(k in body for k in keys)

content = {
    "has_urgency": has_any([
        "within 24 hours", "within 48 hours", "within 12 hours", "within 30 minutes",
        "urgent", "immediately", "action required", "will be locked",
        "permanently", "suspended", "final warning", "last chance",
    ]),
    "has_qr": has_any(["qr code", "scan the qr", "scan this qr"]),
    "has_bec": has_any([
        "gift card", "bank details", "remittance", "account number",
        "wire transfer", "payment details", "keep this between us",
    ]),
    "has_macro_instr": has_any(["enable macro", "enable editing", "enable content"]),
}

out = {
    "file": "$exec.filename",
    "headers": {
        "from_addr": parseaddr(str(msg.get("From", "")))[1],
        "from_domain": from_domain,
        "return_path_domain": dom(str(msg.get("Return-Path", "")).strip("<>")),
        "reply_to_domain": dom(str(msg.get("Reply-To", "")).strip("<>")),
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
    },
    "auth": {
        "spf": g(r"spf=(\w+)"),
        "dkim": g(r"dkim=(\w+)"),
        "dmarc": g(r"dmarc=(\w+)"),
        "spf_domain": g(r"smtp\.mailfrom=([^\s;()]+)"),
        "dkim_domain": g(r"header\.d=([^\s;()]+)"),
        "dmarc_from": g(r"header\.from=([^\s;()]+)"),
    },
    "primary": {
        "first_url": first_url,
        "first_url_vt_id": vt_id(first_url) if first_url else "",
        "first_hash": atts[0]["sha256"] if atts else "",
        "first_domain": (urlsplit(first_url).hostname or from_domain) if first_url else from_domain,
        "sender_ip": sender_ip,
    },
    "summary": {
        "url_count": len(urls_clean),
        "attachment_count": len(atts),
        "attachment_ext": att_ext,
        "is_image_attachment": bool(atts and atts[0]["content_type"].startswith("image/")),
    },
    "content": content,
    "urls": {
        "raw": urls_raw,
        "clean": urls_clean,
        "domains": sorted({u.split("/")[2] for u in urls_clean}),
    },
    "attachments": atts,
    "received_chain": received,
}

print(json.dumps(out))
