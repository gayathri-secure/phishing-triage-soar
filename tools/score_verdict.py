import json, re

# ===============================================================
#  score_verdict  --  Phishing Triage v1  (model 1.0)
#  Parents: parse_email, vt_hash, vt_url, abuseipdb, otx, urlscan
#  Implements docs/SCORING.md sections 2-4.
# ===============================================================

V = {}
# --- parse_email is a Shuffle Tools node -> its payload is .message ---
V["file"]            = """$exec.filename"""
V["from_domain"]     = """$parse_email.message.headers.from_domain"""
V["return_path"]     = """$parse_email.message.headers.return_path_domain"""
V["reply_to"]        = """$parse_email.message.headers.reply_to_domain"""
V["subject"]         = """$parse_email.message.headers.subject"""
V["spf"]             = """$parse_email.message.auth.spf"""
V["dkim"]            = """$parse_email.message.auth.dkim"""
V["dmarc"]           = """$parse_email.message.auth.dmarc"""
V["first_url"]       = """$parse_email.message.primary.first_url"""
V["first_domain"]    = """$parse_email.message.primary.first_domain"""
V["sender_ip"]       = """$parse_email.message.primary.sender_ip"""
V["first_hash"]      = """$parse_email.message.primary.first_hash"""
V["url_count"]       = """$parse_email.message.summary.url_count"""
V["att_count"]       = """$parse_email.message.summary.attachment_count"""
V["att_ext"]         = """$parse_email.message.summary.attachment_ext"""
V["att_image"]       = """$parse_email.message.summary.is_image_attachment"""
V["has_urgency"]     = """$parse_email.message.content.has_urgency"""
V["has_qr"]          = """$parse_email.message.content.has_qr"""
V["has_bec"]         = """$parse_email.message.content.has_bec"""
V["has_macro_instr"] = """$parse_email.message.content.has_macro_instr"""
# --- enrichment nodes are Http nodes -> payload is .body ---
V["vt_hash_mal"]     = """$vt_hash.body.data.attributes.last_analysis_stats.malicious"""
V["vt_url_mal"]      = """$vt_url.body.data.attributes.last_analysis_stats.malicious"""
V["abuse_score"]     = """$abuseipdb.body.data.abuseConfidenceScore"""
V["abuse_public"]    = """$abuseipdb.body.data.isPublic"""
V["abuse_white"]     = """$abuseipdb.body.data.isWhitelisted"""
V["otx_pulses"]      = """$otx.body.pulse_info.count"""
V["urlscan_total"]   = """$urlscan.body.total"""


# ---------- defensive value handling (SCORING.md 1.3) ----------
def s(v):
    """Shuffle reference -> clean string. An unresolved reference still
    contains '$', and is treated as missing rather than as data."""
    v = str(v).strip().strip('"').strip("'").strip()
    v = v.replace("\r", " ").replace("\n", " ").replace("\\", " ")
    return "" if "$" in v else v

def num(v):
    """String -> float, or None when absent/unparseable. Never 0."""
    v = s(v)
    if v == "":
        return None
    try:
        return float(v)
    except Exception:
        return None

def tb(v):
    """Tri-state boolean: True / False / None (unknown)."""
    v = s(v).lower()
    if v in ("true", "1", "yes"):
        return True
    if v in ("false", "0", "no"):
        return False
    return None


# Keys are the DISTINCTIVE TOKEN that appears inside a lookalike domain.
# Values are the only domains that legitimately contain that token.
BRANDS = {
    "github":    ["github.com", "githubusercontent.com", "github.io"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "office.com",
                  "office365.com", "outlook.com", "live.com"],
    "google":    ["google.com", "googleusercontent.com", "gmail.com"],
    "paypal":    ["paypal.com", "paypal.me"],
    "apple":     ["apple.com", "icloud.com"],
    "acme":      ["acme-supplies.example"],
    "northwind": ["northwind-traders.example"],
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id",
    "v.gd", "qrco.de", "bit.do", "t.ly", "short.gy",
}

MACRO_EXTS = {"docm", "xlsm", "pptm", "doc", "xls", "ppt", "js", "jse",
              "hta", "vbs", "wsf", "ps1", "lnk", "iso", "img", "scr"}

HTML_EXTS = {"html", "htm", "xhtml"}

def leet(d):
    return (d.lower().replace("1", "l").replace("0", "o")
                     .replace("3", "e").replace("5", "s"))

def brand_token(domain, brand):
    return re.search(r"(^|[.\-])" + re.escape(brand) + r"($|[.\-])", domain) is not None

def is_legit(domain, legit_list):
    d = domain.lower().strip(".")
    return any(d == L or d.endswith("." + L) for L in legit_list)

def is_shortener(domain):
    d = domain.lower().strip(".")
    return any(d == S or d.endswith("." + S) for S in SHORTENERS)

def ip_private(ip):
    """True = private/undialable, None = unknown. Used so an internal sender
    can never be escalated by an internet reputation score (sample 02)."""
    ip = s(ip)
    if ip == "":
        return None
    if ":" in ip:
        return True if (ip.startswith("fc") or ip.startswith("fd") or ip == "::1") else False
    try:
        a, b, c, d = [int(x) for x in ip.split(".")]
    except Exception:
        return None
    if a == 10 or a == 127:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 169 and b == 254:
        return True
    if a == 100 and 64 <= b <= 127:
        return True
    return False


# ---------- evidence collection ----------
signals    = []
suppressed = []
unknowns   = []

def add(name, pts, why):
    signals.append({"signal": name, "points": int(pts), "why": why})

fd   = s(V["from_domain"]).lower()
rp   = s(V["return_path"]).lower()
rt   = s(V["reply_to"]).lower()
fdom = s(V["first_domain"]).lower()
ext  = s(V["att_ext"]).lower().lstrip(".")
dmarc = s(V["dmarc"]).lower()
spf   = s(V["spf"]).lower()
dkim  = s(V["dkim"]).lower()

url_count    = num(V["url_count"]) or 0
is_image     = tb(V["att_image"]) is True
has_qr       = tb(V["has_qr"]) is True
has_bec      = tb(V["has_bec"]) is True
has_urgency  = tb(V["has_urgency"]) is True
has_macro_i  = tb(V["has_macro_instr"]) is True

# ---------- 3.1 authentication ----------
if dmarc == "fail":
    add("dmarc=fail", 30, "the From domain's own policy rejected this sender")
elif dmarc == "none":
    add("dmarc=none", 8, "no DMARC policy, so the From domain is trivially spoofable")
elif dmarc == "":
    unknowns.append("dmarc header absent or unparsed")

if dkim == "none":
    add("dkim=none", 5, "message is not DKIM-signed")

if spf == "fail" and dkim == "fail":
    add("spf=fail + dkim=fail", 10, "both authentication paths failed")
elif spf == "fail" and dkim == "pass":
    suppressed.append("spf=fail with dkim=pass: forwarding artefact, deliberately scored 0")
elif spf == "fail":
    suppressed.append("spf=fail without dkim=pass: not scored on its own")

# ---------- 3.2 header mismatches ----------
if fd and rp and fd != rp:
    add("from != return-path", 8, "envelope sender " + rp + " differs from visible " + fd)
if fd and rt and fd != rt:
    add("from != reply-to", 12, "replies are diverted to " + rt)

# ---------- 3.3 domain ----------
puny = "xn--" in fd
if puny:
    add("punycode in From domain", 0, "internationalised homoglyph domain " + fd)

brand_hit = None
brand_legit = False
if fd:
    nfd = leet(fd)
    for brand, legit in BRANDS.items():
        if brand_token(nfd, brand):
            if is_legit(fd, legit):
                brand_legit = True
            else:
                brand_hit = brand
                add("brand impersonation", 20, "'" + brand + "' in " + fd + " but that is not a " + brand + " domain")
            break

if fdom and is_shortener(fdom):
    add("url shortener", 20, fdom + " hides the real destination")

# ---------- 3.4 threat intelligence ----------
vt_h = num(V["vt_hash_mal"])
vt_u = num(V["vt_url_mal"])

if vt_h is None:
    unknowns.append("virustotal file: no record or lookup failed")
elif vt_h >= 5:
    add("vt file >=5 detections", 40, str(int(vt_h)) + " engines flag the attachment hash")
elif vt_h >= 1:
    add("vt file 1-4 detections", 25, str(int(vt_h)) + " engines flag the attachment hash")
else:
    suppressed.append("virustotal file: 0 detections (absence of detection is not proof)")

if vt_u is None:
    unknowns.append("virustotal url: no record or lookup failed")
elif vt_u >= 5:
    add("vt url >=5 detections", 40, str(int(vt_u)) + " engines flag the link")
elif vt_u >= 1:
    add("vt url 1-4 detections", 25, str(int(vt_u)) + " engines flag the link")
else:
    suppressed.append("virustotal url: 0 detections")

ab_score = num(V["abuse_score"])
ab_pub   = tb(V["abuse_public"])
ab_white = tb(V["abuse_white"])
priv     = ip_private(V["sender_ip"])

if priv is True:
    suppressed.append("sender IP " + s(V["sender_ip"]) + " is private/internal: reputation scored 0")
elif ab_pub is False:
    suppressed.append("abuseipdb reports isPublic=false: scored 0")
elif ab_white is True:
    suppressed.append("abuseipdb reports isWhitelisted=true: scored 0")
elif ab_score is None:
    unknowns.append("abuseipdb: no usable score")
elif ab_score >= 75:
    add("abuseipdb >=75", 25, "sender IP is a known abuser (score " + str(int(ab_score)) + ")")
elif ab_score >= 50:
    add("abuseipdb 50-74", 15, "sender IP has abuse reports (score " + str(int(ab_score)) + ")")
elif ab_score >= 25:
    add("abuseipdb 25-49", 8, "sender IP has some abuse reports (score " + str(int(ab_score)) + ")")
else:
    suppressed.append("abuseipdb score below 25: not scored")

pulses = num(V["otx_pulses"])
if pulses is None:
    unknowns.append("otx: no pulse data")
elif pulses >= 10:
    add("otx >=10 pulses", 5, "domain appears in " + str(int(pulses)) + " OTX pulses")

us_total = num(V["urlscan_total"])
if us_total is None:
    unknowns.append("urlscan: no result")
elif us_total == 0:
    add("urlscan never scanned", 3, "domain has no scan history, consistent with a new domain")

# ---------- 3.5 content ----------
if ext in MACRO_EXTS or has_macro_i:
    detail = "attachment ." + ext if ext in MACRO_EXTS else "body asks the user to enable macros"
    add("macro execution lure", 20, detail)

if has_qr:
    add("quishing lure", 15, "body pushes the user to a QR code")

if has_bec:
    add("bec language", 15, "gift card / bank change / secrecy language")

if has_urgency:
    add("urgency language", 8, "artificial deadline or threat of loss")

if ext in HTML_EXTS:
    add("html attachment", 10, "local credential page delivered as a file")

# ---------- 4. overrides ----------
overrides = []

if puny:
    overrides.append({"rule": "1 punycode From domain",
                      "why": "internationalised domain impersonation: " + fd})
if brand_hit:
    overrides.append({"rule": "1 brand impersonation",
                      "why": "claims to be " + brand_hit + " from " + fd})
if dmarc == "fail" and brand_legit:
    overrides.append({"rule": "2 dmarc=fail on a real brand domain",
                      "why": "the brand's own domain is being spoofed: " + fd})
if vt_h is not None and vt_h >= 5:
    overrides.append({"rule": "3 vt file >=5", "why": "known-bad attachment hash"})
if vt_u is not None and vt_u >= 5:
    overrides.append({"rule": "3 vt url >=5", "why": "known-bad link"})

quishing_floor = (url_count == 0 and is_image and has_qr)

score = min(100, sum(x["points"] for x in signals))

if score >= 55:
    verdict = "MALICIOUS"
elif score >= 25:
    verdict = "SUSPICIOUS"
else:
    verdict = "BENIGN"

if overrides:
    verdict = "MALICIOUS"
    score = max(score, 55)
elif quishing_floor and verdict == "BENIGN":
    verdict = "SUSPICIOUS"
    score = max(score, 25)

if quishing_floor:
    overrides.append({"rule": "4 quishing floor",
                      "why": "no URL + image attachment + 'scan the QR': destination is invisible"})

ACTIONS = {
    "BENIGN":     "deliver",
    "SUSPICIOUS": "hold for analyst review",
    "MALICIOUS":  "quarantine and block indicators",
}

ranked = sorted([x for x in signals if x["points"] > 0],
                key=lambda x: -x["points"])

lines = ["+" + str(x["points"]) + "  " + x["signal"] + " - " + x["why"] for x in ranked]
lines += ["OVERRIDE  " + o["rule"] + " - " + o["why"] for o in overrides]
if not lines:
    lines = ["no scoring signals fired"]

out = {
    "file": s(V["file"]),
    "score": int(score),
    "verdict": verdict,
    "recommended_action": ACTIONS[verdict],
    "top_signal": ranked[0]["signal"] if ranked else ("override" if overrides else "none"),
    "overrides": [o["rule"] for o in overrides],
    "signals": signals,
    "suppressed": suppressed,
    "unknowns": unknowns,
    "justification": " | ".join(lines),
    "indicators": {
        "sender_ip": s(V["sender_ip"]),
        "from_domain": fd,
        "first_url": s(V["first_url"]),
        "first_domain": fdom,
        "attachment_sha256": s(V["first_hash"]),
        "attachment_ext": ext,
    },
    "subject": s(V["subject"])[:200],
    "model_version": "1.0",
}

print(json.dumps(out))
