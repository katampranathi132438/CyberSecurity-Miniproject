"""
analyzer.py - Local URL analysis for QRShield.
Every check adds "risk points". The total (max 100) is the risk score.
"""
import ipaddress
import re
from urllib.parse import urlparse, unquote

# Known URL shortening services (they hide the real destination)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "s.id", "rebrand.ly",
    "lnkd.in", "t.ly", "v.gd", "qrco.de", "bl.ink", "short.io",
}

# Words often used in phishing links
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "update", "secure", "account", "bank",
    "password", "confirm", "wallet", "free", "bonus", "gift", "prize",
    "winner", "kyc", "otp", "upi", "refund", "suspend", "unlock",
    "billing", "payment", "claim", "reward", "recover", "urgent",
]

# Top-level domains frequently abused by attackers
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "zip",
    "country", "cam", "icu", "rest", "support", "loan", "men", "monster",
}

# Brand name -> its real domain (used to detect fake look-alike sites)
BRANDS = {
    "paypal": "paypal.com", "google": "google.com", "amazon": "amazon.com",
    "facebook": "facebook.com", "instagram": "instagram.com",
    "microsoft": "microsoft.com", "apple": "apple.com", "netflix": "netflix.com",
    "paytm": "paytm.com", "phonepe": "phonepe.com", "whatsapp": "whatsapp.com",
    "hdfc": "hdfcbank.com", "icici": "icicibank.com",
}

DANGEROUS_SCHEMES = ("javascript:", "data:", "file:", "vbscript:", "ftp:")
DANGEROUS_FILES = (".apk", ".exe", ".scr", ".bat", ".msi", ".zip", ".rar", ".jar")


def normalize_url(raw):
    """Clean the text from the QR code. Returns None if it is not a link."""
    raw = (raw or "").strip()
    if not raw or len(raw) > 2000 or " " in raw:
        return None
    low = raw.lower()
    if low.startswith(("http://", "https://")) or low.startswith(DANGEROUS_SCHEMES):
        return raw
    # Looks like "example.com/path" without http(s)
    if re.match(r"^[\w.-]+\.[a-z]{2,}(:\d+)?(/|\?|$)", raw, re.I):
        return "http://" + raw
    return None


def get_status(score):
    """Convert score to (level, label)."""
    if score >= 60:
        return "high", "HIGH RISK URL"
    if score >= 25:
        return "suspicious", "SUSPICIOUS URL"
    return "safe", "SAFE INDICATORS DETECTED"


def analyze_url(raw_url):
    url = normalize_url(raw_url)
    if url is None:
        return None

    reasons = []   # each item: {"type": "danger" | "warn" | "ok", "text": "..."}
    score = 0

    def add(points, kind, text):
        nonlocal score
        score += points
        reasons.append({"type": kind, "text": text})

    low = url.lower()
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path_query = unquote((parsed.path or "") + "?" + (parsed.query or "")).lower()

    # 1. Dangerous scheme
    if low.startswith(DANGEROUS_SCHEMES):
        add(60, "danger", "Link uses a dangerous scheme (" + low.split(":")[0] + ":) that can run code or open files.")
    # 2. HTTP vs HTTPS
    elif parsed.scheme == "http":
        add(15, "warn", "Uses HTTP, not HTTPS, so data sent to this site is not encrypted.")
    elif parsed.scheme == "https":
        reasons.append({"type": "ok", "text": "Uses HTTPS encryption (this alone does not make a site safe)."})

    if host:
        # 3. IP address as host
        try:
            ipaddress.ip_address(host)
            add(30, "danger", "Uses a raw IP address instead of a domain name, which is common in phishing and malware.")
        except ValueError:
            reasons.append({"type": "ok", "text": "Uses a normal domain name, not an IP address."})

            # 4. URL shortener
            if host in SHORTENERS or host.replace("www.", "") in SHORTENERS:
                add(25, "warn", "URL shortener detected. The real destination is hidden.")

            # 5. Suspicious TLD
            tld = host.rsplit(".", 1)[-1]
            if tld in SUSPICIOUS_TLDS:
                add(15, "warn", "Domain ends in .%s, an extension often abused for scams." % tld)

            # 6. Too many subdomains
            if host.count(".") >= 4:
                add(10, "warn", "Has many subdomains, a trick used to disguise fake sites.")

            # 7. Many hyphens
            if host.count("-") >= 3:
                add(8, "warn", "Domain contains many hyphens, which is typical of fake domains.")

            # 8. Punycode (look-alike characters)
            if "xn--" in host:
                add(20, "danger", "Domain uses punycode (xn--), which can disguise look-alike characters.")

            # 9. Many digits in domain
            if sum(c.isdigit() for c in host) >= 5:
                add(6, "warn", "Domain contains many digits, which is unusual for trusted sites.")

            # 10. Brand impersonation
            for brand, real in BRANDS.items():
                if brand in host and not (host == real or host.endswith("." + real)):
                    add(25, "danger", "Domain contains '%s' but is NOT the real %s. Possible impersonation." % (brand, real))
                    break

    # 11. '@' trick
    if "@" in url.split("?")[0]:
        add(20, "danger", "Contains '@', which can hide the real destination of the link.")

    # 12. Non-standard port
    if parsed.port not in (None, 80, 443):
        add(10, "warn", "Uses an unusual port number (%s)." % parsed.port)

    # 13. Suspicious keywords
    found = [k for k in SUSPICIOUS_KEYWORDS if k in (host + path_query)]
    if found:
        add(min(7 * len(found), 25), "warn", "Contains suspicious keywords: " + ", ".join(found[:6]) + ".")
    else:
        reasons.append({"type": "ok", "text": "No common phishing keywords found."})

    # 14. Long URL
    if len(url) > 100:
        add(8, "warn", "Very long URL (%d characters), sometimes used to hide the real address." % len(url))

    # 15. Redirect inside URL
    if re.search(r"[?&](url|redirect|redirect_uri|next|goto|link)=https?", low):
        add(12, "warn", "Contains a redirect to another website inside the URL.")

    # 16. Heavy encoding
    if url.count("%") >= 5:
        add(6, "warn", "Contains lots of encoded characters, possibly hiding content.")

    # 17. Direct file download
    if parsed.path.lower().endswith(DANGEROUS_FILES):
        add(25, "danger", "Link points to a downloadable file, which could be malware.")

    score = max(0, min(score, 100))
    level, status = get_status(score)

    if level == "safe":
        recs = [
            "No obvious red flags were found, but this does NOT guarantee the link is safe.",
            "Only enter passwords or payment details if you trust the website.",
            "Check the website address carefully after it opens.",
        ]
    elif level == "suspicious":
        recs = [
            "Do not enter passwords, OTPs, or payment details on this site.",
            "Verify the source of the QR code (printed stickers can be placed over real ones).",
            "If unsure, type the official website address manually instead.",
        ]
    else:
        recs = [
            "Do NOT open this link.",
            "Never enter personal, banking, or login information.",
            "If you already opened it, change your passwords and contact your bank if needed.",
            "Report the QR code to the owner of the place where you found it.",
        ]

    return {"url": url, "host": host, "score": score, "level": level,
            "status": status, "reasons": reasons, "recommendations": recs}