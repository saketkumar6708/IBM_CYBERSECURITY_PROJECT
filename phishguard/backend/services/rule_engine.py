import re
from urllib.parse import urlparse

URGENT_PATTERNS = [
    r"\burgent\b",
    r"\bimmediately\b",
    r"\bwithin 24 hours\b",
    r"\baccount suspended\b",
    r"\bfinal notice\b",
    r"\baction required\b",
    r"\bexpires in\b",
    r"\bpermanently closed\b",
]

CREDENTIAL_PATTERNS = [
    r"\bpassword\b",
    r"\bpasscode\b",
    r"\bpin\b",
    r"\bsocial security\b|\bssn\b",
    r"\bcredit card\b",
    r"\bbank account\b|\brouting number\b",
    r"\bverify your account\b",
    r"\bconfirm your credentials\b",
    r"\blogin\b.*\bverify\b",
]

SUSPICIOUS_TLDS = {".xyz", ".tk", ".pw", ".click", ".top", ".gq", ".ml", ".cf", ".zip", ".rest"}
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}
RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jar", ".ps1", ".hta", ".iso", ".zip", ".rar"
}


def extract_email_domain(addr: str) -> str:
    match = re.search(r"[\w.+-]+@([\w.-]+\.[a-zA-Z]{2,})", addr or "")
    return match.group(1).lower() if match else ""


def run_rule_checks(subject: str, sender: str, body: str, headers_meta: dict | None = None) -> dict:
    headers_meta = headers_meta or {}
    full_text = f"{subject}\n{sender}\n{body}"
    lower_text = full_text.lower()

    indicators = []
    suspicious_urls = []
    suspicious_keywords = []
    rule_score = 0

    # 1. Urgent / threatening language
    urgent_hits = []
    for pat in URGENT_PATTERNS:
        if re.search(pat, lower_text):
            clean_kw = pat.replace("\b", "").replace("\", "")
            urgent_hits.append(clean_kw)
    if urgent_hits:
        suspicious_keywords.extend(urgent_hits)
        pts = min(22, 8 * len(urgent_hits))
        rule_score += pts
        indicators.append(
            f"Urgent or threatening language detected ({', '.join(urgent_hits[:4])}) [+{pts} risk]."
        )

    # 2. Requests for passwords / sensitive info
    cred_hits = []
    for pat in CREDENTIAL_PATTERNS:
        if re.search(pat, lower_text):
            clean_kw = pat.replace("\b", "").replace("\", "")
            cred_hits.append(clean_kw)
    if cred_hits:
        suspicious_keywords.extend(cred_hits)
        pts = min(25, 10 * len(cred_hits))
        rule_score += pts
        indicators.append(
            f"Requests for sensitive data or credentials ({', '.join(cred_hits[:4])}) [+{pts} risk]."
        )

    # 3. Suspicious URLs
    urls = re.findall(r"https?://[^\s<>"']+|www\.[^\s<>"']+", body or "", flags=re.IGNORECASE)
    for raw_url in urls:
        normalized = raw_url if raw_url.lower().startswith("http") else f"http://{raw_url}"
        try:
            parsed = urlparse(normalized)
            host = (parsed.hostname or "").lower()
        except Exception:
            host = ""

        reasons = []
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            reasons.append("IP address instead of domain")
        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            reasons.append("high-risk TLD")
        if host in SHORTENER_DOMAINS:
            reasons.append("URL shortener")
        if "@" in raw_url:
            reasons.append("@ symbol redirection trick")
        if len(raw_url) > 90:
            reasons.append("unusually long URL")

        if reasons:
            suspicious_urls.append({"url": raw_url, "reasons": reasons})
            rule_score += 14
            indicators.append(f"Suspicious URL `{raw_url}`: {', '.join(reasons)}.")

    # 4. Mismatched sender / reply-to / return-path
    sender_domain = extract_email_domain(sender)
    reply_to_domain = extract_email_domain(headers_meta.get("reply_to", ""))
    return_path_domain = extract_email_domain(headers_meta.get("return_path", ""))

    if not sender_domain:
        rule_score += 10
        indicators.append("Sender email address format is missing or invalid [+10 risk].")
    elif reply_to_domain and reply_to_domain != sender_domain:
        rule_score += 16
        indicators.append(
            f"Reply-To domain ({reply_to_domain}) differs from From domain ({sender_domain}) [+16 risk]."
        )
    elif return_path_domain and return_path_domain != sender_domain:
        rule_score += 10
        indicators.append(
            f"Return-Path domain ({return_path_domain}) differs from From domain ({sender_domain}) [+10 risk]."
        )

    # Display name spoofing check (e.g., "PayPal Support <attacker@gmail.com>")
    display_name_match = re.match(r'^"?([^"<]+)"?\s*<', sender or "")
    if display_name_match and sender_domain:
        disp = display_name_match.group(1).lower()
        for brand in ["paypal", "apple", "google", "microsoft", "amazon", "bank", "irs", "docusign"]:
            if brand in disp and brand not in sender_domain:
                rule_score += 15
                indicators.append(
                    f"Display name mentions '{brand}' while sender domain is '{sender_domain}' [+15 risk]."
                )
                break

    # 5. Suspicious attachments
    for att in headers_meta.get("attachments", []):
        fname = (att.get("filename") or "").lower()
        ext = os.path.splitext(fname)[1]
        if ext in RISKY_EXTENSIONS:
            rule_score += 20
            indicators.append(f"High-risk attachment extension detected: `{fname}` [+20 risk].")

    # 6. Unusual formatting
    upper_chars = sum(1 for c in (body or "") if c.isupper())
    alpha_chars = sum(1 for c in (body or "") if c.isalpha())
    if alpha_chars > 30 and (upper_chars / alpha_chars) > 0.45:
        rule_score += 8
        indicators.append("Excessive ALL-CAPS formatting detected in email body [+8 risk].")

    if "!" in (subject or "") and (subject or "").count("!") >= 2:
        rule_score += 6
        indicators.append("Multiple exclamation marks in subject line [+6 risk].")

    return {
        "rule_score": min(100, int(rule_score)),
        "indicators": indicators,
        "suspicious_urls": suspicious_urls,
        "suspicious_keywords": sorted(list(set(suspicious_keywords))),
        "sender_domain": sender_domain,
    }
