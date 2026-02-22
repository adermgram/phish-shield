"""
email_analyzer.py – Core detection engine.
No ML model required; uses multi-layer heuristic scoring.
"""

import re
import email
from email import policy
from urllib.parse import urlparse


# ─────────────────────────────────────────────
# Suspicious patterns
# ─────────────────────────────────────────────

URGENT_WORDS = [
    "urgent", "immediately", "act now", "verify your account",
    "suspended", "locked", "unusual activity", "confirm your identity",
    "limited time", "expires", "validate", "update your payment",
    "your account has been", "unauthorized access", "security alert",
    "click here to", "log in now", "you have won", "congratulations",
    "prize", "free gift", "claim your", "100%", "risk-free",
    "dear customer", "dear user", "dear account holder",

        # Nigeria-specific phishing language
    "bvn", "bvn verification", "bvn update", "bvn expired",
    "nin verification", "nin update", "nin expired",
    "cbn directive", "cbn policy", "cbn regulation",
    "central bank directive", "regulatory compliance",
    "kyc update", "kyc verification", "kyc expired",
    "account upgrade", "account tier upgrade",
    "opay account", "kuda account", "palmpay account",
    "transfer limit", "daily limit increase",
    "ussd", "reactivate", "reactivation",
    "npower payment", "npower stipend", "npower batch",
    "government grant", "palliative", "cash transfer",
    "beneficiary", "next of kin", "inheritance",
    "419", "advance fee",  # classic Nigerian scam markers
    "you have been selected", "lucky winner",
    "winning notification", "final notice",
]

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".online", ".site", ".live",
    ".icu", ".buzz", ".info", ".biz", ".tk", ".ml", ".ga",
    ".cf", ".gq", ".pw", ".cc", ".su",
    ".com.ng-verify.xyz",
}

SUSPICIOUS_URL_PATTERNS = [
    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",   # IP address as host
    r"@",                                        # URL contains @
    r"bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly",   # URL shorteners
    r"(login|signin|secure|account|verify|update|confirm)\.",
    r"\.(exe|zip|js|bat|ps1|vbs|cmd)$",        # Executable extension
]

SPOOFED_BRANDS = [
     # Global brands commonly spoofed in Nigeria
    "paypal", "amazon", "apple", "microsoft", "google", "facebook",
    "netflix", "irs", "fedex", "dhl", "usps", "ebay",
    "instagram", "twitter", "linkedin", "dropbox", "chase",


     # Nigerian govt & services
    "efcc", "cbn", "central bank of nigeria", "firs", "nafdac",
    "inec", "nimc", "frsc", "nin", "bvn", "npower",
    "jamb", "waec", "nysc",

    # Nigerian telcos & others
    "mtn nigeria", "airtel nigeria", "glo", "9mobile",
    "dstv", "gotv", "startimes", "jumia", "konga",

]

NIGERIAN_BRAND_DOMAIN_PATTERNS = [
    r"opay[\-\.]?(secure|verify|update|login|account)",
    r"gtbank[\-\.]?(alert|verify|secure|online)",
    r"accessbank[\-\.]?(verify|secure|update)",
    r"zenith[\-\.]?(bank|verify|secure|alert)",
    r"firstbank[\-\.]?(verify|ng|secure|online)",
    r"kuda[\-\.]?(verify|bank|secure|update)",
    r"palmpay[\-\.]?(verify|secure|account)",
    r"moniepoint[\-\.]?(verify|secure|update)",
    r"cbn[\-\.]?(directive|verify|portal|alert|gov)",
    r"nibss[\-\.]?(verify|portal|update)",
]

LEGIT_NG_DOMAINS = {
    "opay.com", "gtbank.com", "gtco.com",
    "accessbankplc.com", "zenithbank.com",
    "firstbanknigeria.com", "uba.com",
    "kudabank.com", "palmpay.com",
    "moniepoint.com", "flutterwave.com",
    "paystack.com", "cowrywise.com",
    "piggyvest.com", "cbn.gov.ng",
}

NG_SCAM_PATTERNS = [
    r"(cbn|central bank).{0,40}(approved|authorized|directed|mandate)",
    r"(bvn|nin).{0,30}(expired|suspend|deactivat|updat|verif)",
    r"(kyc|know your customer).{0,30}(updat|verif|compli|deadline)",
    r"(npower|n-power).{0,30}(payment|stipend|beneficiar|batch)",
    r"(account|transfer).{0,20}(block|suspend|restrict|limit)",
    r"(send|pay).{0,20}(naira|ngn|₦).{0,20}(unlock|access|fee|charge)",
    r"₦\s*\d+[\d,]*\s*(reward|grant|won|winner|prize)",
]



# ─────────────────────────────────────────────
# Analyzer
# ─────────────────────────────────────────────

class EmailAnalyzer:

    def analyze(self, raw: str) -> dict:
        msg = self._parse(raw)
        flags = []
        score = 0

        subject  = self._get_subject(msg)
        sender   = self._get_sender(msg)
        body     = self._get_body(msg)
        headers  = self._get_headers_raw(msg)
        urls     = self._extract_urls(body + " " + raw)

        # ── 1. Header checks ──────────────────────────────
        score, flags = self._check_headers(msg, sender, score, flags)

        # ── 2. Subject checks ─────────────────────────────
        score, flags = self._check_subject(subject, score, flags)

        # ── 3. Body checks ────────────────────────────────
        score, flags = self._check_body(body, score, flags)

        # ── 4. URL checks ─────────────────────────────────
        score, flags, urls_tagged = self._check_urls(urls, body, sender, score, flags)

        # ── 5. Brand spoofing ─────────────────────────────
        score, flags = self._check_spoofing(subject, body, sender, score, flags)

        # Cap
        score = min(score, 100)
        level = self._level(score)

        return {
            "score":       score,
            "level":       level,
            "subject":     subject or "(no subject)",
            "sender":      sender or "(unknown sender)",
            "flags":       flags,
            "urls":        urls_tagged,
            "headers_raw": headers,
        }

    # ── Parsers ──────────────────────────────────

    def _parse(self, raw):
        try:
            return email.message_from_string(raw, policy=policy.default)
        except Exception:
            return email.message_from_string(raw)

    def _get_subject(self, msg):
        return str(msg.get("subject", "") or "")

    def _get_sender(self, msg):
        return str(msg.get("from", "") or msg.get("sender", "") or "")

    def _get_body(self, msg):
        parts = []
        try:
            if msg.is_multipart():
                for part in msg.walk():
                    ct = part.get_content_type()
                    if ct in ("text/plain", "text/html"):
                        try:
                            parts.append(part.get_content())
                        except Exception:
                            parts.append(str(part.get_payload(decode=True) or ""))
            else:
                try:
                    parts.append(msg.get_content())
                except Exception:
                    parts.append(str(msg.get_payload(decode=True) or ""))
        except Exception:
            parts.append(str(msg.get_payload() or ""))
        return " ".join(parts)

    def _get_headers_raw(self, msg):
        lines = []
        for key in msg.keys():
            lines.append(f"{key}: {msg[key]}")
        return "\n".join(lines)

    def _extract_urls(self, text):
        pattern = r'https?://[^\s<>"\')\]]+'
        urls = re.findall(pattern, text)
        # also bare www.
        www = re.findall(r'www\.[^\s<>"\')\]]+', text)
        return list(set(urls + ["http://" + u for u in www]))

    # ── Checks ───────────────────────────────────

    def _check_headers(self, msg, sender, score, flags):
        has_dkim = bool(msg.get("DKIM-Signature") or msg.get("dkim-signature"))
        has_spf  = any("spf" in str(v).lower()
                       for v in [msg.get("Received-SPF", ""),
                                  msg.get("Authentication-Results", "")])
        has_dmarc = "dmarc" in str(msg.get("Authentication-Results", "")).lower()

        if not has_dkim:
            score += 15
            flags.append({"icon": "📧", "text": "No DKIM signature found — email may be spoofed.",
                          "severity": "warning"})
        else:
            flags.append({"icon": "✅", "text": "DKIM signature present.",
                          "severity": "success"})

        if not has_spf:
            score += 10
            flags.append({"icon": "🛡", "text": "No SPF record detected in headers.",
                          "severity": "warning"})
        else:
            flags.append({"icon": "✅", "text": "SPF check present.",
                          "severity": "success"})

        # Reply-To mismatch
        reply_to = str(msg.get("Reply-To", "") or "")
        if reply_to and sender:
            from_domain   = self._extract_domain(sender)
            replyto_domain = self._extract_domain(reply_to)
            if from_domain and replyto_domain and from_domain != replyto_domain:
                score += 20
                flags.append({"icon": "↩️", "text": f"Reply-To domain ({replyto_domain}) differs from sender ({from_domain}).",
                              "severity": "danger"})

        # Display name vs actual email
        if "<" in sender and ">" in sender:
            display = sender[:sender.index("<")].strip().lower()
            actual  = sender[sender.index("<")+1:sender.index(">")].lower()
            for brand in SPOOFED_BRANDS:
                if brand in display and brand not in actual:
                    score += 25
                    flags.append({"icon": "🎭", "text": f'Display name "{display}" impersonates {brand} but email is from {actual}.',
                                  "severity": "danger"})
                    break

        return score, flags

    def _check_subject(self, subject, score, flags):
        sl = subject.lower()
        urgent_hits = [w for w in URGENT_WORDS if w in sl]
        if urgent_hits:
            score += min(len(urgent_hits) * 8, 24)
            flags.append({"icon": "🚨", "text": f"Urgent/manipulative language in subject: {', '.join(urgent_hits[:3])}",
                          "severity": "danger"})

        if re.search(r"re:\s*re:|fwd:\s*fwd:", sl):
            score += 5
            flags.append({"icon": "🔁", "text": "Suspicious repeated Re:/Fwd: prefix in subject.",
                          "severity": "warning"})

        if subject and subject == subject.upper() and len(subject) > 5:
            score += 5
            flags.append({"icon": "📢", "text": "Subject is ALL CAPS — common in phishing.",
                          "severity": "warning"})

        return score, flags

    def _check_body(self, body, score, flags):
        bl = body.lower()

        urgent_hits = [w for w in URGENT_WORDS if w in bl]
        if len(urgent_hits) >= 3:
            score += min(len(urgent_hits) * 5, 20)
            flags.append({"icon": "⚠️", "text": f"{len(urgent_hits)} urgency/phishing keywords in body: {', '.join(urgent_hits[:4])}…",
                          "severity": "danger"})

        # Asks for credentials
        if re.search(r"(enter|provide|confirm|update).{0,30}(password|ssn|credit card|card number|bank account|social security)", bl):
            score += 30
            flags.append({"icon": "🔑", "text": "Body requests sensitive information (password, credit card, SSN, etc.).",
                          "severity": "danger"})

        # Mismatched link text (href vs display)
        href_pattern = re.findall(r'href=["\']([^"\']+)["\'][^>]*>([^<]+)<', body, re.IGNORECASE)
        for href, display in href_pattern:
            if display.startswith("http") and href != display:
                d_host = self._extract_domain(display)
                h_host = self._extract_domain(href)
                if d_host and h_host and d_host != h_host:
                    score += 20
                    flags.append({"icon": "🔗", "text": f'Misleading link: displays "{d_host}" but goes to "{h_host}".',
                                  "severity": "danger"})
                    break

        for pattern in NG_SCAM_PATTERNS:
            if re.search(pattern, bl, re.I):
                score += 20
                flags.append({
                "icon": "🇳🇬",
                "text": "Nigerian-specific scam pattern detected (BVN/NIN/CBN/KYC fraud).",
                "severity": "danger"
            })
            break

        # Attachments
        if re.search(r'\.(exe|zip|js|bat|cmd|ps1|vbs|jar)\b', bl):
            score += 20
            flags.append({"icon": "📎", "text": "Potentially dangerous attachment type mentioned (.exe, .zip, .js, etc.).",
                          "severity": "danger"})

        # HTML-only email
        if "<html" in bl and len(re.sub(r"<[^>]+>", "", body).strip()) < 50:
            score += 8
            flags.append({"icon": "🖼", "text": "Email appears to be image/HTML-only with minimal text — evasion technique.",
                          "severity": "warning"})

        return score, flags

    def _check_urls(self, urls, body, sender, score, flags):
        urls_tagged = []
        suspicious_count = 0
        sender_domain = self._extract_domain(sender)

        for url in urls[:20]:  # cap at 20
            susp = False
            reasons = []

            parsed = urlparse(url)
            host = parsed.netloc.lower()

            # IP-based URL
            if re.match(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", host):
                susp = True; reasons.append("IP-based URL")

            # Suspicious TLD
            for tld in SUSPICIOUS_TLDS:
                if host.endswith(tld):
                    susp = True; reasons.append(f"suspicious TLD ({tld})")

            # URL shortener
            if re.search(r"bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|rb\.gy", host):
                susp = True; reasons.append("URL shortener")

            # @ in URL
            if "@" in url:
                susp = True; reasons.append("@ symbol in URL")

            # Suspicious keywords in URL
            if re.search(r"(login|signin|secure|verify|account|confirm|update|password)", url, re.I):
                susp = True; reasons.append("phishing keywords in URL")

            # Domain mismatch vs sender
            if sender_domain and host and sender_domain not in host:
                url_brand = self._brand_in(host)
                if url_brand and url_brand in (sender_domain or ""):
                    susp = True; reasons.append("domain mismatch with sender")

            if susp:
                suspicious_count += 1

            urls_tagged.append((url, susp))

            for pattern in NIGERIAN_BRAND_DOMAIN_PATTERNS:
                if re.search(pattern, host, re.I):
                    susp = True
                    reasons.append("fake Nigerian brand domain")
            for brand_domain in LEGIT_NG_DOMAINS:
                brand = brand_domain.split(".")[0]
                if brand in host and brand_domain not in host:
                    susp = True
                    reasons.append(f"impersonates {brand_domain}")

        if suspicious_count > 0:
            score += min(suspicious_count * 10, 30)
            flags.append({"icon": "🌐", "text": f"{suspicious_count} suspicious URL(s) detected.",
                          "severity": "danger"})
        elif urls:
            flags.append({"icon": "🔗", "text": f"{len(urls)} URL(s) found — all appear clean.",
                          "severity": "info"})

        return score, flags, urls_tagged

    def _check_spoofing(self, subject, body, sender, score, flags):
        text = (subject + " " + body + " " + sender).lower()
        domain = self._extract_domain(sender).lower()

        for brand in SPOOFED_BRANDS:
            if len(brand) < 6:
                continue
            if brand in text and brand not in domain:
                score += 15
                flags.append({"icon": "🎯", "text": f'Content references "{brand}" but sender domain doesn\'t match — possible brand spoofing.',
                                "severity": "danger"})
                break
        return score, flags

    # ── Helpers ──────────────────────────────────

    def _extract_domain(self, text):
        match = re.search(r"@([\w.\-]+)", text)
        if match:
            return match.group(1).lower()
        match = re.search(r"https?://([\w.\-]+)", text)
        if match:
            return match.group(1).lower()
        return ""

    def _brand_in(self, text):
        for b in SPOOFED_BRANDS:
            if b in text:
                return b
        return None

    def _level(self, score):
        if score < 30:  return "LOW"
        if score < 60:  return "MEDIUM"
        if score < 80:  return "HIGH"
        return "CRITICAL"
