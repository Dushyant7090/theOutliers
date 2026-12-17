from dataclasses import dataclass
import ipaddress
import re
import unicodedata
from urllib.parse import urlparse

from simulator.config import CORPORATE_DOMAIN, EXTERNAL_DOMAINS
from .email_parser import extract_links_and_safe_text


CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "у": "y",
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X", "І": "I",
})
DIGIT_SPOOF = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"})
UNSAFE_EXTENSIONS = {"exe", "scr", "js", "vbs", "bat", "cmd", "ps1", "hta", "jar", "iso", "lnk", "msi", "pif"}
MACRO_OR_HTML_EXTENSIONS = {"xlsm", "docm", "pptm", "html", "htm", "svg", "zip"}
SUSPICIOUS_QUERY_KEYS = ("redirect", "next", "url", "token", "login", "auth", "verify")


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        current = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost))
        previous = current
    return previous[-1]


def normalize_domain(domain: str) -> str:
    cleaned = unicodedata.normalize("NFKC", (domain or "").strip().lower()).rstrip(".")
    return cleaned


def skeleton_domain(domain: str) -> str:
    norm = normalize_domain(domain).translate(CONFUSABLES).translate(DIGIT_SPOOF)
    return norm.replace("-", "")


def has_unicode_or_idn_anomalies(domain: str) -> tuple[bool, list[str]]:
    reasons = []
    raw = (domain or "").strip().lower()
    if not raw:
        return False, reasons
    if any(ord(ch) > 127 for ch in raw):
        reasons.append("Contains non-ASCII / homoglyph characters in domain")
    if "xn--" in raw:
        reasons.append("Uses Punycode (xn--) internationalized domain label")
    return bool(reasons), reasons


def extract_email_parts(address: str) -> tuple[str, str]:
    addr = (address or "").strip().lower()
    if "@" not in addr:
        return addr, ""
    local, domain = addr.rsplit("@", 1)
    return local, normalize_domain(domain)


def check_domain_lookalike(domain: str, trusted_domains: tuple[str, ...] = (CORPORATE_DOMAIN, *EXTERNAL_DOMAINS)) -> dict | None:
    norm = normalize_domain(domain)
    if not norm or norm in trusted_domains or any(norm.endswith("." + base) for base in trusted_domains):
        return None
    unicode_flag, unicode_reasons = has_unicode_or_idn_anomalies(norm)
    skel = skeleton_domain(norm)

    for trusted in trusted_domains:
        t_skel = skeleton_domain(trusted)
        t_label = trusted.split(".")[0]
        dist_raw = levenshtein(norm, trusted)
        dist_skel = levenshtein(skel, t_skel)
        if unicode_flag and (dist_skel <= 2 or t_label in skel):
            return {"target": trusted, "type": "unicode_homoglyph", "distance": dist_skel, "reasons": unicode_reasons}
        if 1 <= dist_raw <= 2 or 0 <= dist_skel <= 1:
            return {"target": trusted, "type": "typosquat", "distance": min(dist_raw, dist_skel), "reasons": [f"Resembles {trusted}"]}
        # Check hyphen/keyword brand embedding such as fto-corp.example or verify-fto.example
        if (t_label in norm.split(".")[0] or f".{trusted}." in f".{norm}.") and norm != trusted:
            return {"target": trusted, "type": "brand_embedding", "distance": dist_raw, "reasons": [f"Embeds trusted label '{t_label}'"]}
    if unicode_flag:
        return {"target": CORPORATE_DOMAIN, "type": "idn_anomaly", "distance": 99, "reasons": unicode_reasons}
    return None


def analyze_urls(urls: list[str], body: str, trusted_domains: tuple[str, ...] = (CORPORATE_DOMAIN, *EXTERNAL_DOMAINS)) -> dict:
    _, body_urls, anchors = extract_links_and_safe_text(body)
    all_urls = list(dict.fromkeys([*urls, *body_urls]))
    url_findings = []
    mismatches = []

    for display, href in anchors:
        disp_urls = re.findall(r"https?://[^\s]+", display, flags=re.IGNORECASE)
        if disp_urls:
            disp_host = normalize_domain(urlparse(disp_urls[0]).hostname or "")
            href_host = normalize_domain(urlparse(href).hostname or "")
            if disp_host and href_host and disp_host != href_host:
                mismatches.append({"displayed": disp_urls[0], "actual": href, "displayed_host": disp_host, "actual_host": href_host})

    for raw_url in all_urls:
        parsed = urlparse(raw_url)
        host = normalize_domain(parsed.hostname or "")
        reasons = []
        is_trusted = host in trusted_domains or any(host.endswith("." + d) for d in trusted_domains)
        if host:
            try:
                ipaddress.ip_address(host)
                reasons.append("Uses raw IP address instead of domain name")
            except ValueError:
                pass
        if "@" in parsed.netloc:
            reasons.append("Contains '@' credential/obfuscation syntax in URL authority")
        if host.count(".") >= 3 and not is_trusted:
            reasons.append("Excessive subdomain depth in external URL")
        lookalike = check_domain_lookalike(host, trusted_domains)
        if lookalike:
            reasons.append(f"URL domain impersonates {lookalike['target']} ({lookalike['type']})")
        query_l = (parsed.query or "").lower()
        if any(key in query_l for key in SUSPICIOUS_QUERY_KEYS) and not is_trusted:
            reasons.append("Suspicious authentication/redirect query parameters on untrusted host")
        if not is_trusted and not reasons:
            reasons.append("External unverified destination domain")
        url_findings.append({
            "url": raw_url,
            "host": host,
            "trusted": is_trusted,
            "lookalike": lookalike,
            "suspicious_reasons": [r for r in reasons if r != "External unverified destination domain"],
            "external_untrusted": not is_trusted,
        })

    return {"urls": url_findings, "link_mismatches": mismatches}


def analyze_attachments(names: list[str], types: list[str], sizes: list[int]) -> list[dict]:
    findings = []
    for idx, name in enumerate(names):
        ext = types[idx] if idx < len(types) else (name.rsplit(".", 1)[-1].lower() if "." in name else "")
        size = sizes[idx] if idx < len(sizes) else 0
        parts = name.lower().split(".")
        double_ext = len(parts) >= 3 and parts[-1] in UNSAFE_EXTENSIONS
        unsafe = ext in UNSAFE_EXTENSIONS or (len(parts) >= 2 and parts[-1] in UNSAFE_EXTENSIONS)
        unexpected = ext in MACRO_OR_HTML_EXTENSIONS
        findings.append({
            "name": name,
            "extension": ext,
            "size_bytes": size,
            "double_extension": double_ext,
            "unsafe_extension": unsafe,
            "unexpected_type": unexpected,
        })
    return findings


@dataclass(frozen=True)
class EmailFeatures:
    sender_local: str
    sender_domain: str
    reply_to_local: str
    reply_to_domain: str
    url_analysis: dict
    attachments: list[dict]


def extract_email_features(email: dict) -> EmailFeatures:
    s_local, s_domain = extract_email_parts(email.get("sender_email", ""))
    r_local, r_domain = extract_email_parts(email.get("reply_to", "") or email.get("sender_email", ""))
    url_info = analyze_urls(email.get("urls") or [], email.get("body") or "")
    att_info = analyze_attachments(
        email.get("attachment_names") or [],
        email.get("attachment_types") or [],
        email.get("attachment_sizes") or [],
    )
    return EmailFeatures(s_local, s_domain, r_local, r_domain, url_info, att_info)
