from difflib import SequenceMatcher
from email.utils import parseaddr
import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit

import idna
import tldextract

from .parsing import URL


PSL = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True,
                            include_psl_private_domains=True)
UNSAFE = {".exe", ".scr", ".vbs", ".js", ".bat", ".cmd", ".lnk", ".msi", ".ps1", ".hta"}
MIME_BY_SUFFIX = {".pdf": {"application/pdf"}, ".html": {"text/html"}, ".txt": {"text/plain"},
                  ".png": {"image/png"}, ".zip": {"application/zip", "application/x-zip-compressed"}}
DEFAULT_SETTINGS = {"suspicious": 30, "likely_phishing": 65, "high": 65, "critical": 85, "model_points": 44,
                    "caps": {"identity": 36, "url": 30, "auth": 14, "attachment": 34, "content": 26}}


def domain(value):
    host = value.strip().rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        try:
            return idna.encode(host, uts46=True, std3_rules=True).decode()
        except (idna.IDNAError, UnicodeError):
            return ""


def address(value):
    _, addr = parseaddr(value)
    local, separator, host = addr.rpartition("@")
    normalized = domain(host) if separator else ""
    return f"{local.casefold()}@{normalized}" if normalized and local and not any(ch.isspace() for ch in local) else ""


def registered(host):
    if not host:
        return ""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        result = PSL(host)
        if result.suffix:
            return result.top_domain_under_public_suffix
        parts = host.split(".")
        return ".".join(parts[-2:]) if parts[-1] in {"example", "test", "invalid"} else host


def domain_of(email):
    return email.rsplit("@", 1)[-1] if email else ""


def lookalike(host, trusted):
    candidate = registered(host)
    stem = candidate.split(".")[0]
    if not candidate or candidate in trusted or len(stem) < 4:
        return None
    for original in sorted(trusted):
        original_stem = original.split(".")[0]
        if len(original_stem) >= 4 and (SequenceMatcher(None, stem, original_stem).ratio() >= .83
                                        or original_stem in re.split(r"[-.]", host)):
            return original
    return None


def analyze(message, config=None, model=None, settings=None):
    config = config or {}
    settings = settings or DEFAULT_SETTINGS
    employees = {unicodedata.normalize("NFKC", name).casefold(): address(value)
                 for name, value in config.get("employees", {}).items()}
    trusted = {registered(domain(host)) for host in config.get("domains", [])} - {""}
    trusted.update(registered(domain_of(value)) for value in employees.values() if value)
    rules = []

    def add(rule, group, points, explanation, evidence):
        rules.append({"id": rule, "group": group, "points": points, "explanation": explanation,
                      "evidence": evidence, "strength": "strong" if points >= 20 else "moderate" if points >= 10 else "weak"})

    sender, reply, returned = (address(message.get(key, "")) for key in ("sender", "reply_to", "return_path"))
    sender_host = domain_of(sender)
    sender_base = registered(sender_host)
    display_name = unicodedata.normalize("NFKC", message.get("sender_name", "")).casefold()
    claimed = employees.get(display_name)
    identity = {"sender": sender, "domain": sender_host, "reply_to": reply, "return_path": returned,
                "registered_address_for_name": claimed, "trusted_domain": bool(sender_base in trusted)}
    if claimed and sender and claimed != sender:
        add("directory_address_mismatch", "identity", 29, "The display name matches a configured employee, but the address differs.",
            {"expected": claimed, "observed": sender})
    organization = next((host for host in sorted(trusted) if len(host.split(".")[0]) >= 4
                         and host.split(".")[0] in re.findall(r"\w+", display_name)), None)
    if organization and sender and sender_base not in trusted:
        add("claimed_organization_mismatch", "identity", 12,
            "The display name appears to reference a configured organization, but the sender address uses another domain.",
            {"claimed_domain": organization, "observed_domain": sender_host})
    similar = lookalike(sender_host, trusted)
    if similar:
        add("sender_lookalike", "identity", 26, "The sender domain resembles a configured trusted domain.", [sender_host, similar])
    if sender and reply and registered(domain_of(reply)) != sender_base:
        add("reply_domain_mismatch", "identity", 7 if not claimed else 13,
            "Replies go to a different organization than the sender address.", [sender, reply])
    if sender and returned and registered(domain_of(returned)) != sender_base:
        add("return_path_differs", "identity", 4, "The Return-Path uses a different domain. Mailing services may do this legitimately.", [sender, returned])
    if "xn--" in sender_host:
        add("internationalized_sender", "identity", 7, "The sender domain contains an internationalized label.", sender_host)

    authentication = {}
    headers = message.get("authentication_headers", [])
    received_spf = message.get("received_spf", [])
    for method in ("spf", "dkim", "dmarc"):
        values = {result.lower() for header in headers
                  for result in re.findall(rf"(?:^|;)\s*{method}\s*=\s*([a-z]+)", header, re.I)}
        claims_available = bool(headers or (method == "spf" and received_spf))
        if method == "spf" and not values:
            values.update(result.lower() for header in received_spf for result in re.findall(r"^\s*([a-z]+)", header, re.I))
        values = sorted(values)
        status = "Unknown" if claims_available else "Unavailable"
        if values == ["pass"]:
            status = "Pass"
        elif values == ["fail"]:
            status = "Fail"
            add("reported_" + method + "_failure", "auth", 12 if method == "dmarc" else 7,
                f"The submitted header reports a {method.upper()} failure.", values)
        authentication[method] = {"status": status, "reported": values,
                                  "source": "Unverified header claims" if claims_available else "Unavailable"}

    urls = []
    for link in message.get("links", []):
        target = link["url"]
        try:
            parsed = urlsplit(target)
            host = domain(parsed.hostname or "")
        except ValueError:
            host, parsed = "", None
        base = registered(host)
        flags = []

        def flag(rule, points, explanation):
            flags.append(explanation)
            add(rule, "url", points, explanation, {"domain": host, "displayed": link.get("label", "")[:150]})

        label_urls = URL.findall(link.get("label", ""))
        if not label_urls:
            bare = re.match(r"^([\w.-]+\.[a-z]{2,})(?:/|\s|$)", link.get("label", ""), re.I)
            if bare:
                label_urls = ["https://" + bare[1]]
        if label_urls:
            try:
                shown = registered(domain(urlsplit(label_urls[0]).hostname or ""))
            except ValueError:
                shown = ""
            if shown and base and shown != base:
                flag("link_display_mismatch", 25, "The visible web address differs from the link destination.")
        similar_link = lookalike(host, trusted)
        if similar_link:
            flag("link_lookalike", 25, f"The link domain resembles {similar_link}.")
        elif sender_base and base.split(".")[0] != sender_base.split(".")[0] and lookalike(host, {sender_base}):
            flag("link_resembles_sender", 9, "The link domain resembles the sender domain but belongs to another registrable domain.")
        if host:
            try:
                ipaddress.ip_address(host)
                flag("link_ip_address", 18, "The link uses an IP address instead of a domain.")
            except ValueError:
                pass
        if parsed and (parsed.username is not None or len(host.split(".")) > 5 or len(target) > 350):
            flag("link_unusual_structure", 10, "The URL contains unusual user information, length or subdomain depth.")
        if "xn--" in host:
            flag("link_internationalized", 7, "The destination contains an internationalized label.")
        if base and sender_base in trusted and base not in trusted and not similar_link:
            flag("trusted_sender_external_link", 4, "A link leaves the configured trusted sender domains.")
        urls.append({"url": target, "label": link["label"], "domain": host, "findings": flags})

    attachments = []
    for item in message.get("attachments", []):
        suffixes = re.findall(r"\.[\w]+", item["name"].lower().rstrip(". "))
        suffix = suffixes[-1] if suffixes else ""
        flags = []
        if suffix in UNSAFE:
            flags.append("Potentially executable attachment type.")
            add("attachment_active_type", "attachment", 27, flags[-1], item["name"])
        if len(suffixes) > 1 and suffix in UNSAFE and suffixes[-2] in MIME_BY_SUFFIX:
            flags.append("A familiar document extension precedes an executable extension.")
            add("attachment_double_extension", "attachment", 32, flags[-1], item["name"])
        if suffix in MIME_BY_SUFFIX and item["mime"] not in MIME_BY_SUFFIX[suffix] | {"application/octet-stream"}:
            flags.append("Filename extension and MIME type disagree.")
            add("attachment_mime_mismatch", "attachment", 12, flags[-1], item["name"])
        attachments.append(dict(item, findings=flags))

    text = message.get("subject", "") + "\n" + message.get("body", "")
    for rule, pattern, points, explanation in (
        ("credential_request", r"\b(?:enter|provide|confirm|verify|send|submit|update|share)\b[^\n.!?]{0,65}\b(?:password|passcode|credentials|verification code|security code|seed phrase)\b", 25,
         "Message text appears to request credentials or a verification code."),
        ("payment_change", r"\b(?:new|changed|updated|different|replace|change)\b[^\n.!?]{0,60}\b(?:bank details|bank account|routing number|payment instructions|wire details)\b", 16,
         "The message refers to changed payment instructions."),
        ("urgent_verification", r"\b(?:urgent|immediately|within \d+ hours|suspended|suspension)\b[\s\S]{0,100}\b(?:verify|confirm|sign in|login|account)\b", 12,
         "Account action appears near urgency or suspension language."),
        ("confidential_request", r"\b(?:send|share|upload|provide)\b[^\n.!?]{0,50}\b(?:confidential|payroll data|tax records|private keys)\b", 17,
         "The message appears to request sensitive material."),
    ):
        match = re.search(pattern, text, re.I)
        if match:
            add(rule, "content", points, explanation, match.group()[:130])

    groups = {}
    for group, cap in settings["caps"].items():
        groups[group] = min(cap, max((rule["points"] for rule in rules if rule["group"] == group), default=0))
    score = model.score(message.get("subject", ""), message.get("body", "")) if model else None
    groups["nlp"] = round(settings["model_points"] * score) if score is not None else 0
    risk = min(100, sum(groups.values()))
    severe = risk >= settings["likely_phishing"] and any(rule["strength"] == "strong" for rule in rules)
    verdict = "Likely phishing" if severe else "Suspicious — further verification recommended" if risk >= settings["suspicious"] else "Likely legitimate"
    severity = "Critical" if risk >= settings["critical"] else "High" if risk >= settings["high"] else "Medium" if risk >= settings["suspicious"] else "Low"
    strongest = max(rules, key=lambda rule: rule["points"], default=None)
    actions = (["Verify the sender through a separate known contact channel.",
                "Avoid opening the listed links or attachments while reviewing the message."]
               if risk >= settings["suspicious"] else ["Verify unexpected requests through a known contact channel before acting."])
    return {"verdict": verdict, "risk": risk, "severity": severity, "nlp_score": score,
            "category": strongest["group"] if strongest else "content model" if risk >= settings["suspicious"] else "none",
            "identity": identity, "authentication": authentication, "urls": urls, "attachments": attachments,
            "rules": sorted(rules, key=lambda rule: -rule["points"]), "breakdown": groups,
            "checks": {"sender": bool(sender), "trusted_directory": bool(employees or trusted),
                       "authentication": bool(headers or received_spf), "links": bool(urls), "attachment_metadata": bool(attachments),
                       "nlp": score is not None}, "actions": actions}
