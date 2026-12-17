from dataclasses import dataclass, field
import json
from pathlib import Path
import re

from .features import EmailFeatures
from .identity import IdentityAnalysis


CREDENTIAL_PATTERN = re.compile(
    r"\b(password|passcode|credentials?|mfa|two-factor|2fa|sso|re-authenticate|sign in|log in|reset.*password|token serial)\b",
    re.IGNORECASE,
)
FINANCIAL_PATTERN = re.compile(
    r"\b(wire transfer|wire\b|settlement|remittance|disbursement|direct deposit|routing|bank detail|vendor payment|invoice.*\$\d|\$\d[\d,]*)\b",
    re.IGNORECASE,
)
URGENCY_PATTERN = re.compile(
    r"\b(urgent|immediately|right now|within \d+ (?:hour|hours|minute|minutes)|before (?:4|5|eod|close)|avoid lockout|prevent suspension|will be blocked|discreet|do not mention)\b",
    re.IGNORECASE,
)
CONFIDENTIAL_ACCESS_PATTERN = re.compile(
    r"\b(confidential.*(?:export|dossier|file|ledger)|pricing export|personnel record|transmit.*restricted|export the confidential|external tax auditor)\b",
    re.IGNORECASE,
)
MACRO_PROMPT_PATTERN = re.compile(
    r"\b(enable macros|run the attached|open the attached|installer|certificate package)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RuleMatch:
    rule_id: str
    category: str
    family: str
    severity_contribution: float
    explanation: str
    evidence: dict
    is_weak: bool = False


@dataclass(frozen=True)
class PhishingSettings:
    suspicious_threshold: int = 42
    severity_thresholds: tuple[int, int, int] = (28, 52, 78)
    nlp_weight: float = 28.0
    family_caps: dict[str, float] = field(default_factory=lambda: {
        "identity": 38.0,
        "domain": 36.0,
        "authentication": 34.0,
        "content": 28.0,
        "url": 36.0,
        "attachment": 40.0,
    })
    family_decay: float = 0.35
    rule_weights: dict[str, float] = field(default_factory=lambda: {
        "employee_display_name_impersonation": 28.0,
        "corporate_identity_mismatch": 28.0,
        "unrecognized_trusted_claim": 18.0,
        "lookalike_domain": 32.0,
        "unicode_idn_spoofing": 28.0,
        "reply_to_mismatch": 24.0,
        "reply_to_same_domain_alias": 4.0,
        "similar_name_external": 5.0,
        "credential_request": 20.0,
        "financial_payment_request": 18.0,
        "suspicious_urgency": 10.0,
        "confidential_resource_request": 18.0,
        "sender_context_mismatch": 18.0,
        "link_text_mismatch": 30.0,
        "url_domain_impersonation": 28.0,
        "suspicious_url_structure": 22.0,
        "suspicious_url_domain": 8.0,
        "double_extension_attachment": 38.0,
        "unsafe_attachment_extension": 34.0,
        "unexpected_attachment_type": 20.0,
        "attachment_context_mismatch": 16.0,
        "spf_failure": 16.0,
        "dkim_failure": 14.0,
        "dmarc_failure": 16.0,
        "auth_inconsistency": 22.0,
    })

    @classmethod
    def from_json(cls, path: Path | None) -> "PhishingSettings":
        if not path:
            return cls()
        return cls(**json.loads(path.read_text(encoding="utf-8")))


def evaluate_rules(email: dict, features: EmailFeatures, identity: IdentityAnalysis,
                   settings: PhishingSettings = PhishingSettings()) -> list[RuleMatch]:
    matches: list[RuleMatch] = []
    w = settings.rule_weights
    subject = email.get("subject") or ""
    body = email.get("body") or ""
    text = f"{subject}\n{body}"

    # 1. Sender identity rules
    if identity.impersonates_employee and identity.claimed_employee:
        emp = identity.claimed_employee
        matches.append(RuleMatch(
            "employee_display_name_impersonation", "sender_identity", "identity",
            w["employee_display_name_impersonation"],
            f"Display name matches employee {emp['display_name']} ({emp['role']}), sent from {email.get('sender_email')}.",
            {"claimed_employee": emp["employee_id"], "expected_email": emp["email"], "actual_email": email.get("sender_email")},
        ))
    elif identity.similar_name_external and identity.claimed_employee:
        matches.append(RuleMatch(
            "similar_name_external", "sender_identity", "identity",
            w["similar_name_external"],
            f"External sender name resembles corporate employee {identity.claimed_employee['display_name']}.",
            {"similar_to": identity.claimed_employee["display_name"], "sender_email": email.get("sender_email")},
            is_weak=True,
        ))
    if identity.corporate_identity_mismatch:
        matches.append(RuleMatch(
            "corporate_identity_mismatch", "sender_identity", "identity",
            w["corporate_identity_mismatch"],
            "Sender uses a corporate domain address that does not match the claimed employee directory record.",
            {"sender_email": email.get("sender_email")},
        ))
    if identity.unrecognized_trusted_claim:
        matches.append(RuleMatch(
            "unrecognized_trusted_claim", "sender_identity", "identity",
            w["unrecognized_trusted_claim"],
            f"Sender '{email.get('sender_name')}' claims a trusted internal function from unrecognized external domain '{features.sender_domain}'.",
            {"sender_name": email.get("sender_name"), "sender_domain": features.sender_domain},
        ))
    if identity.domain_lookalike:
        lk = identity.domain_lookalike
        matches.append(RuleMatch(
            "lookalike_domain", "sender_identity", "domain",
            w["lookalike_domain"],
            f"Sender domain '{features.sender_domain}' mimics trusted domain '{lk['target']}' ({lk['type']}).",
            {"sender_domain": features.sender_domain, **lk},
        ))
    if identity.unicode_idn[0]:
        matches.append(RuleMatch(
            "unicode_idn_spoofing", "sender_identity", "domain",
            w["unicode_idn_spoofing"],
            f"Sender domain '{features.sender_domain}' contains internationalized or confusable characters.",
            {"sender_domain": features.sender_domain, "reasons": identity.unicode_idn[1]},
        ))
    rm_type = identity.reply_to_mismatch["type"]
    if rm_type == "cross_domain":
        matches.append(RuleMatch(
            "reply_to_mismatch", "sender_identity", "identity",
            w["reply_to_mismatch"],
            f"Reply-To destination ({features.reply_to_domain}) differs from sender domain ({features.sender_domain}).",
            identity.reply_to_mismatch,
        ))
    elif rm_type == "same_domain_alias":
        matches.append(RuleMatch(
            "reply_to_same_domain_alias", "sender_identity", "identity",
            w["reply_to_same_domain_alias"],
            f"Reply-To routes to another mailbox on the same domain ({features.reply_to_domain}).",
            identity.reply_to_mismatch,
            is_weak=True,
        ))

    # 2. Email content rules
    cred_hits = CREDENTIAL_PATTERN.findall(text)
    if cred_hits:
        has_suspicious_channel = (
            identity.is_external_sender
            or rm_type == "cross_domain"
            or identity.auth_claimed_mismatch
            or bool(features.url_analysis["link_mismatches"])
            or any(u["external_untrusted"] or u["lookalike"] or u["suspicious_reasons"] for u in features.url_analysis["urls"])
        )
        matches.append(RuleMatch(
            "credential_request", "content", "content",
            w["credential_request"],
            "Message asks for credentials, password reset, MFA verification, or sign-in.",
            {"matched_terms": sorted({h.lower() for h in cred_hits})},
            is_weak=not has_suspicious_channel,
        ))
    fin_hits = FINANCIAL_PATTERN.findall(text)
    if fin_hits:
        matches.append(RuleMatch(
            "financial_payment_request", "content", "content",
            w["financial_payment_request"],
            "Message requests payment, wire transfer, disbursement, or payroll/bank detail changes.",
            {"matched_terms": sorted({h.lower() for h in fin_hits})},
            is_weak=not (identity.impersonates_employee or rm_type == "cross_domain" or identity.auth_claimed_mismatch),
        ))
    urg_hits = URGENCY_PATTERN.findall(text)
    if urg_hits:
        matches.append(RuleMatch(
            "suspicious_urgency", "content", "content",
            w["suspicious_urgency"],
            "Message uses urgency, secrecy, or account-lockout pressure.",
            {"matched_terms": sorted({h.lower() for h in urg_hits})},
            is_weak=True,
        ))
    conf_hits = CONFIDENTIAL_ACCESS_PATTERN.findall(text)
    if conf_hits:
        matches.append(RuleMatch(
            "confidential_resource_request", "content", "content",
            w["confidential_resource_request"],
            "Message asks to export, transmit, or share confidential corporate records.",
            {"matched_terms": sorted({h.lower() for h in conf_hits})},
        ))
    if (identity.is_external_sender or rm_type == "cross_domain") and (cred_hits or conf_hits or (fin_hits and identity.impersonates_employee)):
        matches.append(RuleMatch(
            "sender_context_mismatch", "content", "content",
            w["sender_context_mismatch"],
            "Sensitive corporate/financial/credential request originates from or replies to an external domain.",
            {"sender_domain": features.sender_domain, "reply_to_domain": features.reply_to_domain},
        ))

    # 3. Static URL analysis rules
    url_info = features.url_analysis
    if url_info["link_mismatches"]:
        first = url_info["link_mismatches"][0]
        matches.append(RuleMatch(
            "link_text_mismatch", "urls", "url",
            w["link_text_mismatch"],
            f"Displayed link text ({first['displayed_host']}) does not match actual destination ({first['actual_host']}).",
            {"mismatches": url_info["link_mismatches"]},
        ))
    impersonating_urls = [u for u in url_info["urls"] if u["lookalike"]]
    if impersonating_urls:
        matches.append(RuleMatch(
            "url_domain_impersonation", "urls", "url",
            w["url_domain_impersonation"],
            f"Embedded URL points to lookalike domain '{impersonating_urls[0]['host']}' imitating '{impersonating_urls[0]['lookalike']['target']}'.",
            {"urls": impersonating_urls},
        ))
    structural_urls = [u for u in url_info["urls"] if u["suspicious_reasons"] and not u["lookalike"]]
    if structural_urls:
        matches.append(RuleMatch(
            "suspicious_url_structure", "urls", "url",
            w["suspicious_url_structure"],
            f"Embedded URL uses suspicious structure: {', '.join(structural_urls[0]['suspicious_reasons'])}.",
            {"urls": structural_urls},
        ))
    elif any(u["external_untrusted"] for u in url_info["urls"]):
        untrusted = [u["url"] for u in url_info["urls"] if u["external_untrusted"]]
        matches.append(RuleMatch(
            "suspicious_url_domain", "urls", "url",
            w["suspicious_url_domain"],
            "Message links to an unrecognized external domain (static check only).",
            {"urls": untrusted},
            is_weak=True,
        ))

    # 4. Attachment metadata rules
    double_ext = [a for a in features.attachments if a["double_extension"]]
    if double_ext:
        matches.append(RuleMatch(
            "double_extension_attachment", "attachments", "attachment",
            w["double_extension_attachment"],
            f"Attachment '{double_ext[0]['name']}' uses a misleading double file extension.",
            {"attachments": double_ext},
        ))
    unsafe_att = [a for a in features.attachments if a["unsafe_extension"] and not a["double_extension"]]
    if unsafe_att:
        matches.append(RuleMatch(
            "unsafe_attachment_extension", "attachments", "attachment",
            w["unsafe_attachment_extension"],
            f"Attachment '{unsafe_att[0]['name']}' has a potentially unsafe executable or script extension (.{unsafe_att[0]['extension']}).",
            {"attachments": unsafe_att},
        ))
    unexpected_att = [a for a in features.attachments if a["unexpected_type"]]
    if unexpected_att:
        matches.append(RuleMatch(
            "unexpected_attachment_type", "attachments", "attachment",
            w["unexpected_attachment_type"],
            f"Attachment '{unexpected_att[0]['name']}' uses a macro-enabled, HTML, or archive type (.{unexpected_att[0]['extension']}).",
            {"attachments": unexpected_att},
            is_weak=not bool(MACRO_PROMPT_PATTERN.search(text) or urg_hits),
        ))
    if features.attachments and MACRO_PROMPT_PATTERN.search(text) and any(a["unsafe_extension"] or a["unexpected_type"] or a["double_extension"] for a in features.attachments):
        matches.append(RuleMatch(
            "attachment_context_mismatch", "attachments", "attachment",
            w["attachment_context_mismatch"],
            "Email context instructs recipient to run or enable macros/scripts on an attached file.",
            {"attachments": [a["name"] for a in features.attachments]},
        ))

    # 5. Email authentication rules (missing/'none' is treated as unknown, never automatic failure)
    spf, dkim, dmarc = (email.get(k, "none") for k in ("spf_result", "dkim_result", "dmarc_result"))
    if spf in {"fail", "softfail"}:
        matches.append(RuleMatch(
            "spf_failure", "authentication", "authentication",
            w["spf_failure"] if spf == "fail" else w["spf_failure"] * 0.65,
            f"Simulated SPF check returned '{spf}' for sender domain '{features.sender_domain}'.",
            {"spf_result": spf, "verification": "simulated_unverified"},
        ))
    if dkim == "fail":
        matches.append(RuleMatch(
            "dkim_failure", "authentication", "authentication",
            w["dkim_failure"],
            f"Simulated DKIM signature verification returned 'fail'.",
            {"dkim_result": dkim, "verification": "simulated_unverified"},
        ))
    if dmarc == "fail":
        matches.append(RuleMatch(
            "dmarc_failure", "authentication", "authentication",
            w["dmarc_failure"],
            f"Simulated DMARC alignment check returned 'fail'.",
            {"dmarc_result": dmarc, "verification": "simulated_unverified"},
        ))
    if identity.auth_claimed_mismatch:
        matches.append(RuleMatch(
            "auth_inconsistency", "authentication", "authentication",
            w["auth_inconsistency"],
            "Claimed corporate or trusted identity conflicts with simulated authentication failures.",
            {"spf": spf, "dkim": dkim, "dmarc": dmarc},
        ))

    return matches
