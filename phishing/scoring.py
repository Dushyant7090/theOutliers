from collections import defaultdict

from .features import EmailFeatures
from .identity import IdentityAnalysis
from .rules import PhishingSettings, RuleMatch


THREAT_LABELS = {
    "executive_impersonation": "Executive impersonation",
    "trusted_domain_impersonation": "Trusted-domain impersonation",
    "credential_phishing": "Credential phishing",
    "suspicious_attachment": "Suspicious attachment",
    "reply_to_mismatch": "Suspicious Reply-To mismatch",
    "auth_spoofing": "Authentication spoofing",
    "benign": "No threat detected",
}

RECOMMENDED_ACTIONS = {
    "executive_impersonation": [
        "Verify the request directly with the claimed executive over an out-of-band phone or internal chat channel.",
        "Do not initiate wire transfers or vendor payment updates based solely on email instructions.",
        "Block or quarantine the lookalike sender domain at the mail gateway.",
    ],
    "trusted_domain_impersonation": [
        "Compare the sender and embedded URL domain character-by-character against authorized corporate domains.",
        "Check proxy or DNS logs for any employee access to the lookalike domain.",
        "Reset credentials if any employee clicked the link and submitted information.",
    ],
    "credential_phishing": [
        "Do not visit the embedded login URLs; verify whether the target employee clicked any links.",
        "Inspect authentication logs for unusual remote or unmanaged-device sign-ins shortly after receipt.",
        "Trigger a forced password and MFA session reset if an interaction occurred.",
    ],
    "suspicious_attachment": [
        "Quarantine the email and prevent opening or executing the attachment.",
        "Check endpoint or email-interaction logs to confirm whether the file was opened.",
        "Submit attachment metadata and hash to security operations for offline sandbox triage.",
    ],
    "reply_to_mismatch": [
        "Confirm the authentic contact address of the sender before replying.",
        "Review whether financial, payroll, or confidential data was requested via the mismatched Reply-To address.",
    ],
    "auth_spoofing": [
        "Treat the sender identity as spoofed because simulated SPF/DKIM/DMARC checks failed.",
        "Check gateway DMARC enforcement policies for the corporate domain.",
        "Inspect recipient activity for any interaction or follow-on data transfers.",
    ],
    "benign": [
        "No phishing action required; retain standard monitoring.",
    ],
}


def infer_threat_category(matches: list[RuleMatch], identity: IdentityAnalysis, features: EmailFeatures) -> str:
    ids = {m.rule_id for m in matches}
    if not ids:
        return "benign"
    if {"double_extension_attachment", "unsafe_attachment_extension"} & ids or (
        "unexpected_attachment_type" in ids and "attachment_context_mismatch" in ids
    ):
        return "suspicious_attachment"
    if "employee_display_name_impersonation" in ids or "corporate_identity_mismatch" in ids:
        if identity.auth_claimed_mismatch and {"spf_failure", "dkim_failure", "dmarc_failure"} & ids:
            return "auth_spoofing"
        return "executive_impersonation"
    if "auth_inconsistency" in ids or ({"spf_failure", "dkim_failure", "dmarc_failure"} & ids and len({"spf_failure", "dkim_failure", "dmarc_failure"} & ids) >= 2):
        return "auth_spoofing"
    if "link_text_mismatch" in ids or ("credential_request" in ids and (
        {"url_domain_impersonation", "suspicious_url_structure", "suspicious_url_domain"} & ids or features.url_analysis["urls"]
    )):
        return "credential_phishing"
    if {"lookalike_domain", "unicode_idn_spoofing", "url_domain_impersonation"} & ids:
        return "trusted_domain_impersonation"
    if "reply_to_mismatch" in ids:
        return "reply_to_mismatch"
    if "credential_request" in ids:
        return "credential_phishing"
    if "unexpected_attachment_type" in ids:
        return "suspicious_attachment"
    return "trusted_domain_impersonation" if "unrecognized_trusted_claim" in ids else "benign"


def score_email(email: dict, features: EmailFeatures, identity: IdentityAnalysis,
                matches: list[RuleMatch], nlp_score: float,
                settings: PhishingSettings = PhishingSettings()) -> dict:
    # Aggregate by signal family with diminishing returns so closely related rules don't double-count.
    by_family: dict[str, list[RuleMatch]] = defaultdict(list)
    for match in matches:
        by_family[match.family].append(match)

    family_contributions = {}
    rule_total = 0.0
    for family, group in by_family.items():
        ordered = sorted((m.severity_contribution for m in group), reverse=True)
        raw_fam = ordered[0] + settings.family_decay * sum(ordered[1:])
        capped = min(settings.family_caps.get(family, 40.0), raw_fam)
        family_contributions[family] = round(capped, 2)
        rule_total += capped

    nlp_points = settings.nlp_weight * max(0.0, min(1.0, float(nlp_score)))
    # If sender is an established known partner with clean auth and zero strong rule hits, dampen NLP alone.
    strong_matches = [m for m in matches if not m.is_weak]
    if identity.known_sender and not strong_matches:
        nlp_points *= 0.45

    raw_total = rule_total + nlp_points
    risk_score = min(100, round(raw_total))

    # Guard against flagging an email based on a single weak indicator.
    single_weak_only = len(matches) <= 1 and not strong_matches
    is_suspicious = risk_score >= settings.suspicious_threshold and (bool(strong_matches) or (len(matches) >= 2 and nlp_score >= 0.65))
    if single_weak_only and risk_score >= settings.suspicious_threshold:
        is_suspicious = False
        risk_score = min(risk_score, settings.suspicious_threshold - 5)

    severity = ("Low", "Medium", "High", "Critical")[
        sum(risk_score >= limit for limit in settings.severity_thresholds)
    ]
    threat = infer_threat_category(matches, identity, features) if is_suspicious else "benign"

    explanations = list(dict.fromkeys([
        *identity.explanations,
        *[m.explanation for m in matches if not m.is_weak],
    ]))
    if not explanations and matches:
        explanations = [m.explanation for m in matches]
    if nlp_score >= 0.65:
        explanations.append(f"NLP text classifier flagged subject/body phrasing as suspicious ({round(nlp_score * 100)}% model confidence).")

    indicators = []
    for m in matches:
        if not m.is_weak:
            indicators.append(m.rule_id.replace("_", " "))
    if nlp_score >= 0.65:
        indicators.append("suspicious text phrasing")

    return {
        "message_id": email["message_id"],
        "timestamp": email["timestamp"],
        "direction": email.get("direction", "inbound"),
        "employee_id": email.get("employee_id", ""),
        "sender": {
            "name": email.get("sender_name", ""),
            "email": email.get("sender_email", ""),
            "reply_to": email.get("reply_to", ""),
        },
        "recipient": email.get("recipient_email", ""),
        "subject": email.get("subject", ""),
        "body": email.get("body", ""),
        "suspected_threat_category": threat,
        "threat_label": THREAT_LABELS[threat],
        "is_suspicious": is_suspicious,
        "risk_score": risk_score,
        "severity": severity,
        "nlp_score": round(float(nlp_score), 4),
        "triggered_rules": [
            {
                "rule_id": m.rule_id,
                "category": m.category,
                "family": m.family,
                "severity_contribution": round(m.severity_contribution, 2),
                "explanation": m.explanation,
                "evidence": m.evidence,
                "weak_indicator": m.is_weak,
            }
            for m in sorted(matches, key=lambda item: -item.severity_contribution)
        ],
        "detection_explanations": explanations,
        "suspicious_indicators": list(dict.fromkeys(indicators)),
        "supporting_evidence": {
            **identity.evidence,
            "urls": features.url_analysis["urls"],
            "link_mismatches": features.url_analysis["link_mismatches"],
            "attachments": features.attachments,
        },
        "recommended_actions": RECOMMENDED_ACTIONS[threat],
        "score_breakdown": {
            "family_contributions": family_contributions,
            "rule_subtotal": round(rule_total, 2),
            "nlp_contribution": round(nlp_points, 2),
            "before_cap": round(raw_total, 2),
            "note": "Risk score reflects investigation priority (0-100), not a confirmed probability that the email is malicious.",
        },
    }
