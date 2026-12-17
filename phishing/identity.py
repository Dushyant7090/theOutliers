from dataclasses import dataclass

from simulator.config import CORPORATE_DOMAIN, EXTERNAL_DOMAINS
from .features import (
    EmailFeatures, check_domain_lookalike, extract_email_parts,
    has_unicode_or_idn_anomalies, levenshtein, normalize_domain,
)


TRUSTED_ROLE_HINTS = ("security", "helpdesk", "it ", "payroll", "hr ", "human resources", "finance", "treasury", "executive", "sso")


def normalize_name(name: str) -> str:
    return " ".join((name or "").strip().lower().split())


def build_known_senders(messages: list[dict], employees_by_email: dict[str, dict]) -> dict[str, int]:
    """Identify previously observed senders with clean authentication and non-lookalike domains."""
    counts: dict[str, int] = {}
    for msg in messages:
        sender = (msg.get("sender_email") or "").strip().lower()
        _, domain = extract_email_parts(sender)
        if not sender or not domain:
            continue
        if check_domain_lookalike(domain):
            continue
        if msg.get("spf_result") == "pass" and msg.get("dkim_result") != "fail" and msg.get("dmarc_result") != "fail":
            counts[sender] = counts.get(sender, 0) + 1
        elif sender in employees_by_email and msg.get("spf_result") != "fail":
            counts[sender] = counts.get(sender, 0) + 1
    return counts


@dataclass(frozen=True)
class IdentityAnalysis:
    claimed_employee: dict | None
    impersonates_employee: bool
    similar_name_external: bool
    corporate_identity_mismatch: bool
    unrecognized_trusted_claim: bool
    domain_lookalike: dict | None
    unicode_idn: tuple[bool, list[str]]
    reply_to_mismatch: dict
    auth_claimed_mismatch: bool
    known_sender: bool
    is_external_sender: bool
    explanations: tuple[str, ...]
    evidence: dict


def analyze_identity(email: dict, features: EmailFeatures, employees: dict[str, dict],
                     employees_by_email: dict[str, dict],
                     known_senders: dict[str, int] | None = None) -> IdentityAnalysis:
    sender_email = (email.get("sender_email") or "").strip().lower()
    sender_name = (email.get("sender_name") or "").strip()
    norm_name = normalize_name(sender_name)
    s_domain = features.sender_domain
    r_domain = features.reply_to_domain
    r_email = (email.get("reply_to") or "").strip().lower() or sender_email

    by_name = {normalize_name(emp["display_name"]): emp for emp in employees.values()}
    matched_emp = by_name.get(norm_name)
    similar_name_external = False
    if not matched_emp and norm_name:
        for emp_name, emp in by_name.items():
            if levenshtein(norm_name, emp_name) <= 2:
                matched_emp = emp
                similar_name_external = True
                break

    registered_emp = employees_by_email.get(sender_email)
    is_corporate_domain = s_domain == CORPORATE_DOMAIN or s_domain.endswith("." + CORPORATE_DOMAIN)
    is_known_partner = s_domain in EXTERNAL_DOMAINS or any(s_domain.endswith("." + d) for d in EXTERNAL_DOMAINS)
    is_external_sender = bool(s_domain) and not is_corporate_domain

    domain_lookalike = check_domain_lookalike(s_domain)
    unicode_idn = has_unicode_or_idn_anomalies(s_domain)

    impersonates_employee = False
    corporate_identity_mismatch = False
    if matched_emp and sender_email != matched_emp["email"].lower():
        if is_corporate_domain or domain_lookalike or not is_known_partner:
            impersonates_employee = True
        else:
            # External partner sharing a name: record as weak similarity indicator, not direct impersonation.
            similar_name_external = True

    if is_corporate_domain and not registered_emp:
        # Functional corporate addresses (e.g. it-ops@fto.example) can exist, so check if claiming a person's name.
        if matched_emp:
            corporate_identity_mismatch = True

    claims_trusted_role = any(hint in norm_name for hint in TRUSTED_ROLE_HINTS)
    unrecognized_trusted_claim = claims_trusted_role and is_external_sender and not is_known_partner

    reply_mismatch_type = "none"
    if r_email and sender_email and r_email != sender_email:
        if r_domain == s_domain:
            reply_mismatch_type = "same_domain_alias"
        elif r_domain == CORPORATE_DOMAIN and is_corporate_domain:
            reply_mismatch_type = "same_org"
        else:
            reply_mismatch_type = "cross_domain"

    spf, dkim, dmarc = (email.get(k, "none") for k in ("spf_result", "dkim_result", "dmarc_result"))
    has_auth_fail = any(val in {"fail", "softfail"} for val in (spf, dkim, dmarc))
    auth_claimed_mismatch = (is_corporate_domain or bool(registered_emp) or claims_trusted_role) and has_auth_fail

    known_sender = bool(known_senders and known_senders.get(sender_email, 0) > 1)

    explanations = []
    if impersonates_employee and matched_emp:
        explanations.append(
            f"Display name '{sender_name}' matches corporate employee {matched_emp['display_name']} "
            f"({matched_emp['role']}), but the sender address ({sender_email}) does not match {matched_emp['email']}."
        )
    if corporate_identity_mismatch:
        explanations.append(f"Claims corporate identity on {s_domain} that does not match registered employee email.")
    if unrecognized_trusted_claim:
        explanations.append(f"Sender claims an internal/trusted role ('{sender_name}') from unverified external domain '{s_domain}'.")
    if domain_lookalike:
        explanations.append(
            f"Sender domain '{s_domain}' is visually similar to trusted domain '{domain_lookalike['target']}' "
            f"({', '.join(domain_lookalike['reasons'])})."
        )
    elif unicode_idn[0]:
        explanations.append(f"Sender domain '{s_domain}' uses non-ASCII or Punycode characters ({', '.join(unicode_idn[1])}).")
    if reply_mismatch_type == "cross_domain":
        explanations.append(f"Reply-To address ({r_email}) routes replies to a different domain ('{r_domain}') than From ('{s_domain}').")
    if auth_claimed_mismatch:
        explanations.append(
            f"Claimed corporate/trusted sender failed simulated authentication (SPF={spf}, DKIM={dkim}, DMARC={dmarc})."
        )

    evidence = {
        "sender_name": sender_name,
        "sender_email": sender_email,
        "sender_domain": s_domain,
        "reply_to": r_email,
        "reply_to_domain": r_domain,
        "reply_mismatch_type": reply_mismatch_type,
        "matched_employee": {
            "employee_id": matched_emp["employee_id"],
            "display_name": matched_emp["display_name"],
            "email": matched_emp["email"],
            "department": matched_emp["department"],
            "role": matched_emp["role"],
        } if matched_emp else None,
        "registered_employee": bool(registered_emp),
        "known_sender": known_sender,
        "is_external_sender": is_external_sender,
        "is_known_partner": is_known_partner,
        "domain_lookalike": domain_lookalike,
        "unicode_idn": {"detected": unicode_idn[0], "reasons": unicode_idn[1]},
        "authentication": {
            "spf": spf, "dkim": dkim, "dmarc": dmarc,
            "verification_status": email.get("auth_source", "simulated_telemetry"),
            "disclaimer": "Authentication results reflect simulated or unverified message telemetry, not independent live DNS verification.",
        },
    }

    return IdentityAnalysis(
        claimed_employee=matched_emp,
        impersonates_employee=impersonates_employee,
        similar_name_external=similar_name_external,
        corporate_identity_mismatch=corporate_identity_mismatch,
        unrecognized_trusted_claim=unrecognized_trusted_claim,
        domain_lookalike=domain_lookalike,
        unicode_idn=unicode_idn,
        reply_to_mismatch={"type": reply_mismatch_type, "sender_domain": s_domain, "reply_domain": r_domain, "reply_to": r_email},
        auth_claimed_mismatch=auth_claimed_mismatch,
        known_sender=known_sender,
        is_external_sender=is_external_sender,
        explanations=tuple(explanations),
        evidence=evidence,
    )
