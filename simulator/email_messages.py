import argparse
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from faker import Faker
from numpy.random import SeedSequence, default_rng
import pandas as pd

from .config import CORPORATE_DOMAIN, EXTERNAL_DOMAINS, OFFICE_TZ
from .employees import opaque_id
from .normal_activity import local_at, timestamp
from .validation import check, read_csv, valid_id


PHISHING_SCENARIOS = (
    "executive_impersonation",
    "trusted_domain_impersonation",
    "credential_phishing",
    "suspicious_attachment",
    "reply_to_mismatch",
    "auth_spoofing",
)

EMAIL_SCHEMAS = {
    "email_messages": (
        "message_id", "timestamp", "sender_name", "sender_email", "recipient_email",
        "employee_id", "direction", "reply_to", "subject", "body", "urls",
        "attachment_names", "attachment_types", "attachment_sizes",
        "spf_result", "dkim_result", "dmarc_result",
    ),
    "email_interactions": (
        "interaction_id", "message_id", "timestamp", "employee_id",
        "session_id", "device_id", "action", "target_url", "attachment_name", "outcome",
    ),
    "email_ground_truth": (
        "email_incident_id", "message_id", "scenario_type", "is_phishing",
        "employee_id", "linked_leak_incident_id", "linked_session_id", "template_family",
    ),
}

AUTH_RESULTS = ("pass", "fail", "softfail", "neutral", "none")
DIRECTIONS = ("internal", "inbound", "outbound")
INTERACTION_ACTIONS = ("link_click", "attachment_open")

LOOKALIKE_DOMAINS = (
    "ft0.example", "fto-corp.example", "fto-support.example", "fto-portal.example",
    "fto.examp1e", "summ1t.example", "meridiаn.example", "ftо.example",
    "xn--ft-9ja.example", "harb0r-mail.example", "verify-fto.example",
)
UNTRUSTED_REPLY_DOMAINS = (
    "quickbox.example", "mail-secure.example", "inbox-desk.example", "relay-direct.example",
)

# Disjoint phrasing banks prevent verbatim template leakage between training and evaluation.
NORMAL_TEMPLATES = {
    "train": {
        "internal": [
            ("Sprint {n} backlog triage", "Hi {first},\n\nCan you review the updated backlog tickets for {dept} before tomorrow's standup? Details are on the portal."),
            ("Updated {dept} onboarding checklist", "Hello {first},\n\nWe refreshed the Q{q} onboarding guide in the shared workspace. Let me know if anything looks out of date."),
            ("Notes from {topic} sync", "Hi {first},\n\nAttaching the summary notes and action items from our {topic} discussion earlier today."),
            ("Calendar invite: {topic} review", "Hi {first},\n\nYou are invited to the {dept} {topic} review session scheduled for this week. Agenda is attached."),
        ],
        "business": [
            ("Re: {partner} Q{q} deliverable schedule", "Hello {first},\n\nSharing our updated timeline for the {partner} milestone. Please confirm the review window works for your team."),
            ("Monthly invoice #{inv} from {partner}", "Dear {first},\n\nAttached is invoice #{inv} for services rendered this cycle. You can also view it on our client portal."),
            ("Proposal feedback for {topic}", "Hi {first},\n\nThank you for sending the draft. Our team added comments in the attached document for your review."),
        ],
        "hr_it": [
            ("HR Announcement: Q{q} wellness & leave schedule", "All staff,\n\nPlease review the upcoming holiday calendar and submit planned PTO requests via the HR portal."),
            ("IT Notice: scheduled maintenance window", "Team,\n\nRoutine infrastructure patching runs Sunday 02:00-04:00 IST. No action is needed unless VPN prompts reconnect."),
            ("Security hygiene reminder: password rotation", "Hi {first},\n\nAs part of quarterly policy, update your staging credentials directly inside the official SSO portal when prompted."),
        ],
        "hard_negative": [
            ("Urgent: sign-off needed on {partner} PO #{inv}", "Hi {first},\n\nFinance needs final approval on purchase order #{inv} before 17:30 IST to close the month. Please confirm in the ERP tool."),
            ("Action required before EOD: {dept} audit packet", "Hello {first},\n\nCompliance requested our {dept} summary sheet by end of day. Please verify the attached schedule."),
            ("Billing desk update for invoice #{inv}", "Hello {first},\n\nOur automated billing system sent invoice #{inv}. Reply to our partner billing desk if you need an updated PO reference."),
        ],
    },
    "eval": {
        "internal": [
            ("Design review wrap-up ({topic})", "Hey {first},\n\nThanks for joining the {topic} walkthrough. I uploaded the revised deck and next steps for {dept}."),
            ("Weekly status digest · {dept}", "Hi {first},\n\nHere is our weekly checkpoint summary across active deliverables and open blockers."),
            ("Resource allocation for Q{q} roadmap", "Hello {first},\n\nCould you double-check the staffing sheet for {dept} before Friday's planning call?"),
            ("Meeting invitation: {topic} kickoff", "Hi {first},\n\nAdding you to the {topic} kickoff call. See the attached calendar file for dial-in details."),
        ],
        "business": [
            ("{partner} statement & reconciliation #{inv}", "Hi {first},\n\nPlease find statement #{inv} attached for your records. Reach out to your account representative with questions."),
            ("Follow-up on {partner} statement of work", "Hello {first},\n\nOur legal team finalized the minor redlines on the {partner} agreement. Attached for your review."),
            ("Quarterly usage summary from {partner}", "Hi {first},\n\nYour Q{q} usage summary is ready in the partner dashboard. Let us know if you would like a walkthrough."),
        ],
        "hr_it": [
            ("People Ops update: Q{q} benefit enrollment", "Hello everyone,\n\nOpen enrollment adjustments close next Friday. Review your selections on the internal HR hub."),
            ("IT Advisory: SSO certificate renewal complete", "Hi {first},\n\nWe completed the planned SSO certificate rollover. Bookmark the official portal URL if you clear browser cache."),
            ("Mandatory compliance module due Q{q}", "Hello {first},\n\nPlease complete your annual data-handling refresher inside the corporate learning portal before month-end."),
            ("Urgent password rotation reminder before EOD", "Hi {first},\n\nYour quarterly SSO password expires tonight. Sign in on the official corporate portal to complete your update."),
        ],
        "hard_negative": [
            ("Time-sensitive: approve vendor wire batch #{inv}", "Hi {first},\n\nTreasury close is at 18:00 IST today. Please confirm wire batch #{inv} inside the approved finance portal."),
            ("Immediate review: {partner} contract addendum", "Hello {first},\n\nLegal needs quick confirmation on the attached {partner} addendum ahead of tomorrow's board packet."),
            ("Automated receipt & invoice #{inv} notice", "Hello {first},\n\nYour payment receipt for #{inv} is attached. Replies route to our accounts-receivable alias for tracking."),
        ],
    },
}

PHISHING_TEMPLATES = {
    "train": {
        "executive_impersonation": [
            ("Confidential wire request - urgent", "Hi {first},\n\nI am tied up in an offsite board meeting and cannot take calls. Please process an urgent vendor settlement of $18,500 today and reply here once initiated so I can confirm."),
            ("Quick favor before market close", "Hello {first},\n\nNeed you to handle an unscheduled executive vendor payment right now before 4 PM. Keep this confidential until the announcement goes live."),
        ],
        "trusted_domain_impersonation": [
            ("Action required: verify corporate portal access", "Hello {first},\n\nOur corporate security gateway flagged an expiring session certificate. Confirm your account via [https://sso.{corp}/verify]({url}) within 2 hours to avoid lockout."),
            ("Partner document shared via {partner} portal", "Hi {first},\n\nA confidential contract update was posted for your department. Review it immediately at [https://docs.{partner}/view]({url})."),
        ],
        "credential_phishing": [
            ("Mailbox storage quota exceeded - re-authenticate", "Attention {first},\n\nYour corporate mailbox reached 99% capacity and incoming messages are queued. Sign in with your username and password at [https://mail.{corp}/login]({url}) to restore delivery."),
            ("MFA token resync required today", "Hi {first},\n\nYour single sign-on MFA token expires tonight. Enter your corporate password and recovery code at [https://sso.{corp}/mfa]({url}) to prevent suspension."),
        ],
        "suspicious_attachment": [
            ("Revised salary & bonus breakdown attached", "Hi {first},\n\nPlease open the attached confidential compensation schedule ({att}) immediately to verify your Q{q} adjustment before payroll locks."),
            ("Overdue vendor remittance notice #{inv}", "Hello {first},\n\nReview the attached remittance package ({att}) and enable macros/scripts if prompted to display the signed ledger."),
        ],
        "reply_to_mismatch": [
            ("Urgent payroll bank detail verification", "Hi {first},\n\nHR is updating direct deposit routing for Q{q}. Reply directly to this message with your updated account verification or employee credentials."),
            ("Confidential client list export request", "Hello {first},\n\nSend the current customer pricing export back via reply-all/reply so our external audit contact can reconcile before 5 PM."),
        ],
        "auth_spoofing": [
            ("Immediate IT credential audit required", "Hi {first},\n\nInternal IT Audit requires immediate confirmation of your corporate VPN password and token serial. Submit via {url} within 60 minutes."),
            ("Urgent finance ledger transfer approval", "Hello {first},\n\nPlease release the confidential ledger export to our external tax auditor today and confirm back immediately."),
        ],
    },
    "eval": {
        "executive_impersonation": [
            ("Discreet executive disbursement needed today", "Hello {first},\n\nI am traveling without phone access. Arrange an immediate external wire of $24,200 for our acquisition counsel within the hour and message me back here."),
            ("Priority task from leadership - confidential", "Hi {first},\n\nDo not mention this on Slack yet. Prepare and transmit the restricted partner dossier and confirm payment release before EOD."),
        ],
        "trusted_domain_impersonation": [
            ("Security alert: validate corporate identity", "Hi {first},\n\nUnusual access was detected on your workspace profile. Authenticate through [https://portal.{corp}/security]({url}) immediately to keep your session active."),
            ("Shared {partner} compliance agreement ready", "Hello {first},\n\nYour signature is pending on the {partner} portal. Open [https://portal.{partner}/sign]({url}) to approve."),
        ],
        "credential_phishing": [
            ("Password expiration notice - immediate reset", "Hello {first},\n\nYour corporate directory password expires in 3 hours. Log in at [https://id.{corp}/reset]({url}) with your current credentials to retain access."),
            ("SSO verification required for remote access", "Hi {first},\n\nRemote VPN access requires urgent credential re-verification. Sign in using [https://vpn.{corp}/auth]({url}) now."),
        ],
        "suspicious_attachment": [
            ("Updated VPN security certificate installer", "Team,\n\nRun the attached VPN security package ({att}) before tomorrow morning or your corporate remote login will be blocked."),
            ("Q{q} tax withholding notice - open attachment", "Hi {first},\n\nOpen the attached tax adjustment file ({att}) right away to review changes to your payroll withholding."),
            ("Quarterly document package #{inv}", "Hi {first},\n\nPlease find the document ({att}) for your records."),
        ],
        "reply_to_mismatch": [
            ("Immediate wire instruction change", "Hello {first},\n\nOur treasury remittance bank changed today. Reply directly to this notice to receive the updated routing destination and confirm transfer."),
            ("Action needed: confirm HR personnel record", "Hi {first},\n\nReply immediately with your employee login ID and emergency verification details so Benefits Admin can finalize your file."),
        ],
        "auth_spoofing": [
            ("Emergency server access credential check", "Hi {first},\n\nSecurity Operations is resetting emergency keys. Provide your current login password via {url} immediately to avoid downtime."),
            ("Executive directive: export confidential files", "Hello {first},\n\nExport the confidential department files today and confirm via reply once transferred externally."),
        ],
    },
}

SUSPICIOUS_ATTACHMENTS = {
    "train": [
        ("Bonus_Schedule_2025.pdf.exe", "exe", 428_512),
        ("VPN_Cert_Patch.scr", "scr", 312_040),
        ("Remittance_Advice_419.xlsm", "xlsm", 198_400),
        ("Tax_Notice_Preview.html", "html", 48_120),
    ],
    "eval": [
        ("Payroll_Adjustment_Q1.docx.js", "js", 94_208),
        ("VPN_Installer_Update.hta", "hta", 163_840),
        ("Withholding_Form_2025.pdf.bat", "bat", 81_920),
        ("Secure_Invoice_Viewer.iso", "iso", 655_360),
    ],
}

BENIGN_ATTACHMENTS = (
    ("Q1_Notes.pdf", "pdf", 142_300),
    ("Meeting_Agenda.ics", "ics", 4_120),
    ("Project_Summary.docx", "docx", 89_600),
    ("Monthly_Reconciliation.xlsx", "xlsx", 215_040),
    ("Invoice_Statement.pdf", "pdf", 184_320),
    ("Change_Log.txt", "txt", 12_800),
)


@dataclass(frozen=True)
class EmailSimConfig:
    total_emails: int = 5000
    phishing_per_scenario: int = 20
    seed: int = 1042
    split: str = "eval"
    start_date: date = date(2025, 1, 6)
    days: int = 30

    def __post_init__(self):
        if self.total_emails < 50:
            raise ValueError("total_emails must be at least 50.")
        if self.phishing_per_scenario < 1:
            raise ValueError("phishing_per_scenario must be at least 1.")
        if self.phishing_per_scenario * len(PHISHING_SCENARIOS) >= self.total_emails:
            raise ValueError("Total emails must exceed simulated phishing emails.")
        if self.split not in {"train", "eval"}:
            raise ValueError("split must be 'train' or 'eval'.")
        if self.days < 1:
            raise ValueError("days must be at least 1.")


def email_csv_path(root: Path, table: str) -> Path:
    folder = "evaluation" if table == "email_ground_truth" else "raw"
    return root / folder / f"{table}.csv"


def _row(message_id, when, sender_name, sender_email, recipient_email, employee_id,
         direction, reply_to, subject, body, urls, attachments, spf, dkim, dmarc):
    names = [item[0] for item in attachments]
    types = [item[1] for item in attachments]
    sizes = [int(item[2]) for item in attachments]
    return {
        "message_id": message_id,
        "timestamp": timestamp(when),
        "sender_name": sender_name,
        "sender_email": sender_email,
        "recipient_email": recipient_email,
        "employee_id": employee_id,
        "direction": direction,
        "reply_to": reply_to,
        "subject": subject,
        "body": body,
        "urls": json.dumps(urls),
        "attachment_names": json.dumps(names),
        "attachment_types": json.dumps(types),
        "attachment_sizes": json.dumps(sizes),
        "spf_result": spf,
        "dkim_result": dkim,
        "dmarc_result": dmarc,
    }


def _external_contacts(employees: list[dict], rng, faker: Faker):
    contacts = []
    for index in range(18):
        domain = EXTERNAL_DOMAINS[index % len(EXTERNAL_DOMAINS)]
        name = faker.name()
        # Include two contacts sharing an employee's name to test single-signal false positives.
        if index < 2 and employees:
            name = employees[index % len(employees)]["display_name"]
        local = name.lower().replace(" ", ".").replace("'", "")
        contacts.append((name, f"{local}@{domain}", domain))
    return contacts


def _build_normal_email(employees, contacts, config: EmailSimConfig, rng, faker: Faker, id_rng):
    emp = employees[int(rng.integers(0, len(employees)))]
    first = emp["display_name"].split()[0]
    day = config.start_date + timedelta(days=int(rng.integers(0, config.days)))
    when = local_at(day, time(int(rng.integers(7, 21)), int(rng.integers(0, 60)), int(rng.integers(0, 60))))
    bank = NORMAL_TEMPLATES[config.split]
    topics = ("Q1 roadmap", "data retention", "API reliability", "vendor onboarding", "budget review")
    topic = str(rng.choice(topics))
    partner = str(rng.choice(EXTERNAL_DOMAINS)).split(".")[0].title()
    inv = int(rng.integers(1000, 9999))
    q = int(rng.integers(1, 5))
    n = int(rng.integers(10, 48))

    roll = rng.random()
    urls = []
    attachments = []
    spf, dkim, dmarc = "pass", "pass", "pass"
    if roll < 0.52:
        # Internal employee-to-employee mail
        peer = employees[int(rng.integers(0, len(employees)))]
        if len(employees) > 1 and peer["employee_id"] == emp["employee_id"]:
            peer = employees[(employees.index(emp) + 1) % len(employees)]
        direction = "internal"
        sender_name, sender_email = peer["display_name"], peer["email"]
        recipient_email = emp["email"]
        reply_to = sender_email
        if rng.random() < 0.28:
            subj_t, body_t = bank["hr_it"][int(rng.integers(0, len(bank["hr_it"])))]
            sender_name = "IT Operations" if "IT" in subj_t else "People Operations"
            sender_email = f"{'it-ops' if 'IT' in subj_t else 'hr-team'}@{CORPORATE_DOMAIN}"
            reply_to = sender_email
            if rng.random() < 0.45:
                urls = [f"https://sso.{CORPORATE_DOMAIN}/portal"]
        else:
            subj_t, body_t = bank["internal"][int(rng.integers(0, len(bank["internal"])))]
            if rng.random() < 0.25:
                urls = [f"https://intranet.{CORPORATE_DOMAIN}/docs/{inv}"]
            if rng.random() < 0.22:
                attachments = [BENIGN_ATTACHMENTS[int(rng.integers(0, len(BENIGN_ATTACHMENTS)))]]
    elif roll < 0.90:
        # External business mail (inbound or outbound)
        contact_name, contact_email, contact_domain = contacts[int(rng.integers(0, len(contacts)))]
        if rng.random() < 0.72:
            direction = "inbound"
            sender_name, sender_email = contact_name, contact_email
            recipient_email = emp["email"]
            reply_to = sender_email
            # Some legitimate partner systems lack DKIM/DMARC ("none" -> unknown).
            if rng.random() < 0.14:
                dkim, dmarc = "none", "none"
            elif rng.random() < 0.06:
                spf, dkim, dmarc = "none", "none", "none"
        else:
            direction = "outbound"
            sender_name, sender_email = emp["display_name"], emp["email"]
            recipient_email = contact_email
            reply_to = sender_email
        subj_t, body_t = bank["business"][int(rng.integers(0, len(bank["business"])))]
        partner = contact_domain.split(".")[0].title()
        if rng.random() < 0.35:
            urls = [f"https://portal.{contact_domain}/records/{inv}"]
        if rng.random() < 0.30:
            attachments = [BENIGN_ATTACHMENTS[int(rng.integers(0, len(BENIGN_ATTACHMENTS)))]]
    else:
        # Legitimate hard negatives (urgency, external financial requests, valid reply-to differences)
        subj_t, body_t = bank["hard_negative"][int(rng.integers(0, len(bank["hard_negative"])))]
        if rng.random() < 0.50:
            direction = "internal"
            leads = [row for row in employees if row["clearance_level"] == "confidential"] or employees
            lead = leads[int(rng.integers(0, len(leads)))]
            sender_name, sender_email = lead["display_name"], lead["email"]
            recipient_email = emp["email"]
            reply_to = f"{lead['department'].lower()}-desk@{CORPORATE_DOMAIN}" if rng.random() < 0.4 else sender_email
            urls = [f"https://erp.{CORPORATE_DOMAIN}/approvals/{inv}"]
        else:
            direction = "inbound"
            contact_name, contact_email, contact_domain = contacts[int(rng.integers(0, len(contacts)))]
            sender_name, sender_email = f"{contact_domain.split('.')[0].title()} Billing", f"billing@{contact_domain}"
            recipient_email = emp["email"]
            # Same partner domain reply-to difference (legitimate shared mailbox)
            reply_to = f"accounts-receivable@{contact_domain}"
            partner = contact_domain.split(".")[0].title()
            attachments = [BENIGN_ATTACHMENTS[4]]

    subject = subj_t.format(first=first, dept=emp["department"], topic=topic, partner=partner, inv=inv, q=q, n=n)
    body = body_t.format(first=first, dept=emp["department"], topic=topic, partner=partner, inv=inv, q=q, n=n)
    return _row(
        opaque_id(id_rng), when, sender_name, sender_email, recipient_email, emp["employee_id"],
        direction, reply_to, subject, body, urls, attachments, spf, dkim, dmarc,
    )


def _build_phishing_email(scenario, target, leads, config: EmailSimConfig, rng, faker: Faker, id_rng, *,
                          when_override: datetime | None = None):
    first = target["display_name"].split()[0]
    day = config.start_date + timedelta(days=int(rng.integers(0, config.days)))
    when = when_override or local_at(day, time(int(rng.integers(8, 20)), int(rng.integers(0, 60)), int(rng.integers(0, 60))))
    templates = PHISHING_TEMPLATES[config.split][scenario]
    subj_t, body_t = templates[int(rng.integers(0, len(templates)))]
    partner = str(rng.choice(EXTERNAL_DOMAINS)).split(".")[0]
    inv = int(rng.integers(100, 999))
    q = int(rng.integers(1, 5))
    lead = leads[int(rng.integers(0, len(leads)))] if leads else target
    urls = []
    attachments = []
    spf, dkim, dmarc = "pass", "pass", "pass"
    att_name = ""

    if scenario == "executive_impersonation":
        lookalike = str(rng.choice(["fto-corp.example", "fto-exec.example", "exec-mail.example", "fto-portal.example"]))
        sender_name = lead["display_name"]
        local = lead["display_name"].lower().replace(" ", ".").replace("'", "")
        sender_email = f"{local}@{lookalike}"
        reply_to = sender_email if rng.random() < 0.6 else f"{local}@quickbox.example"
        spf, dkim, dmarc = ("none", "none", "none") if rng.random() < 0.5 else ("pass", "none", "none")
    elif scenario == "trusted_domain_impersonation":
        spoof = str(rng.choice(LOOKALIKE_DOMAINS))
        sender_name = "Workspace Security" if "ft" in spoof or "xn--" in spoof else f"{partner.title()} Document Hub"
        sender_email = f"security@{spoof}" if "ft" in spoof or "xn--" in spoof else f"notify@{spoof}"
        reply_to = sender_email
        url = f"https://auth.{spoof}/session?next=verify&ref={inv}"
        urls = [url]
        spf, dkim, dmarc = ("pass", "none", "none") if rng.random() < 0.6 else ("fail", "none", "fail")
    elif scenario == "credential_phishing":
        bad_domain = str(rng.choice(["verify-fto.example", "ft0.example", "sso-login-auth.example", "mail-secure.example"]))
        sender_name = "IT Helpdesk" if rng.random() < 0.5 else "SSO Access Control"
        sender_email = f"support@{bad_domain}"
        reply_to = sender_email
        url = f"https://sso.{CORPORATE_DOMAIN}.{bad_domain}/auth/login?redirect=token&id={inv}"
        urls = [url]
        spf, dkim, dmarc = ("softfail", "none", "fail") if rng.random() < 0.5 else ("pass", "none", "none")
    elif scenario == "suspicious_attachment":
        bad_domain = str(rng.choice(["payroll-desk.example", "harb0r-mail.example", "quickbox.example"]))
        sender_name = "Payroll Services" if rng.random() < 0.5 else f"{partner.title()} Billing"
        sender_email = f"dispatch@{bad_domain}"
        reply_to = sender_email
        att = SUSPICIOUS_ATTACHMENTS[config.split][int(rng.integers(0, len(SUSPICIOUS_ATTACHMENTS[config.split])))]
        att_name = att[0]
        attachments = [att]
        spf, dkim, dmarc = "none", "none", "none"
    elif scenario == "reply_to_mismatch":
        sender_name = f"{lead['department']} Notifications"
        sender_email = f"notice@{CORPORATE_DOMAIN}" if rng.random() < 0.5 else lead["email"]
        untrusted = str(rng.choice(UNTRUSTED_REPLY_DOMAINS))
        reply_to = f"finance-verify@{untrusted}"
        spf, dkim, dmarc = ("fail", "fail", "fail") if sender_email.endswith(f"@{CORPORATE_DOMAIN}") else ("pass", "none", "none")
    else:  # auth_spoofing
        sender_name = lead["display_name"] if rng.random() < 0.6 else "IT Security Operations"
        sender_email = lead["email"] if rng.random() < 0.6 else f"secops@{CORPORATE_DOMAIN}"
        reply_to = sender_email if rng.random() < 0.5 else f"audit-intake@{UNTRUSTED_REPLY_DOMAINS[0]}"
        spf, dkim, dmarc = "fail", "fail", "fail"
        urls = [f"https://198.51.100.{int(rng.integers(10, 240))}/audit?u={target['employee_id']}"]

    url_value = urls[0] if urls else ""
    subject = subj_t.format(first=first, partner=partner.title(), inv=inv, q=q, corp=CORPORATE_DOMAIN, url=url_value, att=att_name)
    body = body_t.format(first=first, partner=partner.title(), inv=inv, q=q, corp=CORPORATE_DOMAIN, url=url_value, att=att_name)
    row = _row(
        opaque_id(id_rng), when, sender_name, sender_email, target["email"], target["employee_id"],
        "inbound", reply_to, subject, body, urls, attachments, spf, dkim, dmarc,
    )
    return row


def _find_leak_anchors(data_dir: Path | None) -> list[dict]:
    if not data_dir:
        return []
    gt_path = data_dir / "evaluation" / "ground_truth.csv"
    auth_path = data_dir / "raw" / "auth_logs.csv"
    if not gt_path.is_file() or not auth_path.is_file():
        return []
    labels = read_csv(data_dir, "ground_truth")
    auth = read_csv(data_dir, "auth_logs")
    if labels.empty or auth.empty:
        return []
    auth_by_id = auth.set_index("event_id")
    anchors = []
    # Prefer account_compromise and insider_data_leakage for realistic phishing -> leak chains.
    ordered = sorted(
        labels.groupby("incident_id"),
        key=lambda item: (
            0 if item[1]["scenario_type"].iat[0] == "account_compromise"
            else 1 if item[1]["scenario_type"].iat[0] == "insider_data_leakage" else 2,
            item[1]["incident_start"].iat[0],
        ),
    )
    for incident_id, group in ordered:
        scenario = group["scenario_type"].iat[0]
        employee_id = group["employee_id"].iat[0]
        auth_events = [eid for eid in group["event_id"] if eid in auth_by_id.index]
        if not auth_events:
            continue
        first_auth = auth_by_id.loc[auth_events].sort_values("timestamp").iloc[0]
        anchors.append({
            "leak_incident_id": incident_id,
            "leak_scenario": scenario,
            "employee_id": employee_id,
            "session_id": first_auth["session_id"],
            "device_id": first_auth["device_id"],
            "anchor_time": datetime.fromisoformat(first_auth["timestamp"]),
        })
    return anchors


def generate_emails(config: EmailSimConfig, employees_df: pd.DataFrame, *,
                    activity_dir: Path | None = None) -> dict[str, pd.DataFrame]:
    email_rng, interaction_rng, id_rng = (
        default_rng(seed) for seed in SeedSequence(config.seed).spawn(3)
    )
    faker = Faker("en_US")
    faker.seed_instance(config.seed)
    employees = employees_df.to_dict("records")
    by_id = {row["employee_id"]: row for row in employees}
    leads = [row for row in employees if row["clearance_level"] == "confidential"] or employees
    contacts = _external_contacts(employees, email_rng, faker)

    messages = []
    interactions = []
    ground_truth = []

    anchors = _find_leak_anchors(activity_dir)
    # Use up to 2 anchors as true phishing -> leak chains, and keep later anchors for uncorrelated decoys.
    correlated_anchors = anchors[:2] if len(anchors) >= 2 else anchors[:1]
    used_employees = set()
    coupled_specs = []
    scenarios_cycle = ("credential_phishing", "trusted_domain_impersonation")
    for idx, anchor in enumerate(correlated_anchors):
        coupled_specs.append((scenarios_cycle[idx % len(scenarios_cycle)], anchor))
        used_employees.add(anchor["employee_id"])

    # Build uncorrelated decoy anchors (no click, or email received AFTER the leak).
    decoy_anchors = [item for item in anchors[len(correlated_anchors):] if item["employee_id"] not in used_employees][:2]

    phishing_budget = {scenario: config.phishing_per_scenario for scenario in PHISHING_SCENARIOS}

    # 1) Coupled phishing -> interaction -> leak chains
    for scenario, anchor in coupled_specs:
        target = by_id[anchor["employee_id"]]
        receive_time = anchor["anchor_time"] - timedelta(minutes=int(email_rng.integers(7, 17)))
        click_time = anchor["anchor_time"] - timedelta(minutes=int(email_rng.integers(2, 6)))
        msg = _build_phishing_email(scenario, target, leads, config, email_rng, faker, id_rng, when_override=receive_time)
        messages.append(msg)
        phishing_budget[scenario] = max(0, phishing_budget[scenario] - 1)
        urls = json.loads(msg["urls"])
        interactions.append({
            "interaction_id": opaque_id(id_rng),
            "message_id": msg["message_id"],
            "timestamp": timestamp(click_time),
            "employee_id": target["employee_id"],
            "session_id": anchor["session_id"],
            "device_id": target["primary_device_id"],
            "action": "link_click" if urls else "attachment_open",
            "target_url": urls[0] if urls else "",
            "attachment_name": "",
            "outcome": "clicked",
        })
        ground_truth.append({
            "email_incident_id": opaque_id(id_rng),
            "message_id": msg["message_id"],
            "scenario_type": scenario,
            "is_phishing": "true",
            "employee_id": target["employee_id"],
            "linked_leak_incident_id": anchor["leak_incident_id"],
            "linked_session_id": anchor["session_id"],
            "template_family": f"{config.split}:{scenario}",
        })

    # 2) Unrelated decoys (tests that correlation rejects coincidence without interaction / proper ordering)
    for idx, anchor in enumerate(decoy_anchors):
        target = by_id[anchor["employee_id"]]
        scenario = "executive_impersonation" if idx == 0 else "credential_phishing"
        if phishing_budget[scenario] <= 0:
            continue
        if idx == 0:
            # Decoy A: Email sent BEFORE leak, but NO interaction occurred at all.
            when = anchor["anchor_time"] - timedelta(days=2)
            msg = _build_phishing_email(scenario, target, leads, config, email_rng, faker, id_rng, when_override=when)
        else:
            # Decoy B: Email + interaction occurred AFTER the leak (reversed timeline -> cannot cause earlier leak).
            when = anchor["anchor_time"] + timedelta(days=2)
            msg = _build_phishing_email(scenario, target, leads, config, email_rng, faker, id_rng, when_override=when)
            urls = json.loads(msg["urls"])
            interactions.append({
                "interaction_id": opaque_id(id_rng),
                "message_id": msg["message_id"],
                "timestamp": timestamp(when + timedelta(minutes=3)),
                "employee_id": target["employee_id"],
                "session_id": opaque_id(id_rng),
                "device_id": target["primary_device_id"],
                "action": "link_click" if urls else "attachment_open",
                "target_url": urls[0] if urls else "",
                "attachment_name": "",
                "outcome": "clicked",
            })
        messages.append(msg)
        phishing_budget[scenario] -= 1
        ground_truth.append({
            "email_incident_id": opaque_id(id_rng),
            "message_id": msg["message_id"],
            "scenario_type": scenario,
            "is_phishing": "true",
            "employee_id": target["employee_id"],
            "linked_leak_incident_id": "",
            "linked_session_id": "",
            "template_family": f"{config.split}:{scenario}",
        })

    # 3) Remaining phishing-only incidents across all 6 categories
    for scenario in PHISHING_SCENARIOS:
        for idx in range(phishing_budget[scenario]):
            target = employees[int(email_rng.integers(0, len(employees)))]
            msg = _build_phishing_email(scenario, target, leads, config, email_rng, faker, id_rng)
            messages.append(msg)
            urls = json.loads(msg["urls"])
            atts = json.loads(msg["attachment_names"])
            # Some phishing-only messages also produce an interaction (user clicked/opened, no leak ensued)
            if idx < 2 and (urls or atts):
                click_at = datetime.fromisoformat(msg["timestamp"]) + timedelta(minutes=int(interaction_rng.integers(2, 18)))
                interactions.append({
                    "interaction_id": opaque_id(id_rng),
                    "message_id": msg["message_id"],
                    "timestamp": timestamp(click_at),
                    "employee_id": target["employee_id"],
                    "session_id": opaque_id(id_rng),
                    "device_id": target["primary_device_id"],
                    "action": "link_click" if urls else "attachment_open",
                    "target_url": urls[0] if urls else "",
                    "attachment_name": atts[0] if atts and not urls else "",
                    "outcome": "clicked" if urls else "opened",
                })
            ground_truth.append({
                "email_incident_id": opaque_id(id_rng),
                "message_id": msg["message_id"],
                "scenario_type": scenario,
                "is_phishing": "true",
                "employee_id": target["employee_id"],
                "linked_leak_incident_id": "",
                "linked_session_id": "",
                "template_family": f"{config.split}:{scenario}",
            })

    # 4) Normal corporate, external business, HR/IT, and hard-negative emails
    normal_count = config.total_emails - len(messages)
    for _ in range(normal_count):
        msg = _build_normal_email(employees, contacts, config, email_rng, faker, id_rng)
        messages.append(msg)
        urls = json.loads(msg["urls"])
        if urls and interaction_rng.random() < 0.05:
            click_at = datetime.fromisoformat(msg["timestamp"]) + timedelta(minutes=int(interaction_rng.integers(1, 25)))
            interactions.append({
                "interaction_id": opaque_id(id_rng),
                "message_id": msg["message_id"],
                "timestamp": timestamp(click_at),
                "employee_id": msg["employee_id"],
                "session_id": opaque_id(id_rng),
                "device_id": by_id[msg["employee_id"]]["primary_device_id"],
                "action": "link_click",
                "target_url": urls[0],
                "attachment_name": "",
                "outcome": "clicked",
            })

    datasets = {
        table: pd.DataFrame.from_records(rows, columns=schema)
        for table, schema, rows in (
            ("email_messages", EMAIL_SCHEMAS["email_messages"], messages),
            ("email_interactions", EMAIL_SCHEMAS["email_interactions"], interactions),
            ("email_ground_truth", EMAIL_SCHEMAS["email_ground_truth"], ground_truth),
        )
    }
    datasets["email_messages"] = datasets["email_messages"].sort_values(["timestamp", "message_id"], ignore_index=True)
    datasets["email_interactions"] = datasets["email_interactions"].sort_values(["timestamp", "interaction_id"], ignore_index=True)
    validate_email_datasets(datasets, employees_df, config)
    return datasets


def validate_email_datasets(datasets: dict[str, pd.DataFrame], employees_df: pd.DataFrame,
                            config: EmailSimConfig | None = None) -> None:
    check(datasets.keys() == EMAIL_SCHEMAS.keys(), "Email dataset names do not match contract.")
    for table, schema in EMAIL_SCHEMAS.items():
        frame = datasets[table]
        check(tuple(frame.columns) == schema, f"{table} has unexpected columns.")
        check(not frame.isna().any().any(), f"{table} has missing values.")

    employee_ids = set(employees_df["employee_id"])
    messages = datasets["email_messages"]
    message_ids = set()
    for row in messages.to_dict("records"):
        mid = row["message_id"]
        check(valid_id(mid) and mid not in message_ids, "Invalid or duplicate message_id.")
        message_ids.add(mid)
        check(row["employee_id"] in employee_ids, "Email references unknown employee_id.")
        check(row["direction"] in DIRECTIONS, "Invalid email direction.")
        check(row["spf_result"] in AUTH_RESULTS and row["dkim_result"] in AUTH_RESULTS
              and row["dmarc_result"] in AUTH_RESULTS, "Invalid simulated auth result.")
        datetime.fromisoformat(row["timestamp"])
        urls = json.loads(row["urls"])
        names = json.loads(row["attachment_names"])
        types = json.loads(row["attachment_types"])
        sizes = json.loads(row["attachment_sizes"])
        check(isinstance(urls, list) and isinstance(names, list)
              and len(names) == len(types) == len(sizes), "Malformed URL or attachment lists.")

    for row in datasets["email_interactions"].to_dict("records"):
        check(valid_id(row["interaction_id"]) and row["message_id"] in message_ids,
              "Interaction references invalid or unknown message.")
        check(row["employee_id"] in employee_ids and row["action"] in INTERACTION_ACTIONS,
              "Invalid interaction employee or action.")
        datetime.fromisoformat(row["timestamp"])

    # Ensure evaluation labels never leak into raw email tables.
    labels = datasets["email_ground_truth"]
    if not labels.empty:
        hidden = set(labels["email_incident_id"]) | set(PHISHING_SCENARIOS) | set(labels["template_family"])
        for table in ("email_messages", "email_interactions"):
            for col in datasets[table].columns:
                check(not datasets[table][col].isin(hidden).any(), "Email ground truth values leaked into raw data.")
        for row in labels.to_dict("records"):
            check(row["message_id"] in message_ids and row["scenario_type"] in PHISHING_SCENARIOS,
                  "Invalid email ground truth entry.")

    if config:
        counts = Counter(labels["scenario_type"])
        for scenario in PHISHING_SCENARIOS:
            check(counts[scenario] >= min(config.phishing_per_scenario, 1),
                  f"Missing simulated scenario {scenario}.")


def export_email_datasets(output: Path, datasets: dict[str, pd.DataFrame],
                          employees_df: pd.DataFrame, config: EmailSimConfig | None = None) -> dict[str, pd.DataFrame]:
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".fto-email-", dir=output) as temporary:
        staging = Path(temporary)
        for name, frame in datasets.items():
            path = email_csv_path(staging, name)
            path.parent.mkdir(exist_ok=True)
            frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")
        for name in EMAIL_SCHEMAS:
            dest = email_csv_path(output, name)
            dest.parent.mkdir(exist_ok=True)
            email_csv_path(staging, name).replace(dest)
    published = {
        name: pd.read_csv(email_csv_path(output, name), dtype=str, keep_default_na=False, encoding="utf-8")
        for name in EMAIL_SCHEMAS
    }
    validate_email_datasets(published, employees_df, config)
    return published


def main() -> None:
    defaults = EmailSimConfig()
    parser = argparse.ArgumentParser(description="Generate synthetic email messages and phishing scenarios for FTO.")
    parser.add_argument("--dataset", type=Path, default=Path("data"), help="Dataset root containing raw/employees.csv.")
    parser.add_argument("--total-emails", type=int, default=defaults.total_emails)
    parser.add_argument("--phishing-per-scenario", type=int, default=defaults.phishing_per_scenario)
    parser.add_argument("--seed", type=int, default=defaults.seed)
    parser.add_argument("--split", choices=("train", "eval"), default=defaults.split)
    parser.add_argument("--start-date", type=date.fromisoformat, default=defaults.start_date)
    parser.add_argument("--days", type=int, default=defaults.days)
    args = parser.parse_args()
    employees_df = read_csv(args.dataset, "employees")
    config = EmailSimConfig(
        total_emails=args.total_emails,
        phishing_per_scenario=args.phishing_per_scenario,
        seed=args.seed,
        split=args.split,
        start_date=args.start_date,
        days=args.days,
    )
    datasets = generate_emails(config, employees_df, activity_dir=args.dataset)
    published = export_email_datasets(args.dataset, datasets, employees_df, config)
    print(f"email_messages.csv  {len(published['email_messages']):,} rows")
    print(f"email_interactions.csv  {len(published['email_interactions']):,} rows")
    print(f"email_ground_truth.csv  {len(published['email_ground_truth']):,} rows")


if __name__ == "__main__":
    main()
