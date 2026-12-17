from datetime import datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from detection.pipeline import DetectionRun


MAX_CORRELATION_LAG = timedelta(hours=4)


def correlate_with_leaks(analyzed_emails: list[dict], interactions_by_message: dict[str, list[dict]],
                         leak_run: DetectionRun | None) -> dict:
    """Link suspicious emails to subsequent Checkpoint 1 leak incidents only when interaction + sequence evidence exist."""
    if not leak_run or not leak_run.incidents:
        return {"correlations": [], "by_message": {}, "by_leak": {}, "rejected_candidates": []}

    leaks_by_emp: dict[str, list[dict]] = {}
    for incident in leak_run.incidents.values():
        leaks_by_emp.setdefault(incident["employee"]["employee_id"], []).append(incident)

    correlations = []
    rejected_candidates = []
    by_message: dict[str, list[dict]] = {}
    by_leak: dict[str, list[dict]] = {}

    for email in analyzed_emails:
        if not email.get("is_suspicious"):
            continue
        emp_id = email.get("employee_id")
        if not emp_id or emp_id not in leaks_by_emp:
            continue
        email_time = datetime.fromisoformat(email["timestamp"])
        interactions = sorted(interactions_by_message.get(email["message_id"], []), key=lambda r: r["timestamp"])

        for leak in leaks_by_emp[emp_id]:
            leak_start = datetime.fromisoformat(leak["start"])
            leak_events = leak.get("events", [])
            leak_sessions = {ev["session_id"] for ev in leak_events}

            if not interactions:
                rejected_candidates.append({
                    "message_id": email["message_id"],
                    "leak_incident_id": leak["id"],
                    "employee_id": emp_id,
                    "reason": "Same employee only; no recorded email link click or attachment interaction.",
                })
                continue

            valid_interactions = [
                inter for inter in interactions
                if email_time <= inter["parsed_time"] <= leak_start
                and (inter["session_id"] in leak_sessions or (leak_start - inter["parsed_time"]) <= MAX_CORRELATION_LAG)
            ]
            if not valid_interactions:
                rejected_candidates.append({
                    "message_id": email["message_id"],
                    "leak_incident_id": leak["id"],
                    "employee_id": emp_id,
                    "reason": "Interaction did not precede the data leak within the supported causal window.",
                })
                continue

            inter = valid_interactions[0]
            inter_time = inter["parsed_time"]
            shared_session = inter["session_id"] in leak_sessions

            auth_events = [ev for ev in leak_events if ev.get("table") == "auth_logs"]
            file_events = [ev for ev in leak_events if ev.get("table") == "file_logs"]
            transfer_events = [ev for ev in leak_events if ev["event_id"] in set(leak.get("transferIds", []))]
            first_auth = auth_events[0] if auth_events else None

            observed = [
                {
                    "stage": "Suspicious email received",
                    "timestamp": email["timestamp"],
                    "source": "email_messages.csv",
                    "reference_id": email["message_id"],
                    "detail": f"{email['threat_label']} from {email['sender']['email']} ({email['subject']})",
                    "session_id": None,
                    "device_id": None,
                },
                {
                    "stage": "Recorded email interaction",
                    "timestamp": inter["timestamp"],
                    "source": "email_interactions.csv",
                    "reference_id": inter["interaction_id"],
                    "detail": f"{inter['action']} ({inter.get('target_url') or inter.get('attachment_name')})",
                    "session_id": inter["session_id"],
                    "device_id": inter["device_id"],
                },
            ]
            if first_auth:
                observed.append({
                    "stage": "Unusual account activity",
                    "timestamp": first_auth["timestamp"],
                    "source": "auth_logs.csv",
                    "reference_id": first_auth["event_id"],
                    "detail": f"{first_auth['action']} ({first_auth['outcome']}) · {'managed' if first_auth['device_managed'] else 'unmanaged'} · {first_auth['source_zone']}",
                    "session_id": first_auth["session_id"],
                    "device_id": first_auth["device_id"],
                })
            if file_events:
                f0 = file_events[0]
                observed.append({
                    "stage": "Confidential file access",
                    "timestamp": f0["timestamp"],
                    "source": "file_logs.csv",
                    "reference_id": f0["event_id"],
                    "detail": f"{f0['classification']} file read in {f0['repository']} ({len(file_events)} event(s))",
                    "session_id": f0["session_id"],
                    "device_id": f0["device_id"],
                })
            if transfer_events:
                t0 = transfer_events[0]
                dest = t0.get("destination_host") or t0.get("recipient_domain")
                observed.append({
                    "stage": "Potential data leakage",
                    "timestamp": t0["timestamp"],
                    "source": t0["table"] + ".csv",
                    "reference_id": t0["event_id"],
                    "detail": f"Unapproved external transfer to {dest} ({leak['bytes']:,} bytes)",
                    "session_id": t0["session_id"],
                    "device_id": t0["device_id"],
                })

            auth_lag = (datetime.fromisoformat(first_auth["timestamp"]) - inter_time).total_seconds() if first_auth else None
            corr_id = str(uuid5(NAMESPACE_URL, f"fto-corr:{email['message_id']}:{leak['id']}"))
            record = {
                "correlation_id": corr_id,
                "message_id": email["message_id"],
                "leak_incident_id": leak["id"],
                "leak_title": leak["title"],
                "leak_severity": leak["severity"],
                "leak_risk": leak["risk"],
                "email_subject": email["subject"],
                "email_threat": email["threat_label"],
                "email_risk": email["risk_score"],
                "email_severity": email["severity"],
                "employee_id": emp_id,
                "employee": leak["employee"],
                "observed_evidence": observed,
                "temporal_associations": {
                    "email_to_interaction_seconds": round((inter_time - email_time).total_seconds(), 1),
                    "interaction_to_auth_seconds": round(auth_lag, 1) if auth_lag is not None else None,
                    "email_to_leak_seconds": round((leak_start - email_time).total_seconds(), 1),
                },
                "suspected_causal_relationship": {
                    "strength": "Strong" if shared_session or (auth_lag is not None and auth_lag <= 1800) else "Moderate",
                    "shared_session": shared_session,
                    "summary": (
                        f"Employee {leak['employee']['display_name']} interacted with a suspicious {email['threat_label'].lower()} "
                        f"message shortly before {leak['title'].lower()}."
                    ),
                    "caveat": (
                        "Observed evidence and temporal sequence support a suspected relationship for investigation, "
                        "not definitive proof of causation."
                    ),
                },
            }
            correlations.append(record)
            by_message.setdefault(email["message_id"], []).append(record)
            by_leak.setdefault(leak["id"], []).append(record)

    return {
        "correlations": correlations,
        "by_message": by_message,
        "by_leak": by_leak,
        "rejected_candidates": rejected_candidates,
    }
