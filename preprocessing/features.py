from collections import defaultdict
from datetime import timedelta, time
import json

import numpy as np
import pandas as pd

from simulator.config import CLASSIFICATIONS, OFFICE_TZ
from .relationships import external, session_transfers


def repeated(transfers, past):
    keys = [(item.file_id, item.destination) for item in transfers if item.file_id and external(item.event)]
    current = set(keys)
    return {
        "repeat_transfer_count": sum(any(key in old[3] for old in past) for key in keys),
        "repeat_prior_dates": sum(bool(old[3] & current) for old in past),
    }


def summarize(events, transfers, employee):
    auth = [event for event in events if event.table == "auth_logs" and event.row["action"] == "login"]
    success = [event for event in auth if event.row["outcome"] == "success"]
    started = (success[0] if success else events[0]).time.astimezone(OFFICE_TZ)
    hour = started.hour + started.minute / 60 if success else np.nan
    start = time.fromisoformat(employee["work_start_local"])
    end = time.fromisoformat(employee["work_end_local"])
    local = started.time()
    inside = start <= local < end if start <= end else local >= start or local < end
    files = [event.row for event in events if event.table == "file_logs"]
    successful = [row for row in files if row["outcome"] == "success"]
    confidential = {row["file_id"]: row["file_size_bytes"] for row in successful if row["classification"] == "confidential"}
    repositories = set(json.loads(employee["authorized_repositories"]))
    clearance = CLASSIFICATIONS.index(employee["clearance_level"])
    network = [event for event in events if event.table == "network_logs"]
    outbound = [transfer for transfer in transfers if external(transfer.event)]
    confidential_out = [transfer for transfer in outbound if transfer.confidential]
    email = [event.row for event in events if event.table == "email_logs"]
    attachments = [transfer for transfer in outbound if transfer.via_email]
    return {
        "activity_events": len(events),
        "failed_logins": sum(event.row["outcome"] == "failure" for event in auth),
        "successful_logins": len(success),
        "duration_seconds": (events[-1].time - events[0].time).total_seconds(),
        "login_hour": hour, "login_hour_observed": int(bool(success)), "outside_work_hours": int(bool(success) and not inside),
        "unmanaged_device": int(any(not event.row["device_managed"] for event in auth)),
        "primary_device_mismatch": int(events[0].row["device_id"] != employee["primary_device_id"]),
        "remote_login": int(any(event.row["source_zone"] == "remote" for event in success)),
        "file_operations": len(files),
        "successful_reads": sum(row["action"] == "read" for row in successful),
        "file_writes": sum(row["action"] == "write" for row in files),
        "unique_files": len({row["file_id"] for row in successful}),
        "confidential_files": len(confidential),
        "confidential_access_bytes": sum(confidential.values()),
        "outside_repository_operations": sum(row["repository"] not in repositories for row in files),
        "above_clearance_operations": sum(CLASSIFICATIONS.index(row["classification"]) > clearance for row in files),
        "network_transfers": len(network),
        "internal_network_transfers": sum(event.row["destination_type"] == "internal" for event in network),
        "external_network_transfers": sum(event.row["destination_type"] == "external" for event in network),
        "total_outbound_bytes": sum(transfer.size for transfer in transfers),
        "external_outbound_bytes": sum(transfer.size for transfer in outbound),
        "confidential_external_bytes": sum(transfer.size for transfer in confidential_out),
        "maximum_transfer_bytes": max((transfer.size for transfer in transfers), default=0),
        "external_transfers": len(outbound),
        "unique_external_destinations": len({item.destination for item in outbound}),
        "unapproved_external_transfers": sum(not item.approved for item in outbound),
        "unapproved_confidential_transfers": sum(not item.approved for item in confidential_out),
        "approved_external_transfers": sum(item.approved for item in outbound),
        "emails_sent": len(email), "external_emails": sum(row["recipient_type"] == "external" for row in email),
        "attachment_bytes": sum(row["attachment_size_bytes"] for row in email),
        "confidential_external_attachments": sum(item.confidential for item in attachments),
        "unapproved_confidential_attachments": sum(item.confidential and not item.approved for item in attachments),
        "approved_external_attachments": sum(item.approved for item in attachments),
    }


def aggregate(activity, windows):
    sessions, days = [], []
    events_by_day = defaultdict(list)
    transfers_by_day = defaultdict(list)
    daily_sessions = defaultdict(list)
    session_transfers_by_id = {}
    for session, events in sorted(activity.sessions.items()):
        employee_id = events[0].row["employee_id"]
        employee = activity.employees[employee_id]
        transfers = session_transfers(events, include_internal=True)
        session_transfers_by_id[session] = transfers
        record = summarize(events, transfers, employee)
        sessions.append(dict(employee_id=employee_id, session_id=session, local_date=events[-1].day.isoformat(),
                             cutoff=events[-1].time.isoformat(), **record))
        # Daily session counts use the day the session was first observed.
        opened = events[0].day
        opening_events = [event for event in events if event.day == opened]
        daily_sessions[employee_id, opened].append(summarize(opening_events, (), employee))
        for event in events:
            events_by_day[employee_id, event.day].append(event)
        for transfer in transfers:
            transfers_by_day[employee_id, transfer.event.day].append(transfer)

    history = defaultdict(list)
    historical = {}
    snapshots = {}
    for (employee_id, day), events in sorted(events_by_day.items()):
        events.sort(key=lambda event: (event.time, event.id))
        transfers = transfers_by_day[employee_id, day]
        opening = daily_sessions[employee_id, day]
        record = summarize(events, transfers, activity.employees[employee_id])
        devices = {event.row["device_id"] for event in events}
        keys = {(item.file_id, item.destination) for item in transfers if item.file_id and external(item.event)}
        rolling, prior = {}, history[employee_id]
        for window in windows:
            past = [old for old in prior if old[0] >= day - timedelta(days=window)]
            snapshots[employee_id, day.isoformat(), window] = past
            volumes = [old[1]["external_outbound_bytes"] for old in past]
            known = set().union(*(old[2] for old in past))
            mean = float(np.mean(volumes)) if volumes else 0.0
            rolling.update({f"w{window}_{name}": value for name, value in {
                "prior_active_days": len(past),
                "transfer_frequency": sum(old[1]["external_transfers"] for old in past) / max(1, len(past)),
                "outbound_mean_bytes": mean,
                "outbound_median_bytes": float(np.median(volumes)) if volumes else 0,
                "outbound_std_bytes": float(np.std(volumes)) if volumes else 0,
                "prior_confidential_files_mean": sum(old[1]["confidential_files"] for old in past) / max(1, len(past)),
                "known_devices": len(known),
                "outbound_deviation_bytes": record["external_outbound_bytes"] - mean if past else 0,
                **repeated(transfers, past),
                "new_devices": len(devices - known) if past else 0,
                "confidential_access_change": record["confidential_files"] - sum(
                    old[1]["confidential_files"] for old in past) / len(past) if past else 0,
            }.items()})
        prior.append((day, record, devices, keys))
        historical[employee_id, day.isoformat()] = {key: value for key, value in rolling.items()
                                                    if "_prior_active_days" in key or "_prior_confidential" in key or any(key.endswith(tail) for tail in (
                                                        "_frequency", "_outbound_mean_bytes", "_outbound_median_bytes",
                                                        "_outbound_std_bytes", "_known_devices"))}
        days.append(dict(employee_id=employee_id, local_date=day.isoformat(), sessions=len(opening),
                         unmanaged_sessions=sum(row["unmanaged_device"] for row in opening),
                         outside_hours_sessions=sum(row["outside_work_hours"] for row in opening), **record, **rolling))
    for session in sessions:
        session.update(historical[session["employee_id"], session["local_date"]])
        closing_day_transfers = [item for item in session_transfers_by_id[session["session_id"]]
                                 if item.event.day.isoformat() == session["local_date"]]
        for window in windows:
            past = snapshots[session["employee_id"], session["local_date"], window]
            session.update({f"w{window}_{name}": value for name, value in
                            repeated(closing_day_transfers, past).items()})
    return pd.DataFrame(sessions), pd.DataFrame(days), session_transfers_by_id
