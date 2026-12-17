from collections import Counter, defaultdict
from math import log1p

import pandas as pd

# Existing detector and saved feature schemas use this compatibility interface.
from preprocessing.relationships import (
    Activity, CATEGORIES, Event, RAW_TABLES, Transfer, external, load_activity, preprocess, session_transfers,
)


def features(activity: Activity) -> pd.DataFrame:
    daily_events = Counter((event.row["employee_id"], event.day) for event in activity.events.values())
    daily_sessions = Counter((events[-1].row["employee_id"], events[-1].day) for events in activity.sessions.values())
    daily_bytes = Counter()
    by_session = defaultdict(list)
    for transfer in activity.transfers:
        daily_bytes[transfer.employee, transfer.event.day] += transfer.size
        by_session[transfer.event.row["session_id"]].append(transfer)

    history = {}
    running = defaultdict(Counter)
    for employee, day in sorted(daily_events):
        previous = running[employee]
        history[employee, day] = (previous["days"], previous["bytes"] / max(1, previous["days"]))
        previous["days"] += 1
        previous["bytes"] += daily_bytes[employee, day]

    rows = {}
    for session, events in activity.sessions.items():
        transfers = by_session[session]
        latest = events[-1]
        employee_day = (latest.row["employee_id"], latest.day)
        prior_days, historical_volume = history[employee_day]
        rows[session] = {
            "session_events": len(events),
            "failed_logins": sum(event.table == "auth_logs" and event.row["outcome"] == "failure" for event in events),
            "unmanaged_device": int(any(event.table == "auth_logs" and not event.row["device_managed"] for event in events)),
            "confidential_reads": sum(event.table == "file_logs" and event.row["classification"] == "confidential"
                                      and event.row["action"] == "read" for event in events),
            "outbound_transfers": len(transfers),
            "outbound_log_bytes": log1p(sum(transfer.size for transfer in transfers)),
            "unapproved_confidential_sends": sum(transfer.confidential and not transfer.approved for transfer in transfers),
            "external_destinations": len({transfer.destination for transfer in transfers}),
            "employee_day_events": daily_events[employee_day],
            "employee_day_sessions": daily_sessions[employee_day],
            "employee_day_log_bytes": log1p(daily_bytes[employee_day]),
            "prior_active_days": prior_days,
            "prior_average_log_bytes": log1p(historical_volume),
        }
    return pd.DataFrame.from_dict(rows, orient="index", dtype=float)
