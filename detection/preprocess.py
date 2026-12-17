from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from math import log1p
from pathlib import Path

import pandas as pd

from simulator.config import OFFICE_TZ
from simulator.normal_activity import ACTIVITY_TABLES, timestamp
from simulator.validation import read_csv


RAW_TABLES = ("employees", *ACTIVITY_TABLES)
CATEGORIES = dict(zip(ACTIVITY_TABLES, ("Authentication", "File access", "Network", "Email")))


@dataclass(frozen=True)
class Event:
    table: str
    time: datetime
    row: dict

    @property
    def day(self):
        return self.time.astimezone(OFFICE_TZ).date()

    @property
    def id(self):
        return self.row["event_id"]

    def as_json(self):
        return dict(self.row, timestamp=timestamp(self.time), table=self.table, category=CATEGORIES[self.table])


@dataclass(frozen=True)
class Transfer:
    event: Event
    destination: str
    size: int
    file_id: str
    via_email: bool
    approved: bool
    read: Event | None
    copies: tuple[Event, ...]
    login: Event | None
    failures: tuple[Event, ...]

    @property
    def confidential(self):
        return self.read is not None and self.read.row["classification"] == "confidential"

    @property
    def employee(self):
        return self.event.row["employee_id"]


@dataclass
class Activity:
    employees: dict
    events: dict[str, Event]
    sessions: dict
    counts: dict
    transfers: list[Transfer]

    @property
    def first_day(self):
        return min(event.day for event in self.events.values())

    @property
    def last_day(self):
        return max(event.day for event in self.events.values())


def external(event: Event):
    row = event.row
    if event.table == "network_logs" and row["destination_type"] == "external" and row["bytes_sent"]:
        return row["destination_host"], row["bytes_sent"], row["file_id"]
    if event.table == "email_logs" and row["recipient_type"] == "external" and row["attachment_size_bytes"]:
        return row["recipient_domain"], row["attachment_size_bytes"], row["attachment_file_id"]
    return None


def session_transfers(events: list[Event]) -> list[Transfer]:
    reads = {}
    login = None
    failures = []
    observations = {}
    for event in events:
        row = event.row
        if event.table == "auth_logs" and row["action"] == "login":
            if row["outcome"] == "success":
                login = event
            else:
                failures.append(event)
        if event.table == "file_logs" and row["action"] == "read" and row["outcome"] == "success":
            reads[row["file_id"]] = event
        fields = external(event)
        if fields:
            read = reads.get(fields[2])
            if not read or read.time >= event.time or read.row["file_size_bytes"] != fields[1]:
                read = None
            observations[event.id] = (fields, read, login, tuple(failures))

    # Pair mail observations with matching network copies one-to-one. A relay adds evidence, not volume.
    network = [event for event in events if event.table == "network_logs" and event.row["file_id"]]
    mail_copies = {}
    consumed = set()
    for email in (event for event in events if event.table == "email_logs" and event.id in observations):
        destination, size, file_id = observations[email.id][0]
        candidates = [event for event in network if event.id not in consumed
                      and event.row["file_id"] == file_id and event.row["bytes_sent"] == size
                      and abs((event.time - email.time).total_seconds()) <= 90]
        pairs = []
        for matches in (
            [event for event in candidates if event.row["destination_type"] == "external"
             and event.row["destination_host"] == destination],
            [event for event in candidates if event.row["destination_type"] == "internal"
             and event.row["destination_host"].startswith("mail.")],
        ):
            if matches:
                copy = min(matches, key=lambda event: (abs(event.time - email.time), event.id))
                consumed.add(copy.id)
                pairs.append(copy)
        mail_copies[email.id] = tuple(pairs)
    result = []
    for event in events:
        if event.id not in observations or event.id in consumed:
            continue
        (destination, size, file_id), read, login, attempts = observations[event.id]
        copies = mail_copies.get(event.id, ())
        approved = any(item.row["approval_ref"] for item in (event, *copies))
        result.append(Transfer(event, destination, size, file_id, event.table == "email_logs",
                               approved, read, copies, login, attempts))
    return result


def preprocess(frames: dict[str, pd.DataFrame]) -> Activity:
    employees = {row["employee_id"]: row for row in frames["employees"].to_dict("records")}
    events = {}
    sessions = defaultdict(list)
    for table in ACTIVITY_TABLES:
        for row in frames[table].to_dict("records"):
            time = datetime.fromisoformat(row["timestamp"])
            if time.tzinfo is None or row["event_id"] in events or row["employee_id"] not in employees:
                raise ValueError("Raw logs contain an ambiguous timestamp, event ID or employee reference.")
            event = Event(table, time, row)
            events[event.id] = event
            sessions[row["session_id"]].append(event)
    if not events:
        raise ValueError("The selected dataset contains no activity events.")
    transfers = []
    for session in sessions.values():
        session.sort(key=lambda event: (event.time, event.id))
        if len({(event.row["employee_id"], event.row["device_id"]) for event in session}) != 1:
            raise ValueError("A session contains activity from multiple accounts or devices.")
        transfers.extend(session_transfers(session))
    transfers.sort(key=lambda transfer: (transfer.event.time, transfer.event.id))
    return Activity(employees, events, sessions, {table: len(frames[table]) for table in RAW_TABLES}, transfers)


def load_activity(root: Path) -> Activity:
    return preprocess({table: read_csv(root, table) for table in RAW_TABLES})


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
