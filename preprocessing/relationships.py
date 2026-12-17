from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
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
    source_row: int | None = None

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


def session_transfers(events: list[Event], *, include_internal=False) -> list[Transfer]:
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
        if include_internal and fields is None:
            if event.table == "network_logs" and row["bytes_sent"]:
                fields = row["destination_host"], row["bytes_sent"], row["file_id"]
            elif event.table == "email_logs" and row["attachment_size_bytes"]:
                fields = row["recipient_domain"], row["attachment_size_bytes"], row["attachment_file_id"]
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
                      and (not include_internal or event.day == email.day)
                      and abs((event.time - email.time).total_seconds()) <= 90]
        pairs = []
        for matches in (
            [event for event in candidates if event.row["destination_type"] == "external"
             and event.row["destination_host"] == destination],
            [event for event in candidates if event.row["destination_type"] == "internal"
             and event.row["destination_host"].startswith("mail.")],
        ):
            if matches:
                matches.sort(key=lambda event: (abs(event.time - email.time), event.id))
                if include_internal and len(matches) > 1 and abs(matches[0].time - email.time) == abs(matches[1].time - email.time):
                    continue
                copy = matches[0]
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
        for source_row, row in enumerate(frames[table].to_dict("records"), 2):
            time = datetime.fromisoformat(row["timestamp"])
            if time.tzinfo is None or row["event_id"] in events or row["employee_id"] not in employees:
                raise ValueError("Raw logs contain an ambiguous timestamp, event ID or employee reference.")
            event = Event(table, time, row, source_row)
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
