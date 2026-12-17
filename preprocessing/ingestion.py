from datetime import UTC, datetime, time
import json
from pathlib import Path

import pandas as pd

from simulator.config import CLASSIFICATIONS
from simulator.validation import BYTE_FIELDS, SCHEMAS
from .relationships import RAW_TABLES


OPTIONAL = {"network_logs": {"file_id", "approval_ref"}, "email_logs": {"attachment_file_id", "approval_ref"}}
ACTIONS = {"auth_logs": {"login", "logout"}, "file_logs": {"read", "write"}}
ENUMS = {
    "action": {"login", "logout", "read", "write"},
    "outcome": {"success", "failure"},
    "source_zone": {"office", "remote"},
    "classification": set(CLASSIFICATIONS), "clearance_level": set(CLASSIFICATIONS),
    "destination_type": {"internal", "external"}, "recipient_type": {"internal", "external"},
}


def normalize(field, value):
    value = value.strip()
    if field in BYTE_FIELDS:
        if not value.isascii() or not value.isdecimal():
            raise ValueError(f"{field} requires a nonnegative integer")
        return int(value)
    if field == "timestamp":
        instant = datetime.fromisoformat(value)
        if instant.tzinfo is None or instant.utcoffset() is None:
            raise ValueError("timestamp requires an explicit offset")
        return instant.astimezone(UTC).isoformat().replace("+00:00", "Z")
    if field in {"work_start_local", "work_end_local"}:
        clock = time.fromisoformat(value)
        if clock.tzinfo is not None:
            raise ValueError(f"{field} requires a local office time")
        return clock.isoformat()
    if field == "authorized_repositories":
        repositories = json.loads(value)
        if not isinstance(repositories, list) or not all(isinstance(item, str) and item.strip() for item in repositories):
            raise ValueError("authorized_repositories requires a JSON string array")
        return json.dumps(sorted({item.strip().lower() for item in repositories}))
    if field == "device_managed":
        booleans = {"true": True, "false": False, "1": True, "0": False}
        if value.lower() not in booleans:
            raise ValueError("device_managed requires true, false, 1 or 0")
        return booleans[value.lower()]
    if field in ENUMS:
        value = value.lower()
        if value not in ENUMS[field]:
            raise ValueError(f"invalid {field}")
    if field in {"repository", "destination_host", "recipient_domain", "email"}:
        value = value.lower()
    return value


def load_raw(directory: Path) -> dict[str, pd.DataFrame]:
    directory = Path(directory)
    source = directory if (directory / "employees.csv").is_file() else directory / "raw"
    frames = {}
    for table in RAW_TABLES:
        optional = OPTIONAL.get(table, set())
        schema = SCHEMAS[table]
        path = source / f"{table}.csv"
        frame = pd.read_csv(path, dtype=str, keep_default_na=False, encoding="utf-8-sig")
        if set(frame.columns) - set(schema) or set(schema) - set(frame.columns) - optional:
            raise ValueError(f"{path}: unexpected or missing required fields")
        rows = []
        for index, raw in enumerate(frame.to_dict("records"), 2):
            try:
                row = {field: normalize(field, raw.get(field, "")) for field in schema}
                if any(row[field] == "" for field in schema if field not in optional):
                    raise ValueError("missing required value")
                if table in ACTIONS and row["action"] not in ACTIONS[table]:
                    raise ValueError("action is invalid for this log")
                if table == "email_logs" and bool(row["attachment_file_id"]) != bool(row["attachment_size_bytes"]):
                    raise ValueError("attachment ID and attachment size disagree")
                rows.append(row)
            except ValueError as error:
                raise ValueError(f"{path}:{index}: {error}") from error
        frames[table] = pd.DataFrame(rows, columns=schema)
    validate_references(frames)
    return frames


def validate_references(frames):
    employees = frames["employees"]
    if employees.empty or employees["employee_id"].duplicated().any() or employees["primary_device_id"].duplicated().any():
        raise ValueError("Employee IDs and assigned device IDs must be present and unique.")
    owners = dict(zip(employees["primary_device_id"], employees["employee_id"]))
    ids = set(employees["employee_id"])
    events = set()
    catalog = {}
    for table, frame in frames.items():
        if table == "employees":
            continue
        for row in frame.to_dict("records"):
            event, employee, device = (row[key] for key in ("event_id", "employee_id", "device_id"))
            if event in events or employee not in ids or owners.setdefault(device, employee) != employee:
                raise ValueError(f"{table}: duplicate event ID or inconsistent employee/device reference for {event}")
            events.add(event)
            if table == "file_logs":
                signature = row["classification"], row["repository"], row["file_size_bytes"]
                if catalog.setdefault(row["file_id"], signature) != signature:
                    raise ValueError(f"Conflicting file metadata for {row['file_id']}")
    for table, key in (("network_logs", "file_id"), ("email_logs", "attachment_file_id")):
        for ref in frames[table][key]:
            if ref and ref not in catalog:
                raise ValueError(f"{table}: unknown file reference {ref}")
