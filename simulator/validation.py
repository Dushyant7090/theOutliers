from collections import Counter, defaultdict
from datetime import datetime, time, timedelta
import json
from pathlib import Path
import re
from uuid import UUID

import pandas as pd

from .config import CLASSIFICATIONS, CORPORATE_DOMAIN, DEPARTMENTS, MAX_EMAIL_BYTES, SCENARIOS, SimulationConfig
from .normal_activity import ACTIVITY_TABLES, local_at


COMMON = ("event_id", "timestamp", "employee_id", "session_id", "device_id")
SCHEMAS = {
    "employees": ("employee_id", "display_name", "department", "role", "email", "primary_device_id",
                  "work_start_local", "work_end_local", "clearance_level", "authorized_repositories"),
    "auth_logs": (*COMMON, "action", "outcome", "device_managed", "source_zone"),
    "file_logs": (*COMMON, "file_id", "repository", "classification", "action", "outcome", "file_size_bytes"),
    "network_logs": (*COMMON, "destination_host", "destination_type", "bytes_sent", "bytes_received",
                     "file_id", "approval_ref"),
    "email_logs": (*COMMON, "recipient_domain", "recipient_type", "attachment_file_id",
                   "attachment_size_bytes", "approval_ref"),
    "ground_truth": ("incident_id", "scenario_type", "employee_id", "event_id", "incident_start", "incident_end"),
}
BYTE_FIELDS = {"file_size_bytes", "bytes_sent", "bytes_received", "attachment_size_bytes"}
UTC_FORMAT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def csv_path(root: Path, table: str) -> Path:
    return root / ("evaluation" if table == "ground_truth" else "raw") / f"{table}.csv"


def read_csv(root: Path, table: str) -> pd.DataFrame:
    types = {name: "int64" if name in BYTE_FIELDS else "bool" if name == "device_managed" else "str"
             for name in SCHEMAS[table]}
    return pd.read_csv(csv_path(root, table), dtype=types, keep_default_na=False, encoding="utf-8")


def check(condition, message: str) -> None:
    if not condition:
        raise ValueError(message)


def valid_id(value: str) -> bool:
    try:
        identifier = UUID(value)
        return identifier.version == 4 and str(identifier) == value
    except (ValueError, TypeError, AttributeError):
        return False


def validate(datasets: dict[str, pd.DataFrame], config: SimulationConfig) -> None:
    check(datasets.keys() == SCHEMAS.keys(), "Dataset names do not match the contract.")
    for table, schema in SCHEMAS.items():
        frame = datasets[table]
        check(tuple(frame.columns) == schema, f"{table} has unexpected columns.")
        check(not frame.isna().any().any(), f"{table} has missing values.")
        for name in set(schema) & BYTE_FIELDS:
            check(pd.api.types.is_integer_dtype(frame[name]) and frame[name].ge(0).all(),
                  f"{table}.{name} must contain nonnegative integer bytes.")
    check(pd.api.types.is_bool_dtype(datasets["auth_logs"]["device_managed"]), "Invalid device status type.")

    employees = {}
    device_owners = {}
    allowed = {}
    for employee in datasets["employees"].to_dict("records"):
        employee_id = employee["employee_id"]
        check(employee_id and employee_id not in employees, "Duplicate or missing employee ID.")
        department = DEPARTMENTS.get(employee["department"])
        check(department and employee["clearance_level"] in CLASSIFICATIONS, "Invalid employee permissions.")
        repositories = json.loads(employee["authorized_repositories"])
        check(repositories == ["shared", department.repository], "Invalid authorized repositories.")
        check(time.fromisoformat(employee["work_start_local"]) < time.fromisoformat(employee["work_end_local"]),
              "Invalid working hours.")
        check(employee["email"].endswith(f"@{CORPORATE_DOMAIN}"), "Invalid employee email domain.")
        device = employee["primary_device_id"]
        check(valid_id(device) and device not in device_owners, "Invalid or duplicate primary device ID.")
        device_owners[device] = employee_id
        employees[employee_id] = employee
        allowed[employee_id] = set(repositories)
    check(len(employees) == config.employees, "Unexpected employee count.")
    check({row["department"] for row in employees.values()} == set(DEPARTMENTS), "Missing department.")

    sessions = defaultdict(list)
    events = {}
    catalog = {}
    start = local_at(config.start_date, time.min)
    end = start + timedelta(days=config.days)
    for table in ACTIVITY_TABLES:
        for event in datasets[table].to_dict("records"):
            event_id, employee_id = event["event_id"], event["employee_id"]
            session_id, device = event["session_id"], event["device_id"]
            check(valid_id(event_id) and event_id not in events, "Invalid or duplicate event ID.")
            check(employee_id in employees and valid_id(session_id) and valid_id(device),
                  "Invalid employee, session or device reference.")
            check(device_owners.setdefault(device, employee_id) == employee_id, "Device belongs to multiple employees.")
            recorded = event["timestamp"]
            check(UTC_FORMAT.fullmatch(recorded) and start <= datetime.fromisoformat(recorded) < end,
                  "Event timestamp falls outside the simulation or lacks the UTC format.")
            events[event_id] = (table, event)
            sessions[session_id].append((table, event))
            if table == "file_logs":
                file_id, classification, size = event["file_id"], event["classification"], event["file_size_bytes"]
                repository = event["repository"]
                check(valid_id(file_id) and classification in CLASSIFICATIONS and size > 0, "Invalid file metadata.")
                metadata = (repository, classification, size)
                check(catalog.setdefault(file_id, metadata) == metadata, "File metadata changed between events.")
                check(event["action"] in {"read", "write"} and event["outcome"] == "success",
                      "Invalid file operation.")
                check(repository in allowed[employee_id] and CLASSIFICATIONS.index(classification)
                      <= CLASSIFICATIONS.index(employees[employee_id]["clearance_level"]), "File access exceeds permissions.")

    for rows in sessions.values():
        check(len({(event["employee_id"], event["device_id"]) for _, event in rows}) == 1,
              "Session changed employee or device.")
        auth = [event for table, event in rows if table == "auth_logs"]
        check(all(row["source_zone"] in {"office", "remote"} for row in auth)
              and len({(row["device_managed"], row["source_zone"]) for row in auth}) == 1,
              "Inconsistent session device or source zone.")
        primary = employees[auth[0]["employee_id"]]["primary_device_id"]
        check(auth[0]["device_managed"] == (auth[0]["device_id"] == primary), "Invalid device management status.")
        login = [e["timestamp"] for e in auth if (e["action"], e["outcome"]) == ("login", "success")]
        logout = [e["timestamp"] for e in auth if (e["action"], e["outcome"]) == ("logout", "success")]
        failures = [e["timestamp"] for e in auth if (e["action"], e["outcome"]) == ("login", "failure")]
        check(len(login) == len(logout) == 1 and len(auth) == 2 + len(failures)
              and login[0] < logout[0] and all(when < login[0] for when in failures),
              "Invalid authentication sequence.")
        first_reads = {}
        for table, event in sorted(rows, key=lambda row: row[1]["timestamp"]):
            if table == "auth_logs":
                continue
            when = event["timestamp"]
            check(login[0] <= when < logout[0], "Activity outside the authenticated session.")
            if table == "file_logs" and event["action"] == "read":
                first_reads.setdefault(event["file_id"], when)
            if table not in {"network_logs", "email_logs"}:
                continue
            if table == "email_logs":
                file_id, size = event["attachment_file_id"], event["attachment_size_bytes"]
                host, host_type = event["recipient_domain"], event["recipient_type"]
                check(bool(file_id) == bool(size) and size <= MAX_EMAIL_BYTES, "Invalid attachment size.")
            else:
                file_id, size = event["file_id"], event["bytes_sent"]
                host, host_type = event["destination_host"], event["destination_type"]
            expected_type = "internal" if host == CORPORATE_DOMAIN or host.endswith(f".{CORPORATE_DOMAIN}") else "external"
            check(host.endswith(".example") and host_type == expected_type, "Invalid destination.")
            if file_id:
                check(file_id in first_reads and first_reads[file_id] < when and catalog[file_id][2] == size,
                      "Transfer has no preceding matching file read or has inconsistent size.")
            approval = event["approval_ref"]
            check(not approval or (file_id and valid_id(approval)), "Invalid approval reference.")

    incidents = defaultdict(list)
    labeled_event_ids = set()
    for label in datasets["ground_truth"].to_dict("records"):
        event_id = label["event_id"]
        check(event_id in events and event_id not in labeled_event_ids, "Invalid or repeated ground truth event reference.")
        check(valid_id(label["incident_id"]) and label["scenario_type"] in config.scenarios,
              "Invalid ground truth incident.")
        check(label["employee_id"] == events[event_id][1]["employee_id"], "Ground truth employee mismatch.")
        labeled_event_ids.add(event_id)
        incidents[label["incident_id"]].append(label)
    counts = Counter()
    raw_ids = set(events) | set(sessions) | set(device_owners) | set(catalog)
    check(not incidents.keys() & raw_ids, "Incident identifiers leaked into raw entity identifiers.")
    hidden_values = set(incidents) | set(SCENARIOS)
    for table in ("employees", *ACTIVITY_TABLES):
        for column in datasets[table].select_dtypes(include=["str"]).columns:
            check(not datasets[table][column].isin(hidden_values).any(), "Ground truth values leaked into raw data.")
    for labels in incidents.values():
        linked = [events[label["event_id"]] for label in labels]
        times = [event["timestamp"] for _, event in linked]
        windows = {(row["scenario_type"], row["employee_id"], row["incident_start"], row["incident_end"])
                   for row in labels}
        check(len(windows) == 1, "Inconsistent incident metadata.")
        scenario, _, window_start, window_end = next(iter(windows))
        check((window_start, window_end) == (min(times), max(times)), "Incorrect incident window.")
        related = defaultdict(list)
        for table, event in linked:
            related[event["session_id"]].append((table, event))
        for evidence in related.values():
            tables = {table for table, _ in evidence}
            check({"auth_logs", "file_logs", "network_logs"} <= tables, "Incident lacks correlated evidence.")
            check(any(table == "auth_logs" and event["action"] == "login" and event["outcome"] == "success"
                      for table, event in evidence), "Incident lacks a successful login.")
            read_ids = {event["file_id"] for table, event in evidence
                        if table == "file_logs" and event["action"] == "read" and event["classification"] == "confidential"}
            for table, event in evidence:
                if table == "network_logs":
                    check(event["file_id"] in read_ids, "Incident transfer does not link to its confidential read.")
                if table == "email_logs":
                    check(event["attachment_file_id"] in read_ids, "Incident email does not link to its confidential read.")
        counts[scenario] += 1
    check(counts == Counter({name: config.incidents_per_scenario for name in config.scenarios}),
          "Incident totals do not match the requested scenario counts.")
