from dataclasses import dataclass
from datetime import datetime
import json
from pathlib import Path

import pandas as pd

from simulator.email_messages import AUTH_RESULTS, DIRECTIONS, EMAIL_SCHEMAS, INTERACTION_ACTIONS, email_csv_path
from simulator.validation import read_csv


@dataclass
class EmailDataset:
    employees: dict[str, dict]
    employees_by_email: dict[str, dict]
    messages: list[dict]
    interactions: list[dict]
    interactions_by_message: dict[str, list[dict]]
    counts: dict[str, int]


def _parse_json_list(raw: str, field: str) -> list:
    if raw == "":
        return []
    value = json.loads(raw)
    if not isinstance(value, list):
        raise ValueError(f"{field} must be a JSON list.")
    return value


def load_email_dataset(root: Path) -> EmailDataset:
    """Load raw email messages, interactions (if present), and employee directory without touching evaluation labels."""
    root = Path(root)
    messages_path = email_csv_path(root, "email_messages")
    if not messages_path.is_file():
        raise FileNotFoundError(f"Missing email dataset: {messages_path}")

    employees_df = read_csv(root, "employees")
    employees = {row["employee_id"]: row for row in employees_df.to_dict("records")}
    by_email = {row["email"].strip().lower(): row for row in employees.values()}

    msg_df = pd.read_csv(messages_path, dtype=str, keep_default_na=False, encoding="utf-8-sig")
    expected_cols = EMAIL_SCHEMAS["email_messages"]
    if tuple(msg_df.columns) != expected_cols:
        raise ValueError(f"{messages_path}: unexpected columns in email_messages.csv.")

    messages = []
    seen_ids = set()
    for idx, row in enumerate(msg_df.to_dict("records"), start=2):
        mid = row["message_id"].strip()
        if not mid or mid in seen_ids:
            raise ValueError(f"{messages_path}:{idx}: missing or duplicate message_id.")
        seen_ids.add(mid)
        try:
            when = datetime.fromisoformat(row["timestamp"])
        except ValueError as error:
            raise ValueError(f"{messages_path}:{idx}: invalid timestamp.") from error
        if when.tzinfo is None:
            raise ValueError(f"{messages_path}:{idx}: timestamp requires timezone offset.")
        direction = row["direction"].strip().lower()
        if direction not in DIRECTIONS:
            raise ValueError(f"{messages_path}:{idx}: invalid direction {direction!r}.")
        spf = (row["spf_result"] or "none").strip().lower()
        dkim = (row["dkim_result"] or "none").strip().lower()
        dmarc = (row["dmarc_result"] or "none").strip().lower()
        if any(val not in AUTH_RESULTS for val in (spf, dkim, dmarc)):
            raise ValueError(f"{messages_path}:{idx}: invalid authentication result.")
        urls = _parse_json_list(row["urls"], "urls")
        att_names = _parse_json_list(row["attachment_names"], "attachment_names")
        att_types = _parse_json_list(row["attachment_types"], "attachment_types")
        att_sizes = [int(v) for v in _parse_json_list(row["attachment_sizes"], "attachment_sizes")]
        if not (len(att_names) == len(att_types) == len(att_sizes)):
            raise ValueError(f"{messages_path}:{idx}: mismatched attachment metadata lengths.")
        emp_id = row["employee_id"].strip()
        if emp_id and emp_id not in employees:
            raise ValueError(f"{messages_path}:{idx}: unknown employee_id {emp_id!r}.")
        messages.append({
            "message_id": mid,
            "timestamp": row["timestamp"].strip(),
            "parsed_time": when,
            "sender_name": row["sender_name"].strip(),
            "sender_email": row["sender_email"].strip().lower(),
            "recipient_email": row["recipient_email"].strip().lower(),
            "employee_id": emp_id,
            "direction": direction,
            "reply_to": row["reply_to"].strip().lower(),
            "subject": row["subject"],
            "body": row["body"],
            "urls": [str(u).strip() for u in urls],
            "attachment_names": [str(n).strip() for n in att_names],
            "attachment_types": [str(t).strip().lower() for t in att_types],
            "attachment_sizes": att_sizes,
            "spf_result": spf,
            "dkim_result": dkim,
            "dmarc_result": dmarc,
            "auth_source": "simulated_telemetry",
        })

    interactions = []
    by_message: dict[str, list[dict]] = {}
    inter_path = email_csv_path(root, "email_interactions")
    if inter_path.is_file():
        inter_df = pd.read_csv(inter_path, dtype=str, keep_default_na=False, encoding="utf-8-sig")
        if tuple(inter_df.columns) != EMAIL_SCHEMAS["email_interactions"]:
            raise ValueError(f"{inter_path}: unexpected columns in email_interactions.csv.")
        for idx, row in enumerate(inter_df.to_dict("records"), start=2):
            when = datetime.fromisoformat(row["timestamp"])
            if row["message_id"] not in seen_ids or row["action"] not in INTERACTION_ACTIONS:
                raise ValueError(f"{inter_path}:{idx}: invalid interaction message_id or action.")
            entry = dict(row, parsed_time=when)
            interactions.append(entry)
            by_message.setdefault(row["message_id"], []).append(entry)

    counts = {
        "employees": len(employees),
        "email_messages": len(messages),
        "email_interactions": len(interactions),
    }
    return EmailDataset(employees, by_email, messages, interactions, by_message, counts)
