from collections import Counter
from functools import lru_cache
import os
from pathlib import Path

from flask import Flask, jsonify, send_from_directory
import pandas as pd

from simulator.config import OFFICE_TZ
from simulator.normal_activity import ACTIVITY_TABLES
from simulator.validation import SCHEMAS, csv_path, read_csv


PROJECT = Path(__file__).resolve().parent
TITLES = {
    "insider_data_leakage": "Insider data leakage",
    "account_compromise": "Account compromise",
    "unauthorized_external_email": "Unauthorized external email",
    "large_confidential_transfer": "Large confidential transfer",
    "repeated_suspicious_transfers": "Repeated suspicious transfers",
}
TABLE_NAMES = dict(zip(ACTIVITY_TABLES, ("Authentication", "File access", "Network", "Email")))


def outbound_bytes(table, event):
    if table == "network_logs" and event["destination_type"] == "external":
        return event["bytes_sent"]
    if table == "email_logs" and event["recipient_type"] == "external":
        return event["attachment_size_bytes"]
    return 0


def load_dashboard(root: Path):
    frames = {table: read_csv(root, table) for table in SCHEMAS}
    staff = {item["employee_id"]: item for item in frames["employees"].to_dict("records")}
    labeled = set(frames["ground_truth"]["event_id"])
    linked = {}
    totals = Counter()
    labeled_totals = Counter()
    daily_bytes = Counter()
    daily_labeled_bytes = Counter()
    for table in ACTIVITY_TABLES:
        frame = frames[table]
        days = pd.to_datetime(frame["timestamp"], utc=True).dt.tz_convert(OFFICE_TZ).dt.strftime("%Y-%m-%d")
        totals.update(days)
        for day, event in zip(days, frame.to_dict("records")):
            sent = outbound_bytes(table, event)
            daily_bytes[day] += sent
            if event["event_id"] in labeled:
                linked[event["event_id"]] = dict(event, table=table, category=TABLE_NAMES[table])
                labeled_totals[day] += 1
                daily_labeled_bytes[day] += sent

    incidents = {}
    for incident_id, rows in frames["ground_truth"].groupby("incident_id", sort=False):
        entry = rows.iloc[0]
        employee = staff[entry["employee_id"]]
        events = sorted((linked[event_id] for event_id in rows["event_id"]), key=lambda event: event["timestamp"])
        destinations = list(dict.fromkeys(
            event.get("recipient_domain") or event.get("destination_host")
            for event in events if outbound_bytes(event["table"], event)
        ))
        incidents[incident_id] = {
            "id": incident_id, "scenario": entry["scenario_type"], "title": TITLES[entry["scenario_type"]],
            "start": entry["incident_start"], "end": entry["incident_end"],
            "employee": {key: employee[key] for key in ("employee_id", "display_name", "department", "role", "clearance_level")},
            "events": events, "eventCount": len(events), "destinations": destinations,
            "bytes": sum(outbound_bytes(event["table"], event) for event in events),
            "sessionCount": len({event["session_id"] for event in events}),
        }
    date_range = pd.date_range(min(totals), max(totals)).strftime("%Y-%m-%d") if totals else []
    overview = {
        "synthetic": True,
        "dateStart": min(totals, default=None),
        "dateEnd": max(totals, default=None),
        "counts": {table: len(frame) for table, frame in frames.items()},
        "totalEvents": sum(totals.values()),
        "totalIncidents": len(incidents),
        "totalIncidentBytes": sum(daily_labeled_bytes.values()),
        "series": [{"date": day, "events": totals[day], "incidentEvents": labeled_totals[day],
                    "outboundBytes": daily_bytes[day], "incidentBytes": daily_labeled_bytes[day]}
                   for day in date_range],
        "incidents": [{key: value for key, value in incident.items() if key != "events"}
                      for incident in sorted(incidents.values(), key=lambda item: (item["start"], item["id"]), reverse=True)],
    }
    return overview, incidents


def create_app(data_dir: Path | None = None) -> Flask:
    app = Flask(__name__, static_folder=None)
    if data_dir is None:
        configured = os.environ.get("FTO_DATA_DIR")
        default = PROJECT / "data"
        data_dir = Path(configured) if configured else (
            default if all(csv_path(default, table).is_file() for table in SCHEMAS) else default / "sample"
        )
    root = Path(data_dir)
    dist = PROJECT / "frontend" / "dist"

    @lru_cache(maxsize=1)
    def data():
        return load_dashboard(root)

    @app.errorhandler(FileNotFoundError)
    def missing_data(_error):
        return jsonify(error="Dataset unavailable. Generate all six CSVs and restart the Flask server."), 503

    @app.get("/api/overview")
    def overview():
        return jsonify(data()[0])

    @app.get("/api/incidents/<incident_id>")
    def incident(incident_id):
        entry = data()[1].get(incident_id)
        return jsonify(entry) if entry else (jsonify(error="Incident not found."), 404)

    @app.get("/")
    def index():
        if not (dist / "index.html").is_file():
            return "Build the dashboard with npm --prefix frontend install and npm --prefix frontend run build.", 503
        return send_from_directory(dist, "index.html")

    @app.get("/assets/<path:asset>")
    def assets(asset):
        return send_from_directory(dist / "assets", asset)

    return app
