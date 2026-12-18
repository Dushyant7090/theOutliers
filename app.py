from collections import Counter
from datetime import timedelta
import os
from pathlib import Path
from threading import Lock

from flask import Flask, jsonify, request, send_from_directory

from detection.evaluation import evaluate
from detection.investigations import Investigations
from detection.model import load_model, save_model, train
from detection.pipeline import DetectionRun, run_detection
from detection.preprocess import RAW_TABLES, load_activity, preprocess
from detection.rules import load_settings
from email_security.api import register as register_email
from live_portal import register_live
from simulator.config import SimulationConfig
from simulator.generate import generate
from simulator.validation import csv_path


PROJECT = Path(__file__).resolve().parent


def dashboard_overview(run: DetectionRun) -> dict:
    activity = run.activity
    linked = {event_id for incident in run.incidents.values() for event_id in incident["evidenceIds"]}
    totals = Counter(event.day for event in activity.events.values())
    detected_totals = Counter(activity.events[event_id].day for event_id in linked)
    volume = Counter()
    detected_volume = Counter()
    destinations = Counter()
    transfer_counts = Counter()
    for transfer in activity.transfers:
        volume[transfer.event.day] += transfer.size
        if transfer.event.id in run.transfer_ids:
            detected_volume[transfer.event.day] += transfer.size
            transfer_counts[transfer.event.day] += 1
            destinations[transfer.destination] += transfer.size
    start, end = min(totals), max(totals)
    dates = (start + timedelta(days=offset) for offset in range((end - start).days + 1))
    return {
        "synthetic": True, "dateStart": start.isoformat(), "dateEnd": end.isoformat(), "counts": activity.counts,
        "totalEvents": len(activity.events), "totalIncidents": len(run.incidents), "scannedAt": run.scanned_at,
        "totalIncidentBytes": sum(detected_volume.values()),
        "destinations": [{"host": host, "bytes": size} for host, size in destinations.most_common()],
        "series": [{"date": day.isoformat(), "events": totals[day], "incidentEvents": detected_totals[day],
                    "outboundBytes": volume[day], "incidentBytes": detected_volume[day],
                    "incidentTransfers": transfer_counts[day]} for day in dates],
        "incidents": [{key: value for key, value in incident.items() if key not in {"events", "evidenceIds", "transferIds"}}
                      for incident in sorted(run.incidents.values(), key=lambda item: (-item["risk"], item["start"], item["id"]))],
    }


def create_app(data_dir: Path | None = None, model_dir: Path | None = None, email_dir: Path | None = None) -> Flask:
    app = Flask(__name__, static_folder=None)
    default = PROJECT / "data"
    configured = data_dir or os.environ.get("FTO_DATA_DIR")
    explicit_model = os.environ.get("FTO_MODEL_PATH")
    settings_path = os.environ.get("FTO_DETECTION_SETTINGS")
    model_dir = model_dir or default / "detection"
    workflow = Investigations(model_dir / "investigations.sqlite3")
    dist = PROJECT / "frontend" / "dist"
    candidates = {"sample": ("Demo sample", default / "sample"), "default": ("Default simulation", default),
                  "testing": ("Testing dataset", default / "testing"), "fresh": ("Fresh evaluation dataset", default / "fresh")}
    datasets = {key: (label, path) for key, (label, path) in candidates.items()
                if all(csv_path(path, table).is_file() for table in RAW_TABLES)}
    active = "default" if "default" in datasets else "sample"
    if configured:
        datasets["configured"] = ("Selected dataset", Path(configured))
        active = "configured"
    cache = {}
    lock = Lock()

    def scan(force=False, dataset=None):
        name = dataset or request.args.get("dataset", active)
        if name not in datasets:
            raise FileNotFoundError("Requested raw dataset is unavailable.")
        directory = datasets[name][1]
        with lock:
            if force or name not in cache:
                activity = load_activity(directory)
                if explicit_model:
                    model = load_model(Path(explicit_model))
                else:
                    # Generate a separate, strictly earlier normal-only baseline for standalone dashboard use.
                    target = model_dir / f"dashboard-v1-{activity.first_day}.json"
                    if target.is_file():
                        model = load_model(target)
                    else:
                        normal = generate(SimulationConfig(employees=40, days=28, seed=1729, scenarios=(),
                                                           start_date=activity.first_day - timedelta(days=28)))
                        model = train(preprocess(normal))
                        save_model(model, target)
                settings = load_settings(Path(settings_path) if settings_path else None)
                cache[name] = run_detection(activity, model, settings)
            return cache[name], directory, name

    @app.errorhandler(FileNotFoundError)
    def missing_data(_error):
        return jsonify(error="Dataset or model unavailable. Check that the selected dataset has all five raw CSVs."), 503

    @app.errorhandler(ValueError)
    def invalid_data(error):
        return jsonify(error=str(error)), 422

    @app.get("/api/datasets")
    def list_datasets():
        return jsonify(default=active, options=[{"id": key, "label": label} for key, (label, _) in datasets.items()])

    @app.get("/api/overview")
    @app.post("/api/detect")
    def overview():
        result, _, name = scan(force=request.method == "POST")
        return jsonify(dict(dashboard_overview(result), dataset=name))

    @app.get("/api/incidents/<incident_id>")
    def incident(incident_id):
        result, directory, _ = scan()
        entry = result.incidents.get(incident_id)
        if not entry:
            return jsonify(error="Incident not found."), 404
        return jsonify(dict(entry, investigation=workflow.get(workflow_key(directory, entry))))

    def workflow_key(directory, entry):
        return "\n".join((str(directory.resolve()), entry["id"], entry["start"]))

    @app.put("/api/incidents/<incident_id>/investigation")
    def save_investigation(incident_id):
        result, directory, _ = scan()
        entry = result.incidents.get(incident_id)
        if not entry:
            return jsonify(error="Incident not found."), 404
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            raise ValueError("Provide investigation status, notes and conclusion.")
        return jsonify(workflow.save(workflow_key(directory, entry), payload))

    @app.get("/api/incidents/<incident_id>/report")
    def investigation_report(incident_id):
        result, directory, _ = scan()
        entry = result.incidents.get(incident_id)
        if not entry:
            return jsonify(error="Incident not found."), 404
        response = jsonify(dict(entry, investigation=workflow.get(workflow_key(directory, entry)), synthetic=True))
        response.headers["Content-Disposition"] = f'attachment; filename="fto-investigation-{incident_id}.json"'
        return response

    @app.get("/api/evaluation")
    def evaluation():
        result, directory, _ = scan()
        return jsonify(evaluate(result, directory))

    @app.get("/")
    def index():
        if not (dist / "index.html").is_file():
            return "Build the dashboard with npm --prefix frontend install and npm --prefix frontend run build.", 503
        response = send_from_directory(dist, "index.html")
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'"
        )
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get("/assets/<path:asset>")
    def assets(asset):
        return send_from_directory(dist / "assets", asset)

    def related_lookup(link):
        dataset = link.get("dataset")
        if not isinstance(dataset, str) or dataset not in datasets:
            return None
        result, _, _ = scan(dataset=dataset)
        incident = result.incidents.get(link.get("incident_id", ""))
        event = result.activity.events.get(link.get("event_id", ""))
        if not incident or not event or event.id not in incident["evidenceIds"]:
            return None
        employee = result.activity.employees[event.row["employee_id"]]
        if employee["email"].casefold() != str(link.get("recipient", "")).casefold():
            return None
        return {"dataset": dataset, "incident_id": incident["id"], "title": incident["title"],
                "event_id": event.id, "basis": "A configured activity observation references these exact email bytes and this evidence event."}

    register_email(app, email_dir or Path(os.environ.get("FTO_EMAIL_DIR", default / "email")), workflow, related_lookup)
    register_live(app, [PROJECT / "corporate-portal" / "backend" / "src" / "employees.json",
                        default / "raw" / "employees.csv", default / "sample" / "raw" / "employees.csv"],
                  database=os.environ.get("FTO_LIVE_DB") or model_dir / "live.sqlite3")
    return app
