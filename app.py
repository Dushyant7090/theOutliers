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
from phishing.classifier import load_text_classifier
from phishing.email_parser import MAX_EML_BYTES
from phishing.evaluation import evaluate_phishing_run
from phishing.ingestion import load_email_dataset
from phishing.pipeline import (
    PhishingRun, analyze_eml_upload, analyze_manual_payload,
    ensure_default_classifier, run_phishing_detection,
)
from phishing.rules import PhishingSettings
from simulator.config import SimulationConfig
from simulator.email_messages import email_csv_path
from simulator.generate import generate
from simulator.validation import csv_path, read_csv


PROJECT = Path(__file__).resolve().parent
IMPERSONATION_CATEGORIES = {
    "executive_impersonation", "trusted_domain_impersonation", "auth_spoofing", "reply_to_mismatch",
}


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


def _email_summary_item(item: dict) -> dict:
    return {
        "message_id": item["message_id"],
        "timestamp": item["timestamp"],
        "direction": item["direction"],
        "employee_id": item["employee_id"],
        "sender": item["sender"],
        "recipient": item["recipient"],
        "subject": item["subject"],
        "suspected_threat_category": item["suspected_threat_category"],
        "threat_label": item["threat_label"],
        "is_suspicious": item["is_suspicious"],
        "risk_score": item["risk_score"],
        "severity": item["severity"],
        "nlp_score": item["nlp_score"],
        "short_explanation": item["detection_explanations"][0] if item["detection_explanations"] else "No suspicious indicators triggered.",
        "suspicious_indicators": item["suspicious_indicators"],
        "has_correlated_leak": bool(item.get("correlated_leaks")),
        "correlated_leak_ids": [c["leak_incident_id"] for c in item.get("correlated_leaks", [])],
    }


def email_dashboard_overview(run: PhishingRun, *, include_benign: bool = False) -> dict:
    suspicious = [run.results[mid] for mid in run.suspicious_ids]
    impersonations = [
        item for item in suspicious
        if item["suspected_threat_category"] in IMPERSONATION_CATEGORIES
        or any(r["rule_id"] in {"employee_display_name_impersonation", "lookalike_domain", "unicode_idn_spoofing", "corporate_identity_mismatch"}
               for r in item["triggered_rules"])
    ]
    high_or_critical = sum(1 for item in suspicious if item["severity"] in {"High", "Critical"})
    correlated_emails = sum(1 for item in suspicious if item.get("correlated_leaks"))
    severity_counts = Counter(item["severity"] for item in suspicious)
    threat_counts = Counter(item["suspected_threat_category"] for item in suspicious)

    items = [run.results[mid] for mid in run.ordered_ids] if include_benign else suspicious
    if include_benign:
        items = items[:250]

    total = len(run.results)
    summary = (
        f"Analyzed {total:,} corporate emails without evaluation labels: flagged {len(suspicious)} suspicious messages "
        f"({len(impersonations)} potential impersonation attempts, {high_or_critical} High/Critical priority), "
        f"with {correlated_emails} phishing incident(s) linked by recorded interactions to potential data leaks."
        if suspicious else f"Analyzed {total:,} corporate emails and found no suspicious phishing or impersonation indicators."
    )
    return {
        "available": True,
        "synthetic": True,
        "scannedAt": run.scanned_at,
        "modelInfo": run.model_info,
        "counts": {
            "totalEmails": total,
            "suspiciousEmails": len(suspicious),
            "impersonationAttempts": len(impersonations),
            "criticalAndHigh": high_or_critical,
            "correlatedWithLeaks": correlated_emails,
            "interactions": run.dataset.counts["email_interactions"],
        },
        "severityBreakdown": {level: severity_counts.get(level, 0) for level in ("Critical", "High", "Medium", "Low")},
        "threatBreakdown": dict(threat_counts),
        "summary": summary,
        "emails": [_email_summary_item(item) for item in items],
        "correlations": run.correlation["correlations"],
    }


def create_app(data_dir: Path | None = None, model_dir: Path | None = None) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX_EML_BYTES + 64 * 1024
    default = PROJECT / "data"
    configured = data_dir or os.environ.get("FTO_DATA_DIR")
    explicit_model = os.environ.get("FTO_MODEL_PATH")
    explicit_phishing_model = os.environ.get("FTO_PHISHING_MODEL_PATH")
    settings_path = os.environ.get("FTO_DETECTION_SETTINGS")
    phishing_settings_path = os.environ.get("FTO_PHISHING_SETTINGS")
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
    phishing_cache = {}
    lock = Lock()

    def resolve_dataset_name():
        name = request.args.get("dataset", active)
        if name not in datasets:
            raise FileNotFoundError("Requested raw dataset is unavailable.")
        return name, datasets[name][1]

    def scan(force=False):
        name, directory = resolve_dataset_name()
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
                phishing_cache.pop(name, None)
            return cache[name], directory, name

    def get_phishing_classifier(directory: Path):
        if explicit_phishing_model:
            return load_text_classifier(Path(explicit_phishing_model))
        employees_df = read_csv(directory, "employees")
        return ensure_default_classifier(model_dir / "phishing_model.joblib", employees_df)

    def scan_emails(force=False):
        name, directory = resolve_dataset_name()
        if not email_csv_path(directory, "email_messages").is_file():
            return None, directory, name
        leak_run, _, _ = scan(force=False)
        with lock:
            if force or name not in phishing_cache:
                email_ds = load_email_dataset(directory)
                classifier = get_phishing_classifier(directory)
                settings = PhishingSettings.from_json(Path(phishing_settings_path) if phishing_settings_path else None)
                phishing_cache[name] = run_phishing_detection(email_ds, classifier, leak_run=leak_run, settings=settings)
            return phishing_cache[name], directory, name

    @app.errorhandler(FileNotFoundError)
    def missing_data(_error):
        return jsonify(error="Dataset or model unavailable. Check that the selected dataset has all required raw CSVs."), 503

    @app.errorhandler(ValueError)
    def invalid_data(error):
        return jsonify(error=str(error)), 422

    @app.errorhandler(413)
    def payload_too_large(_error):
        return jsonify(error=f"Uploaded file exceeds the {MAX_EML_BYTES // (1024 * 1024)} MiB size limit."), 413

    @app.get("/api/datasets")
    def list_datasets():
        return jsonify(
            default=active,
            options=[
                {
                    "id": key,
                    "label": label,
                    "hasEmails": email_csv_path(path, "email_messages").is_file(),
                }
                for key, (label, path) in datasets.items()
            ],
        )

    @app.get("/api/overview")
    @app.post("/api/detect")
    def overview():
        result, _, name = scan(force=request.method == "POST")
        payload = dict(dashboard_overview(result), dataset=name)
        if email_csv_path(datasets[name][1], "email_messages").is_file():
            prun, _, _ = scan_emails(force=request.method == "POST")
            if prun:
                payload["correlatedLeakIds"] = list(prun.correlation["by_leak"].keys())
                for inc in payload["incidents"]:
                    inc["correlatedEmailCount"] = len(prun.correlation["by_leak"].get(inc["id"], []))
        return jsonify(payload)

    @app.get("/api/incidents/<incident_id>")
    def incident(incident_id):
        result, directory, _ = scan()
        entry = result.incidents.get(incident_id)
        if not entry:
            return jsonify(error="Incident not found."), 404
        correlated_emails = []
        if email_csv_path(directory, "email_messages").is_file():
            prun, _, _ = scan_emails()
            if prun:
                correlated_emails = prun.correlation["by_leak"].get(incident_id, [])
        return jsonify(dict(
            entry,
            investigation=workflow.get(workflow_key(directory, entry)),
            correlatedEmails=correlated_emails,
        ))

    def workflow_key(directory, entry):
        return "\n".join((str(directory.resolve()), entry["id"], entry["start"]))

    def email_workflow_key(directory, message_id):
        return "\n".join((str(directory.resolve()), "email", message_id))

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

    # --- Checkpoint 2: Email Security APIs ---

    @app.get("/api/emails/datasets")
    def list_email_datasets():
        return jsonify(
            default=active,
            options=[
                {"id": key, "label": label, "available": email_csv_path(path, "email_messages").is_file()}
                for key, (label, path) in datasets.items()
            ],
        )

    @app.get("/api/emails/overview")
    @app.post("/api/emails/detect")
    def emails_overview():
        prun, _, name = scan_emails(force=request.method == "POST")
        if prun is None:
            return jsonify(available=False, dataset=name, reason="Selected dataset does not include raw/email_messages.csv.")
        include_benign = request.args.get("include_benign") == "1"
        return jsonify(dict(email_dashboard_overview(prun, include_benign=include_benign), dataset=name))

    @app.get("/api/emails/impersonations")
    def email_impersonations():
        prun, _, name = scan_emails()
        if prun is None:
            return jsonify(available=False, dataset=name, impersonations=[])
        items = [
            _email_summary_item(prun.results[mid])
            for mid in prun.suspicious_ids
            if prun.results[mid]["suspected_threat_category"] in IMPERSONATION_CATEGORIES
            or any(r["rule_id"] in {"employee_display_name_impersonation", "lookalike_domain", "unicode_idn_spoofing", "corporate_identity_mismatch"}
                   for r in prun.results[mid]["triggered_rules"])
        ]
        return jsonify(available=True, dataset=name, count=len(items), impersonations=items)

    @app.get("/api/emails/correlations")
    def email_correlations():
        prun, _, name = scan_emails()
        if prun is None:
            return jsonify(available=False, dataset=name, correlations=[])
        return jsonify(
            available=True,
            dataset=name,
            correlations=prun.correlation["correlations"],
            rejectedCount=len(prun.correlation["rejected_candidates"]),
        )

    @app.get("/api/emails/evaluation")
    def email_evaluation():
        prun, directory, _ = scan_emails()
        if prun is None:
            return jsonify({"available": False})
        return jsonify(evaluate_phishing_run(list(prun.results.values()), directory))

    @app.get("/api/emails/<message_id>")
    def email_detail(message_id):
        prun, directory, _ = scan_emails()
        if prun is None:
            return jsonify(error="Email dataset unavailable."), 503
        entry = prun.results.get(message_id)
        if not entry:
            return jsonify(error="Email message not found."), 404
        return jsonify(dict(entry, investigation=workflow.get(email_workflow_key(directory, message_id))))

    @app.put("/api/emails/<message_id>/investigation")
    def save_email_investigation(message_id):
        prun, directory, _ = scan_emails()
        if prun is None:
            return jsonify(error="Email dataset unavailable."), 503
        if message_id not in prun.results:
            return jsonify(error="Email message not found."), 404
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            raise ValueError("Provide investigation status, notes and conclusion.")
        return jsonify(workflow.save(email_workflow_key(directory, message_id), payload))

    @app.get("/api/emails/<message_id>/report")
    def email_investigation_report(message_id):
        prun, directory, _ = scan_emails()
        if prun is None:
            return jsonify(error="Email dataset unavailable."), 503
        entry = prun.results.get(message_id)
        if not entry:
            return jsonify(error="Email message not found."), 404
        response = jsonify(dict(entry, investigation=workflow.get(email_workflow_key(directory, message_id)), synthetic=True))
        response.headers["Content-Disposition"] = f'attachment; filename="fto-email-{message_id}.json"'
        return response

    @app.post("/api/emails/analyze")
    def analyze_manual_email():
        _, directory = resolve_dataset_name()
        classifier = get_phishing_classifier(directory)
        settings = PhishingSettings.from_json(Path(phishing_settings_path) if phishing_settings_path else None)
        if "file" in request.files:
            upload = request.files["file"]
            filename = (upload.filename or "").lower()
            if filename and not filename.endswith(".eml"):
                raise ValueError("Upload a valid .eml file.")
            raw_bytes = upload.read(MAX_EML_BYTES + 1)
            if len(raw_bytes) > MAX_EML_BYTES:
                raise ValueError(f"Uploaded .eml file exceeds the {MAX_EML_BYTES // (1024 * 1024)} MiB size limit.")
            return jsonify(analyze_eml_upload(raw_bytes, directory, classifier, settings))
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            raise ValueError("Provide email fields as JSON or upload an .eml file.")
        return jsonify(analyze_manual_payload(payload, directory, classifier, settings))

    @app.get("/")
    def index():
        if not (dist / "index.html").is_file():
            return "Build the dashboard with npm --prefix frontend install and npm --prefix frontend run build.", 503
        return send_from_directory(dist, "index.html")

    @app.get("/assets/<path:asset>")
    def assets(asset):
        return send_from_directory(dist / "assets", asset)

    return app
