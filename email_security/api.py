from contextlib import closing
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from threading import Lock
from uuid import uuid4

from flask import Blueprint, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

from .analysis import DEFAULT_SETTINGS, address, analyze, domain
from .classifier import Classifier
from .parsing import MAX_BYTES, parse_email


def register(app, directory, workflow, related_lookup):
    api = Blueprint("email_security", __name__, url_prefix="/api/email")
    directory = Path(directory)
    model_path = directory / "model.json"
    settings_path = os.environ.get("FTO_EMAIL_SETTINGS")
    settings = DEFAULT_SETTINGS if not settings_path else {
        **DEFAULT_SETTINGS, **json.loads(Path(settings_path).read_text(encoding="utf-8"))
    }
    if (not 0 < settings["suspicious"] <= settings["likely_phishing"] <= 100
            or not settings["suspicious"] <= settings["high"] <= settings["critical"] <= 100
            or not 0 <= settings["model_points"] <= 100 or set(settings["caps"]) != set(DEFAULT_SETTINGS["caps"])
            or any(not 0 <= cap <= 100 for cap in settings["caps"].values())):
        raise ValueError("Invalid email scoring thresholds or group caps.")
    link_path = os.environ.get("FTO_EMAIL_ACTIVITY_LINKS")
    lock = Lock()
    cache = {"mtime": None, "model": None, "error": ""}

    def model():
        with lock:
            if not model_path.is_file():
                return None, "No trained content model is installed. Analyses use available static indicators."
            modified = model_path.stat().st_mtime_ns
            if modified != cache["mtime"]:
                try:
                    cache.update(model=Classifier.load(model_path), error="")
                except (ValueError, OSError, TypeError, KeyError):
                    cache.update(model=None, error="The content model could not be loaded.")
                cache["mtime"] = modified
            return cache["model"], cache["error"]

    def database():
        directory.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(directory / "analyses.sqlite3")
        connection.execute("CREATE TABLE IF NOT EXISTS history (id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
        return connection

    def configuration():
        with closing(database()) as connection:
            row = connection.execute("SELECT payload FROM config WHERE id=1").fetchone()
        return json.loads(row[0]) if row else {"domains": [], "employees": {}}

    def get_saved(identifier):
        with closing(database()) as connection:
            row = connection.execute("SELECT payload FROM history WHERE id=?", (identifier,)).fetchone()
        return json.loads(row[0]) if row else None

    def related(raw, message):
        if not raw or not link_path or not message["message_id"]:
            return None
        # Accept only an operator-maintained observation keyed to the exact original bytes.
        digest = hashlib.sha256(raw).hexdigest()
        entry = json.loads(Path(link_path).read_text(encoding="utf-8")).get(digest)
        if not isinstance(entry, dict) or entry.get("message_id") != message["message_id"]:
            return None
        if not address(message["recipient"]) or address(entry.get("recipient", "")) != address(message["recipient"]):
            return None
        return related_lookup(entry)

    def run(message, payload, raw=None):
        trained, reason = model()
        config = configuration()
        monitor = app.extensions.get("live_monitor")
        if monitor:
            for employee in monitor.directory.values():
                config["employees"].setdefault(employee["display_name"], employee["email"])
        result = analyze(message, config, trained, settings)
        if reason:
            result["model_notice"] = reason
        result.update(id=str(uuid4()), analyzed_at=datetime.now(UTC).isoformat(timespec="seconds"), message=message,
                      saved=payload.get("save") is True, related_activity=related(raw, message))
        if monitor:
            headers = payload.get("headers", "")
            if raw:
                headers = raw.replace(b"\r\n", b"\n").split(b"\n\n", 1)[0][:32000].decode("utf-8", "replace")
            result["targets"] = monitor.record_email(result, headers)
        if result["saved"]:
            if payload.get("save_body") is True:
                saved = result
            else:
                # Keep the requested result summary without text, URLs, header values, or quoted rule evidence.
                saved = {key: result[key] for key in ("id", "analyzed_at", "verdict", "risk", "severity", "category",
                                                     "nlp_score", "breakdown", "checks", "actions", "saved", "related_activity")}
                saved["message"] = {key: message[key] for key in ("subject", "sender", "sender_name")}
                saved["rules"] = [{key: item[key] for key in ("id", "explanation", "group", "points", "strength")}
                                  for item in result["rules"]]
            with closing(database()) as connection, connection:
                connection.execute("INSERT INTO history VALUES (?, ?)", (result["id"], json.dumps(saved)))
        return jsonify(result)

    @api.before_request
    def local_analysis():
        if request.method == "POST" and (request.remote_addr not in {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
                or request.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}
                or request.origin and request.origin != request.host_url.rstrip("/")):
            return jsonify(error="Email analysis requires the local FTO interface."), 403

    @api.after_request
    def private(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @api.errorhandler(RequestEntityTooLarge)
    def oversized(_error):
        return jsonify(error="Email submissions are limited to 2 MiB."), 413

    @api.post("/analyze")
    def pasted():
        request.max_content_length = MAX_BYTES + 16_384
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            raise ValueError("Provide an email as a JSON object.")
        if "raw" in payload:
            if not isinstance(payload["raw"], str):
                raise ValueError("Raw email must be text.")
            raw = payload["raw"].encode("utf-8")
            return run(parse_email(raw), payload, raw)
        return run(parse_email(fields=payload), payload)

    @api.post("/analyze-file")
    def uploaded():
        request.max_content_length = MAX_BYTES + 16_384
        uploaded = request.files.get("email")
        if not uploaded or not (uploaded.filename or "").lower().endswith(".eml"):
            raise ValueError("Choose an .eml file.")
        raw = uploaded.stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise RequestEntityTooLarge()
        return run(parse_email(raw), {key: request.form.get(key) == "true" for key in ("save", "save_body")}, raw)

    @api.get("/model-status")
    def status():
        fitted, reason = model()
        return jsonify(available=fitted is not None, backend=fitted.backend if fitted else None, message=reason)

    @api.get("/evaluation")
    def evaluation():
        report = directory / "evaluation.json"
        return jsonify(json.loads(report.read_text(encoding="utf-8")) if report.is_file() else {"available": False})

    @api.route("/configuration", methods=["GET", "PUT"])
    def trusted():
        if request.method == "GET":
            return jsonify(configuration())
        request.max_content_length = 32_768
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            raise ValueError("Provide trusted domains and an employee address directory.")
        domains, employees = payload.get("domains"), payload.get("employees")
        if (not isinstance(domains, list) or len(domains) > 100 or not all(isinstance(host, str) and domain(host) for host in domains)
                or not isinstance(employees, dict) or len(employees) > 300
                or not all(name.strip() and len(name) <= 200 and isinstance(value, str) and address(value)
                           for name, value in employees.items())):
            raise ValueError("Provide valid domain names and employee email addresses.")
        config = {"domains": sorted({domain(host) for host in domains}),
                  "employees": {name.strip(): address(value) for name, value in employees.items()}}
        with closing(database()) as connection, connection:
            connection.execute("INSERT OR REPLACE INTO config VALUES (1, ?)", (json.dumps(config),))
        return jsonify(config)

    @api.get("/history")
    def history():
        with closing(database()) as connection:
            rows = connection.execute("SELECT payload FROM history ORDER BY rowid DESC LIMIT 500").fetchall()
        items = []
        for (row,) in rows:
            entry = json.loads(row)
            items.append({key: entry[key] for key in ("id", "analyzed_at", "verdict", "risk", "category")}
                         | {"subject": entry["message"]["subject"], "sender": entry["message"]["sender"]})
        return jsonify(items)

    @api.route("/analysis/<uuid:identifier>", methods=["GET", "DELETE"])
    def analysis(identifier):
        saved = get_saved(str(identifier))
        if not saved:
            return jsonify(error="Saved analysis not found."), 404
        if request.method == "DELETE":
            workflow.delete("email:" + str(identifier))
            with closing(database()) as connection, connection:
                connection.execute("DELETE FROM history WHERE id=?", (str(identifier),))
            return "", 204
        return jsonify(saved)

    @api.route("/analysis/<uuid:identifier>/investigation", methods=["GET", "PUT"])
    def case(identifier):
        saved = get_saved(str(identifier))
        if not saved or saved["severity"] == "Low":
            return jsonify(error="Save a suspicious analysis before recording an investigation."), 404
        key = "email:" + str(identifier)
        if request.method == "GET":
            return jsonify(workflow.get(key))
        request.max_content_length = 64_000
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            raise ValueError("Provide status, notes and conclusion.")
        return jsonify(workflow.save(key, payload))

    @api.get("/analysis/<uuid:identifier>/report")
    def report(identifier):
        saved = get_saved(str(identifier))
        if not saved:
            return jsonify(error="Saved analysis not found."), 404
        response = jsonify(dict(saved, investigation=workflow.get("email:" + str(identifier))))
        response.headers["Content-Disposition"] = f'attachment; filename="fto-email-{identifier}.json"'
        return response

    app.register_blueprint(api)
