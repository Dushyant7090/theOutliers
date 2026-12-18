from datetime import UTC, datetime, timedelta
from hashlib import sha256
import hmac
import json
import time
from threading import Event
from uuid import uuid4

import pytest
from flask import Flask, jsonify

from live_portal import LiveMonitor, PortalUnavailable, register_live


class PortalDouble:
    def __init__(self):
        self.locked = Event()
        self.commands = []
        self.fail = False

    def call(self, action, body=None):
        self.commands.append((action, body))
        if action == "lock":
            if self.fail:
                raise PortalUnavailable("Northstar is unavailable.")
            self.locked.set()
            return {"locked": True, "terminated_sessions_count": 2, "terminated_session_ids": ["one", "two"]}
        if action == "unlock":
            return {"unlocked": True}
        return {"active_sessions": [], "locked_accounts": []}


def event(kind="auth_login_success", session="one", anomalous=False, when=None, **fields):
    stamp = (when or datetime.now(UTC)).isoformat()
    return {
        "event_id": str(uuid4()), "timestamp": stamp, "source": "corporate_portal", "employee_id": "EMP-0010",
        "employee_name": "Employee 10", "email": "employee0010@fto.example", "department": "Sales",
        "role": "Sales Lead", "session_id": session, "event_type": kind, "action": "read",
        "resource": "/sales", "resource_department": "Sales", "classification": "CONFIDENTIAL", "status": "success",
        "device_managed": not anomalous, "ip_address": "198.51.100.47" if anomalous else "10.24.8.14",
        "location": "Portal context", "bytes_transferred": 0, "external_destination": None,
        "metadata": {"simulated_context": True, "time_context": "off_hours" if anomalous else "business",
                     "recorded_at_utc": stamp}, **fields,
    }


def test_office_insider_and_prior_previews():
    for previewed in (False, True):
        monitor = LiveMonitor({}, PortalDouble())
        monitor.ingest(event())
        ids = ["pipeline", "pricing", "customers"]
        if previewed:
            for file_id in ids:
                preview = event("document_viewed")
                preview["metadata"]["file_id"] = file_id
                monitor.ingest(preview)
        bulk = event("bulk_export", bytes_transferred=1200)
        bulk["metadata"]["file_ids"] = ids
        assert bulk["device_managed"] and bulk["ip_address"] == "10.24.8.14"
        monitor.ingest(bulk)
        state = monitor.snapshot(True)
        assert state["events"][0]["risk"] == (35 if previewed else 65)
        if previewed:
            assert not state["alerts"]
        else:
            alert, = state["alerts"]
            assert alert["severity"] == "High"
            assert {r["id"] for r in alert["rules"]} == {"insider_blind_harvesting", "insider_behavioral_anomaly"}
            assert alert["behavior"]["distinct_files"] == alert["behavior"]["blind_files"] == 3


def test_legitimate_download_and_duplicate_events():
    monitor = LiveMonitor({}, PortalDouble())
    monitor.ingest(event())
    transfer = event("document_downloaded", bytes_transferred=6400)
    monitor.ingest(transfer)
    assert monitor.ingest(transfer) == (None, True)
    state = monitor.snapshot(True)
    assert state["counts"]["events"] == 2 and not state["alerts"]
    assert state["events"][0]["risk"] == 0


@pytest.fixture
def live_client(tmp_path, monkeypatch):
    secret = uuid4().hex
    monkeypatch.setenv("CONTAINMENT_SHARED_SECRET", secret)

    def connect():
        app = Flask(__name__)
        app.register_error_handler(ValueError, lambda error: (jsonify(error=str(error)), 422))
        register_live(app, [], PortalDouble(), database=tmp_path / "live.sqlite3")
        client = app.test_client()
        client.environ_base["HTTP_X_FTO_CONTAINMENT_SECRET"] = secret
        return client

    return connect


def test_signed_registry_rejects_stale_replayed_and_modified_requests(live_client):
    client = live_client()
    secret = client.environ_base["HTTP_X_FTO_CONTAINMENT_SECRET"].encode()
    path = "/api/branches/verify"
    assert client.get("/api/branches").status_code == 403
    cert = client.get("/api/live/branches").get_json()["branches"][0]
    for field in ("messages", "files", "verified"):
        del cert[field]

    def signed(certificate, seconds=0):
        body = json.dumps({"certificate": certificate}).encode()
        stamp, nonce = str(int((time.time() + seconds)*1000)), uuid4().hex
        message = "\n".join(("POST", path, stamp, nonce, sha256(body).hexdigest())).encode()
        return dict(data=body, content_type="application/json", headers={
            "X-FTO-Time": stamp, "X-FTO-Nonce": nonce, "X-FTO-Signature": hmac.digest(secret, message, "sha256").hex()})

    valid = signed(cert)
    assert client.post(path, **valid).status_code == 200
    assert client.post(path, **valid).status_code == 403
    assert client.post(path, **signed(cert, -120)).status_code == 403
    assert client.post(path, **signed(dict(cert, status="revoked"))).status_code == 403
    assert client.post(path, **signed(dict(cert, branch_id="rogue"))).status_code == 403
    assert client.post(path, **signed(dict(cert, expires_at="2001-01-01T00:00:00Z"))).status_code == 403
    assert client.post(path, **signed(dict(cert, ca_signature="invalid"))).status_code == 403
    assert live_client().post(path, **valid).status_code == 403


def test_outbound_volume_and_time_buckets(live_client):
    client = live_client()
    recipient = "team@example.test"
    entries = [
        event("document_viewed", bytes_transferred=999),
        event("document_downloaded", bytes_transferred=12),
        event("bulk_export", bytes_transferred=1024, classification="INTERNAL"),
        event("telemetry_exported", bytes_transferred=24, classification="RESTRICTED"),
        event("external_transfer_attempt", status="blocked", external_destination=recipient, bytes_transferred=99),
        event("external_transfer_attempt", external_destination=recipient, metadata={"approval_ref": True, "requested_bytes": 300}),
        event("external_transfer_attempt", external_destination=None),
        event("document_downloaded", when=datetime.now(UTC) - timedelta(hours=3), bytes_transferred=50),
        event("bulk_export", when=datetime.now(UTC) - timedelta(days=2), bytes_transferred=9000),
    ]
    for entry in entries:
        assert client.post("/api/events/ingest", json=entry).status_code == 202
    report = client.get("/api/live/overview?hours=1").get_json()
    assert report["totals"] == dict(sent=1060, files=3, sensitive=36, blocked=1, approved=1)
    assert report["matches"] == 5 and len(report["series"]) == 12
    assert sum(row["sent"] for row in report["series"]) == 1060
    daily = client.get("/api/live/overview").get_json()
    assert len(daily["series"]) == 24 and daily["totals"]["sent"] == 1110
    denied = client.get("/api/live/overview?category=blocked&q=TEAM&bucket=23").get_json()
    assert denied["matches"] == 1 and denied["transfers"][0]["outbound"]["requested"] == 99
    assert denied["transfers"][0]["outbound"]["bytes"] == 0
    for query in ("hours=12", "bucket=-1", "hours=1&bucket=12", "category=bad", "page=0"):
        assert client.get("/api/live/overview?" + query).status_code == 422


def test_transfer_case_survives_restart_and_replay(live_client):
    client = live_client()
    transfer = event("document_downloaded", bytes_transferred=122)
    assert client.post("/api/events/ingest", json=transfer).status_code == 202
    url = "/api/live/transfers/" + transfer["event_id"] + "/investigate"
    case = client.post(url, json={}).get_json()
    assert case == client.post(url, json={}).get_json()
    assert case["rules"] == [] and case["outbound_bytes"] == 122
    path = "/api/live/cases/" + case["investigation_id"]
    record = {"status": "Investigating", "notes": "Contacted data owner", "conclusion": ""}
    assert client.put(path + "/investigation", json=record, headers={"Origin": "https://outside.example"}).status_code == 403
    assert client.put(path + "/investigation", json={}).status_code == 422
    assert client.put(path + "/investigation", json=record).status_code == 200
    assert client.post("/api/events/ingest", json=event("auth_logout")).status_code == 202
    client = live_client()
    assert client.post("/api/events/ingest", json=transfer).get_json()["duplicate_or_stale"]
    assert client.get("/api/live/overview").get_json()["totals"]["sent"] == 122
    response = client.get(path + "/report")
    assert "attachment" in response.headers["Content-Disposition"]
    saved = response.get_json()
    assert saved["investigation"]["notes"] == record["notes"]
    assert saved["workflow_status"] == record["status"]
    assert len(saved["timeline"]) == 2 and saved["outbound_bytes"] == 122
    assert client.get(path, environ_base={"REMOTE_ADDR": "192.0.2.5"}).status_code == 403
    assert client.get("/api/live/cases/" + str(uuid4())).status_code == 404


def test_collection_evidence_links_sessions_and_merges_manual_review(live_client):
    client = live_client()
    t = datetime.now(UTC) - timedelta(minutes=1)
    transfers = [event("document_downloaded", session=s, when=t + timedelta(seconds=i), bytes_transferred=10)
                 for i, s in enumerate(["one", "two", "one", "one"])]
    for entry in (event("document_downloaded", when=t - timedelta(minutes=6), bytes_transferred=5, session="old"),
                  event("bulk_export", employee_id="OTHER", bytes_transferred=17), *transfers[:2]):
        client.post("/api/events/ingest", json=entry)
    client.post("/api/events/ingest", json=transfers[1])
    assert not client.get("/api/live/state").get_json()["alerts"]
    case = client.post("/api/live/transfers/" + transfers[0]["event_id"] + "/investigate", json={}).get_json()
    for entry in transfers[2:]:
        client.post("/api/events/ingest", json=entry)
    state = client.get("/api/live/state").get_json()
    alert, = state["alerts"]
    rule, = alert["rules"]
    assert rule["id"] == "rapid_collection" and rule["hits"] == 1 and alert["risk"] == 45
    assert rule["evidence_ids"] == [event["event_id"] for event in transfers[:3]]
    linked = client.post("/api/live/escalate/" + alert["id"], json={}).get_json()
    assert linked["investigation_id"] == case["investigation_id"]
    assert [item["event_id"] for item in linked["timeline"]] == [item["event_id"] for item in transfers]
    assert linked["outbound_bytes"] == 40


def test_sessions_shortlist_then_escalate_and_restore():
    portal = PortalDouble()
    monitor = LiveMonitor({}, portal)
    for session in ("one", "two"):
        monitor.ingest(event(session=session, anomalous=True))
    shortlist = monitor.snapshot(True)
    assert {item["risk"] for item in shortlist["alerts"]} == {70}
    assert not portal.commands
    monitor.ingest(event("unauthorized_access_attempt", anomalous=True, resource_department="Finance", status="blocked"))
    monitor.executor.shutdown(wait=True)
    action, body = portal.commands[0]
    assert action == "lock" and body["revoke_all_sessions"] and body["session_id"] == "one"
    state = monitor.snapshot(True)
    assert state["counts"]["terminated"] == 2
    assert {alert["status"] for alert in state["alerts"]} == {"contained"}
    assert any(alert["severity"] == "Critical" and alert["risk"] == 100 for alert in state["alerts"])
    with monitor.control_lock:
        monitor.restore("EMP-0010")
    assert monitor.snapshot(True)["counts"]["locked"] == 0
    monitor.reset()
    assert monitor.snapshot(True)["counts"]["events"] == 0


def test_failed_logins_use_recorded_window_without_unauthenticated_lockout():
    portal = PortalDouble()
    monitor = LiveMonitor({}, portal)
    current = datetime.now(UTC)
    for index in range(3):
        monitor.ingest(event("auth_login_failed", session=f"attempt-{index}", anomalous=True,
                             when=current + timedelta(seconds=index), status="failed"))
    assert monitor.snapshot(True)["events"][0]["risk"] == 30
    assert not monitor.snapshot(True)["alerts"]
    assert not portal.commands
    monitor.ingest(event(session="known", when=current + timedelta(seconds=3)))
    assert monitor.snapshot(True)["events"][0]["risk"] == 30
    assert not monitor.snapshot(True)["alerts"]


def test_manual_controls_and_critical_signal_with_auto_disabled(monkeypatch):
    portal = PortalDouble()
    app = Flask(__name__)
    app.register_error_handler(ValueError, lambda error: (jsonify(error=str(error)), 422))
    value = uuid4().hex + uuid4().hex
    monkeypatch.setenv("CONTAINMENT_SHARED_SECRET", value)
    register_live(app, [], portal)
    client = app.test_client()
    ingest = "/api/events/ingest"
    secret = {"X-FTO-Containment-Secret": value}
    assert client.post(ingest, json=event()).status_code == 401
    assert client.post(ingest, json={}, headers=secret).status_code == 422
    assert client.post("/api/live/reset", json={}, headers={"Origin": "https://outside.example"}).status_code == 403
    assert client.post("/api/live/reset", json={}).status_code == 401
    assert client.get("/api/live/state", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.post("/api/live/settings", json={"auto_contain_critical": False}).status_code == 200
    assert client.post(ingest, json=event("privilege_escalation_attempt", status="blocked"), headers=secret).status_code == 202
    alert = client.get("/api/live/state").get_json()["alerts"][0]
    assert (alert["risk"], alert["severity"]) == (55, "Critical")
    assert client.post("/api/live/escalate/" + alert["id"], json={}).get_json()["source"] == "Live Portal"
    assert not portal.locked.is_set()
    assert client.post("/api/live/contain/EMP-0010", json={"alert_id": alert["id"]}).get_json()["terminated_sessions_count"] == 2
    assert client.post("/api/live/unlock/EMP-0010", json={}).get_json()["restored"]


def test_failed_containment_is_not_reported_as_a_lock():
    portal = PortalDouble()
    portal.fail = True
    monitor = LiveMonitor({}, portal)
    monitor.ingest(event("privilege_escalation_attempt", status="blocked"))
    monitor.executor.shutdown(wait=True)
    state = monitor.snapshot(True)
    assert state["counts"]["locked"] == 0 and state["alerts"][0]["status"] == "open"
    assert state["actions"][0]["action"] == "lock_failed"
    assert state["alerts"][0]["containment_error"]


@pytest.mark.parametrize(("vector", "risk", "tag"), [
    ("forced_browsing_admin_endpoint", 100, "T1548"),
    ("idor_object_access", 45, "T1530"),
    ("path_traversal_attempt", 45, "T1083"),
    ("mass_assignment_or_header_tampering", 100, "T1098"),
    ("token_manipulation_or_replay", 100, "T1550"),
    ("session_hijack_suspected", 100, "T1550"),
    ("containment_self_unlock_attempt", 100, "T1562"),
    ("brute_force_or_enumeration", 45, "T1110"),
])
def test_live_security_event_policy(vector, risk, tag):
    portal = PortalDouble()
    monitor = LiveMonitor({}, portal)
    violation = event(status="blocked")
    violation["metadata"]["vector"] = vector
    monitor.ingest(violation)
    monitor.executor.shutdown(wait=True)
    snapshot = monitor.snapshot(True)
    assert snapshot["events"][0]["technical_violation"]["tag"] == tag
    assert snapshot["alerts"][0]["risk"] == risk
    assert bool(portal.commands) == (risk == 100)


def test_unattributed_critical_event_never_locks_an_account():
    portal = PortalDouble()
    monitor = LiveMonitor({}, portal)
    violation = event(session="sess_unauthenticated", status="blocked", employee_id="UNKNOWN")
    violation["metadata"]["vector"] = "containment_self_unlock_attempt"
    monitor.ingest(violation)
    assert monitor.snapshot(True)["events"][0]["severity"] == "Critical"
    assert not portal.commands
