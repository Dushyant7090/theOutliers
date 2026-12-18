from datetime import UTC, datetime, timedelta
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


def test_legitimate_download_and_duplicate_events():
    monitor = LiveMonitor({}, PortalDouble())
    monitor.ingest(event())
    transfer = event("document_downloaded", bytes_transferred=6400)
    monitor.ingest(transfer)
    assert monitor.ingest(transfer) == (None, True)
    state = monitor.snapshot(True)
    assert state["counts"]["events"] == 2 and not state["alerts"]
    assert state["events"][0]["risk"] == 0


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
