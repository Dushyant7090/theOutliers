"""Exercise the three local demo services and ordinary portal authorization routes."""

import json
import os
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener


FTO = "http://127.0.0.1:5000"
PORTAL = "http://127.0.0.1:8005"
PROXY = "http://127.0.0.1:5175"
SECRET = os.environ.get("CONTAINMENT_SHARED_SECRET", "fto-local-containment-key")
INTERNAL = "/api/internal/containment"
EMPLOYEE = "EMP-0010"
OPENER = build_opener(ProxyHandler({}))


def request(base, path, body=None, *, token=None, internal=False, expect=200):
    headers = {"Accept": "text/html" if path == "/" else "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    if internal:
        headers["X-FTO-Containment-Secret"] = SECRET
    req = Request(base + path, json.dumps(body).encode() if body is not None else None, headers)
    try:
        response = OPENER.open(req, timeout=5)
    except HTTPError as error:
        response = error
    with response:
        assert response.status == expect, (path, response.status, expect)
        if "application/json" in response.headers.get("Content-Type", ""):
            return json.load(response)
        return response.read()


def wait_for(predicate, timeout=8):
    until = monotonic() + timeout
    while monotonic() < until:
        state = request(FTO, "/api/live/state")
        if predicate(state):
            return state
        sleep(.08)
    raise AssertionError("Expected portal evidence did not arrive.")


def main():
    assert b'Northstar' in request(PROXY, "/")
    assert request(PROXY, "/api/health")["service"] == "northstar-corporate-portal"
    assert request(FTO, "/api/email/model-status")["available"]
    accounts = request(PORTAL, "/api/auth/demo-accounts")["accounts"]
    user = next(item for item in accounts if item["employee_id"] == EMPLOYEE)
    password = {"email": user["email"], "password": user["password"]}
    normal = {**password, "context": {"device": "managed", "network": "office", "timeContext": "business"}}
    anomalous = {**password, "context": {"device": "unmanaged", "network": "external", "timeContext": "off_hours"}}
    request(FTO, "/api/live/reset", {})
    request(FTO, "/api/live/settings", {"auto_contain_critical": True})
    request(PORTAL, INTERNAL + "/status", expect=401)
    initial = request(PORTAL, INTERNAL + "/status", internal=True)
    assert EMPLOYEE not in {entry["employee_id"] for entry in initial["active_sessions"] + initial["locked_accounts"]}, (
        "Close existing demo sessions for EMP-0010 before running this test."
    )
    first = request(PROXY, "/api/auth/login", normal)["token"]
    sales = request(PROXY, "/api/modules/sales", token=first)["documents"][0]["id"]
    request(PROXY, f"/api/documents/{sales}", token=first)
    request(PROXY, f"/api/documents/{sales}/download", token=first)
    state = wait_for(lambda item: any(event["event_type"] == "document_downloaded" for event in item["events"]))
    downloaded = next(event for event in state["events"] if event["event_type"] == "document_downloaded")
    assert downloaded["risk"] == 0 and downloaded["severity"] == "Low" and not state["alerts"]
    request(PROXY, "/api/auth/logout", {}, token=first)
    print("Managed office Sales download: Low (0/100) and no lock.")

    started = monotonic()
    one, two = (request(PROXY, "/api/auth/login", anomalous) for _ in range(2))
    state = wait_for(lambda item: sum(entry["severity"] == "High" for entry in item["alerts"]) == 2)
    assert {entry["risk"] for entry in state["alerts"]} == {70}
    print(f"Two concurrent sessions shortlisted at 70/100 after {monotonic() - started:.2f}s.")
    started = monotonic()
    request(PROXY, "/api/modules/finance", token=one["token"], expect=403)
    state = wait_for(lambda item: item["counts"]["locked"] == 1 and item["counts"]["terminated"] == 2)
    critical = next(entry for entry in state["alerts"] if entry["severity"] == "Critical")
    assert critical["risk"] == 100 and critical["status"] == "contained"
    assert state["actions"][-1]["locked_by"] == "FTO Auto-Containment"
    assert set(state["actions"][-1]["terminated_session_ids"]) == {one["session"]["session_id"], two["session"]["session_id"]}
    for session in (one, two):
        for path in ("/api/auth/session", "/api/documents/" + sales + "/download", "/api/admin/users"):
            blocked = request(PROXY, path, token=session["token"], expect=423)
            assert blocked["error"] == "ACCOUNT_LOCKED" and blocked["alert_id"] == critical["id"]
    request(PROXY, "/api/auth/login", normal, expect=423)
    wait_for(lambda item: {"blocked_login_locked_account", "session_terminated_account_locked"} <=
             {event["event_type"] for event in item["events"]})
    print(f"Finance denial: Critical and both sessions terminated after {monotonic() - started:.2f}s, including 423 on re-login.")
    linked = request(FTO, "/api/live/escalate/" + critical["id"], {})
    assert linked["source"] == "Live Portal" and linked["timeline"]
    assert request(FTO, "/api/live/unlock/" + EMPLOYEE, {})["restored"]
    assert request(PROXY, "/api/auth/session", token=two["token"], expect=423)["locked"] is False
    fresh = request(PROXY, "/api/auth/login", normal)["token"]
    assert request(PROXY, "/api/auth/session", token=fresh)["active"]
    request(PROXY, "/api/auth/logout", {}, token=fresh)
    print("Escalation and unlock: fresh login works, revoked tokens remain denied.")

    cp1 = request(FTO, "/api/evaluation?dataset=default")
    cp2 = request(FTO, "/api/email/evaluation")
    assert [cp1[key] for key in ("tp", "fp", "fn", "f1")] == [25, 0, 0, 1.0]
    assert [cp2["combined"][key] for key in ("tp", "tn", "fp", "fn")] == [316, 3757, 4, 5]
    request(FTO, "/api/live/reset", {})
    state = request(FTO, "/api/live/state")
    assert state["counts"] == {"events": 0, "shortlisted": 0, "active": 0, "locked": 0, "terminated": 0}
    print("Reset cleared live state. CP1 25 TP / 0 FP / 0 FN / F1 100%; CP2 combined 316 TP / 3,757 TN / 4 FP / 5 FN.")


if __name__ == "__main__":
    main()
