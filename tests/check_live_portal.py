"""Verify the authorization contract across the three running local services."""

import json
import os
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener


FTO = "http://127.0.0.1:5000"
PORTAL = "http://127.0.0.1:8005"
PROXY = "http://127.0.0.1:5175"
SECRET = os.environ.get("CONTAINMENT_SHARED_SECRET", "")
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
    passwords = json.loads(os.environ["PORTAL_ACCOUNT_PASSWORDS"])
    credentials = {"email": "employee0010@fto.example", "password": passwords[EMPLOYEE]}
    request(PORTAL, INTERNAL + "/status", expect=403)
    initial = request(PORTAL, INTERNAL + "/status", internal=True)
    assert EMPLOYEE not in {entry["employee_id"] for entry in initial["active_sessions"] + initial["locked_accounts"]}, (
        "Close existing demo sessions for EMP-0010 before running this test."
    )
    request(FTO, "/api/live/reset", {})
    request(FTO, "/api/live/settings", {"auto_contain_critical": True})
    first = request(PROXY, "/api/auth/login", credentials)["token"]
    sales = request(PROXY, "/api/modules/sales", token=first)["documents"][0]["id"]
    request(PROXY, f"/api/documents/{sales}", token=first)
    request(PROXY, f"/api/documents/{sales}/download", token=first)
    state = wait_for(lambda item: any(event["event_type"] == "document_downloaded" for event in item["events"]))
    downloaded = next(event for event in state["events"] if event["event_type"] == "document_downloaded")
    assert downloaded["risk"] <= 35 and downloaded["severity"] == "Low" and not state["alerts"]
    modules = request(PROXY, "/api/overview", token=first)["modules"]
    assert {module["id"] for module in modules} == {"overview", "sales"}
    request(PROXY, "/api/auth/logout", {}, token=first)
    print(f"Sales download: Low ({downloaded['risk']}/100), only authorized vaults, no lock.")

    one, two = (request(PROXY, "/api/auth/login", credentials) for _ in range(2))
    request(PORTAL, "/api/modules/finance", token=one["token"], expect=403)
    evidence = wait_for(lambda item: any(entry["id"] == "idor_object_access"
                                        for alert in item["alerts"] for entry in alert["rules"]))
    assert evidence["alerts"][0]["severity"] == "High" and not evidence["counts"]["locked"]
    started = monotonic()
    request(PORTAL, "/api/admin/users", token=one["token"], expect=403)
    state = wait_for(lambda item: item["counts"]["locked"] == 1 and item["counts"]["terminated"] == 2)
    critical = next(entry for entry in state["alerts"] if entry["severity"] == "Critical")
    assert critical["risk"] == 100 and critical["status"] == "contained"
    assert any(rule["id"] == "forced_browsing_admin_endpoint" for rule in critical["rules"])
    assert state["actions"][-1]["locked_by"] == "FTO Auto-Containment"
    assert set(state["actions"][-1]["terminated_session_ids"]) == {one["session"]["session_id"], two["session"]["session_id"]}
    for session in (one, two):
        for path in ("/api/auth/session", "/api/documents/" + sales + "/download", "/api/admin/users"):
            blocked = request(PROXY, path, token=session["token"], expect=423)
            assert blocked["error"] == "ACCOUNT_LOCKED" and blocked["alert_id"] == critical["id"]
    request(PROXY, "/api/auth/login", credentials, expect=423)
    wait_for(lambda item: {"blocked_login_locked_account", "session_terminated_account_locked"} <=
             {event["event_type"] for event in item["events"]})
    print(f"Admin access denial: Critical and both sessions terminated after {monotonic() - started:.2f}s, including 423 on re-login.")
    linked = request(FTO, "/api/live/escalate/" + critical["id"], {})
    assert linked["source"] == "Live Portal" and linked["timeline"]
    assert request(FTO, "/api/live/unlock/" + EMPLOYEE, {})["restored"]
    assert request(PROXY, "/api/auth/session", token=two["token"], expect=423)["locked"] is False
    fresh = request(PROXY, "/api/auth/login", credentials)["token"]
    assert request(PROXY, "/api/auth/session", token=fresh)["active"]
    print("Escalation and unlock: fresh login works, revoked tokens remain denied.")

    wrong = {**credentials, "password": credentials["password"] + "-wrong"}
    for _ in range(2):
        request(PROXY, "/api/auth/login", wrong, expect=401)
    brute_lock = request(PROXY, "/api/auth/login", wrong, expect=423)
    assert request(PROXY, "/api/auth/login", credentials, expect=423)["alert_id"] == brute_lock["alert_id"]
    assert request(PROXY, "/api/auth/session", token=fresh, expect=423)["alert_id"] == brute_lock["alert_id"]
    wait_for(lambda state: any(alert["id"] == brute_lock["alert_id"] and alert["status"] == "contained"
                              for alert in state["alerts"]) and any(
        event["event_type"] == "brute_force_account_locked" for event in state["events"]))
    request(FTO, "/api/live/reset", {})
    assert request(PROXY, "/api/auth/login", credentials, expect=423)["alert_id"] == brute_lock["alert_id"]
    assert request(FTO, "/api/live/unlock/" + EMPLOYEE, {})["restored"]
    restored = request(PROXY, "/api/auth/login", credentials)["token"]
    request(PROXY, "/api/auth/logout", {}, token=restored)
    print("Three failed sign-ins locked the account and revoked its active session. Only FTO unlock restored sign-in.")

    for address, expected in (("unknown@example.test", 401), (" UNKNOWN@example.test ", 401),
                              ("unknown@example.test", 429), ("unknown@example.test", 429)):
        rejected = request(PROXY, "/api/auth/login", {**credentials, "email": address}, expect=expected)
        assert "token" not in rejected
    unknown_state = wait_for(lambda state: any(event["event_type"] == "brute_force_unknown_email"
                                              for event in state["events"]))
    unknown_event, = [event for event in unknown_state["events"] if event["event_type"] == "brute_force_unknown_email"]
    assert unknown_event["employee_id"] == "UNKNOWN" and unknown_event["severity"] == "Critical"
    assert unknown_event["metadata"]["attempted_email"] == "unknown@example.test"
    assert unknown_state["counts"]["locked"] == 0
    print("Unknown emails cannot sign in. Repeated attempts produced one Critical event without locking an employee.")

    cp1 = request(FTO, "/api/evaluation?dataset=default")
    cp2 = request(FTO, "/api/email/evaluation")
    assert [cp1[key] for key in ("tp", "fp", "fn", "f1")] == [25, 0, 0, 1.0]
    assert [cp2["combined"][key] for key in ("tp", "tn", "fp", "fn")] == [316, 3757, 4, 5]
    print("CP1 25 TP / 0 FP / 0 FN / F1 100%; CP2 combined 316 TP / 3,757 TN / 4 FP / 5 FN.")


if __name__ == "__main__":
    main()
