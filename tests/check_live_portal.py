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
    request(FTO, "/api/live/reset", {}, internal=True)
    request(FTO, "/api/live/settings", {"auto_contain_critical": True})
    original = request(PROXY, "/api/auth/login", credentials)
    sales_token = original["token"]
    sales = request(PROXY, "/api/modules/sales", token=sales_token)["documents"][0]["id"]
    source = request(PROXY, f"/api/documents/{sales}", token=sales_token)["document"]
    payload = request(PROXY, f"/api/documents/{sales}/download", token=sales_token)
    state = wait_for(lambda item: any(event["event_type"] == "document_downloaded" for event in item["events"]))
    downloaded = next(event for event in state["events"] if event["event_type"] == "document_downloaded")
    assert downloaded["risk"] <= 35 and downloaded["severity"] == "Low" and not state["alerts"]
    assert downloaded["bytes_transferred"] == len(payload)
    assert state["active_sessions"] == 1
    bundle = request(PROXY, "/api/modules/sales/bulk-export", {"document_ids": [sales]}, token=sales_token)
    assert len(bundle["content"].encode()) == bundle["bytes_transferred"]
    request(PROXY, f"/api/documents/{sales}/share", {"destination": "recipient@example.test"}, token=sales_token, expect=403)
    wait_for(lambda item: any(event["event_type"] == "external_transfer_attempt" for event in item["events"]))
    report = request(FTO, "/api/live/overview?hours=1")
    transfers = [row for row in report["transfers"] if row["session_id"] == downloaded["session_id"]]
    assert len(transfers) == 3
    assert sum(row["outbound"]["bytes"] for row in transfers) == len(payload) + bundle["bytes_transferred"]
    assert transfers[0]["outbound"] == {"result": "Blocked", "kind": "External share",
        "destination": "recipient@example.test", "bytes": 0, "requested": source["bytes_transferred"]}
    print("Verified download and bulk-export payloads, preview exclusion and zero bytes sent on blocked share.")
    approval = os.environ.get("PORTAL_APPROVED_SHARE_REFS", "").split(",")[0].strip()
    if approval:
        request(PROXY, f"/api/documents/{sales}/share",
                {"destination": "recipient@example.test", "approval_ref": approval}, token=sales_token)
        wait_for(lambda item: any(event["event_type"] == "external_transfer_attempt" and event["status"] == "success"
                                  for event in item["events"]))
        permitted = request(FTO, "/api/live/overview?category=approved")["transfers"][0]
        assert permitted["outbound"]["bytes"] == 0 and permitted["outbound"]["requested"] == source["bytes_transferred"]
        assert permitted["metadata"]["approval_ref"] is True
        print("An approved share recorded permission only.")
    modules = request(PROXY, "/api/overview", token=sales_token)["modules"]
    assert {module["id"] for module in modules} == {"overview", "sales"}
    print(f"Sales download: Low ({downloaded['risk']}/100), only authorized vaults, no lock.")

    # Keep the original session active to verify revocation from a second session.
    second = request(PROXY, "/api/auth/login", credentials)
    request(PORTAL, "/api/modules/finance", token=second["token"], expect=403)
    evidence = wait_for(lambda item: any(entry["id"] == "idor_object_access"
                                        for alert in item["alerts"] for entry in alert["rules"]))
    assert evidence["alerts"][0]["severity"] == "High" and not evidence["counts"]["locked"]
    started = monotonic()
    request(PORTAL, "/api/admin/users", token=second["token"], expect=403)
    state = wait_for(lambda item: item["counts"]["locked"] == 1 and item["counts"]["terminated"] == 2)
    critical = next(entry for entry in state["alerts"] if entry["severity"] == "Critical")
    assert critical["risk"] == 100 and critical["status"] == "contained"
    assert any(rule["id"] == "forced_browsing_admin_endpoint" for rule in critical["rules"])
    assert state["actions"][-1]["locked_by"] == "FTO Auto-Containment"
    assert set(state["actions"][-1]["terminated_session_ids"]) == {second["session"]["session_id"], original["session"]["session_id"]}
    for session in (second, original):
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
    assert request(PROXY, "/api/auth/session", token=original["token"], expect=423)["locked"] is False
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
    request(FTO, "/api/live/reset", {}, internal=True)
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
    review = next(alert for alert in unknown_state["alerts"] if alert["employee_id"] == "UNKNOWN")
    request(FTO, "/api/live/contain/UNKNOWN", {"alert_id": review["id"]}, expect=422)
    evidence = request(FTO, "/api/live/escalate/" + review["id"], {})
    assert sum(event["event_type"] == "auth_login_failed" for event in evidence["timeline"]) == 3
    print("Unknown emails cannot sign in. Repeated attempts produced one Critical event without locking an employee.")

    if passwords.get("EMP-0003"):
        admin = request(PROXY, "/api/auth/login",
                        {"email": "employee0003@fto.example", "password": passwords["EMP-0003"]})["token"]
        exported = request(PROXY, "/api/telemetry/export", token=admin)
        matched = wait_for(lambda item: any(e["event_type"] == "telemetry_exported" for e in item["events"]))
        audit = next(e for e in matched["events"] if e["event_type"] == "telemetry_exported")
        assert audit["outbound"]["bytes"] == len(exported)
        request(PROXY, "/api/auth/logout", {}, token=admin)
        print("Admin audit export matched the CSV response byte count.")

    cp1 = request(FTO, "/api/evaluation?dataset=default")
    cp2 = request(FTO, "/api/email/evaluation")
    assert [cp1[key] for key in ("tp", "fp", "fn", "f1")] == [25, 0, 0, 1.0]
    assert [cp2["combined"][key] for key in ("tp", "tn", "fp", "fn")] == [316, 3757, 4, 5]
    print("CP1 25 TP / 0 FP / 0 FN / F1 100%; CP2 combined 316 TP / 3,757 TN / 4 FP / 5 FN.")


if __name__ == "__main__":
    main()
