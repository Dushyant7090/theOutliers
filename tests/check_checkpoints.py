"""Run from the repository root with the three local ports free. All write paths are disposable."""
from contextlib import closing, contextmanager
from pathlib import Path
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from threading import Thread
from time import sleep
from urllib.request import Request

from werkzeug.serving import make_server, WSGIRequestHandler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app import create_app
from check_live_portal import FTO, PROXY, OPENER, request, wait_for


class Quiet(WSGIRequestHandler):
    def log(self, *args):
        pass


@contextmanager
def services(temp):
    passwords = {"EMP-" + code: secrets.token_urlsafe(24) for code in ["0002","0003","0005","0006","0010"]}
    os.environ.update(CONTAINMENT_SHARED_SECRET=secrets.token_urlsafe(32), PORTAL_ACCOUNT_PASSWORDS=json.dumps(passwords),
                      PORTAL_APPROVED_SHARE_REFS=secrets.token_urlsafe(), PORTAL_API_PORT="8005", PORTAL_UI_PORT="5175",
                      PORTAL_VAULT_DIR=str(temp / "vault"), FTO_LIVE_DB=str(temp / "live.sqlite3"),
                      TELEMETRY_FORWARD_URL=FTO + "/api/events/ingest", TELEMETRY_LOG_FILE=str(temp / "events.jsonl"),
                      PORTAL_LOGIN_LOCK_FILE=str(temp / "locks.json"))
    app = create_app(model_dir=temp)
    monitor = app.extensions["live_monitor"]
    # Keep the test independent of the workstation's current time.
    for employee in monitor.directory.values():
        employee["work_start_local"] = "00:00"
        employee["work_end_local"] = "23:59:59.999999"
    server = make_server("127.0.0.1", 5000, app, threaded=True, request_handler=Quiet)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    children = []
    try:
        for folder, command in [("backend", ["node", "src/server.js"]),
                                ("frontend", ["node", "node_modules/vite/bin/vite.js", "--port", "5175", "--strictPort"])]:
            children.append(subprocess.Popen(command, cwd=ROOT / "corporate-portal" / folder, stdout=subprocess.DEVNULL))
        for endpoint in ["http://127.0.0.1:8005/api/health", PROXY + "/api/health", FTO + "/"]:
            for _ in range(50):
                if any(child.poll() is not None for child in children):
                    raise RuntimeError("A portal service exited.")
                try:
                    with OPENER.open(endpoint, timeout=1) as response:
                        if response.status == 200:
                            break
                except OSError:
                    sleep(.2)
            else:
                raise RuntimeError(endpoint)
        yield passwords
    finally:
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)
        server.shutdown()
        worker.join()
        server.server_close()
        monitor.executor.shutdown()


def verify_file(content):
    boundary = secrets.token_hex()
    prefix = ('--' + boundary + '\r\nContent-Disposition: form-data; name="file"; filename="renamed.csv"\r\n\r\n')
    body = prefix.encode() + content + ('\r\n--' + boundary + '--\r\n').encode()
    with OPENER.open(Request(FTO + "/api/live/leak-check", body, {
            "Content-Type": "multipart/form-data; boundary=" + boundary}), timeout=5) as response:
        return json.load(response)


def verify(temp, passwords):
    subprocess.run(["node", "tests/check_branches.mjs"], check=True)
    wait_for(lambda s: {"rogue_branch_blocked", "branch_message_tampered"} <=
             {rule["id"] for a in s["alerts"] for rule in a["rules"]})
    directory = request(FTO, "/api/live/branches")
    scranton = next(c for c in directory["branches"] if c["branch_id"] == "scranton")
    assert scranton["messages"] == scranton["files"] == 1

    def login(code):
        return request(PROXY, "/api/auth/login", {"email": "employee" + code + "@fto.example",
                                                  "password": passwords["EMP-" + code]})

    admin, sales, peer = login("0003")["token"], login("0010"), login("0006")["token"]
    token = sales["token"]
    session = sales["session"]["session_id"]
    unique = secrets.token_hex(12)
    source = {"title": "Review", "filename": "review.csv", "department": "Sales",
              "classification": "RESTRICTED", "content": "name,value\n" + unique + ",1\n" + "row,2\n"*2900}
    doc = request(PROXY, "/api/vault/documents", source, token=token, expect=201)["document"]
    path = "/api/documents/" + doc["id"]
    with closing(sqlite3.connect(temp / "vault" / "vault.sqlite3")) as db:
        meta, ciphertext, iv, tag = db.execute("SELECT metadata,ciphertext,iv,auth_tag FROM documents WHERE id=?",
                                               (doc["id"],)).fetchone()
        assert unique not in meta and unique.encode() not in ciphertext and len(iv) == 12 and len(tag) == 16
    acl = "/api/admin/vault/acl"
    request(PROXY, acl, {"doc_id": doc["id"], "read_only_users": ["EMP-0006"]}, token=admin)
    assert request(PROXY, path, token=peer)["document"]["content"] == source["content"]
    request(PROXY, path + "/download", token=peer, expect=403)
    request(PROXY, path + "/share", {"destination": "review@example.test"}, token=peer, expect=403)
    request(PROXY, acl, {"doc_id": doc["id"], "deny_users": ["EMP-0006"]}, token=admin)
    request(PROXY, path, token=peer, expect=403)
    wait_for(lambda s: any(r["id"] == "vault_access_denied_acl" for a in s["alerts"] for r in a["rules"]))
    print("PASS CP4 encrypted upload, authenticated preview, view-only, deny and ACL alert.")
    docs = request(PROXY, "/api/modules/sales", token=token)["documents"]
    assert all("canary_id" not in d and "is_honeytoken" not in d for d in docs)
    download = "/api/documents/doc-sales-pipeline/download"
    data = request(PROXY, download, token=token)
    lines = data.splitlines()
    assert lines[0].endswith(b",owner")
    del lines[1]
    wait_for(lambda s: any(e["metadata"].get("watermark_id") for e in s["events"]))
    match = verify_file(b"\n".join(lines))
    row = match["matches"][0]
    assert match["exact"] and row["session_id"] == session and row["employee_id"] == "EMP-0010"
    case = request(FTO, "/api/live/transfers/" + row["event_id"] + "/investigate", {})
    assert any(e["event_id"] == row["event_id"] and e["observed_at"] == row["timestamp"] for e in case["timeline"])
    cleaned = data.decode().translate({ord(c): None for c in "\u200b\u200c\u2063"})
    assert verify_file(cleaned.encode())["matches"][0]["method"] == "row fingerprints"
    print("PASS CP4 edited CSV watermark, session, timestamp, linked case and fingerprint fallback.")
    request(PROXY, path + "/download", token=token)
    state = wait_for(lambda s: any(a["session_id"] == session for a in s["alerts"]))
    alert = next(a for a in state["alerts"] if a["session_id"] == session)
    assert alert["risk"] == 65 and {"insider_volume_spike", "insider_blind_harvesting"} <= {r["id"] for r in alert["rules"]}
    restrict = "/api/live/restrict/EMP-0010"
    request(FTO, restrict, {"enabled": True, "alert_id": alert["id"]})
    request(PROXY, download, token=token, expect=403)
    request(PROXY, "/api/modules/sales/bulk-export", {}, token=token, expect=403)
    request(PROXY, path + "/share", {"destination": "review@example.test"}, token=token, expect=403)
    request(PROXY, path, token=token)
    request(PROXY, "/api/documents/doc-sales-pricing", token=token)
    state = wait_for(lambda s: s["counts"]["locked"] and any(
        a["session_id"] == session and any(r["id"] == "insider_behavioral_anomaly" for r in a["rules"])
        for a in s["alerts"]))
    request(PROXY, "/api/auth/session", token=token, expect=423)
    request(FTO, restrict, {"enabled": False, "alert_id": alert["id"]})
    request(FTO, "/api/live/unlock/EMP-0010", {})
    token = login("0010")["token"]
    canary = "/api/documents/" + next(d["id"] for d in docs if d["filename"] == "2026_Executive_M&A_Targets.csv")
    preview = request(PROXY, canary, token=token)["document"]
    assert "is_honeytoken" not in preview and "canary_id" not in preview
    wait_for(lambda s: any(e["event_type"] == "honeytoken_triggered" and e["risk"] == 65 for e in s["events"]))
    request(PROXY, canary + "/download", token=token)
    state = wait_for(lambda s: s["counts"]["locked"] and s["honeytokens"].get("CNRY-SALES-01") == "EMP-0010")
    assert any("D3-DF" in r["tags"] for a in state["alerts"] for r in a["rules"])
    assert any(e["event_type"] == "honeytoken_triggered" and e["risk"] == 95 for e in state["events"])
    request(PROXY, "/api/auth/session", token=token, expect=423)
    print("PASS CP4 volume, blind collection, soft restrictions, breadth escalation and canary preview/lock.")
    request(FTO, "/api/live/unlock/EMP-0010", {})
    raw = ("From: Treasury <pay@example.test>\nTo: employee0010@fto.example\nSubject: Urgent account verification\n"
           "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\n\n"
           "Urgent! Verify your password immediately. Your account will be suspended. http://192.0.2.3/login")
    email = request(FTO, "/api/email/analyze", {"raw": raw})
    target = email["targets"][0]
    state = request(FTO, "/api/live/state")
    assert any(e["risk"] == 25 and e["employee_id"] == "EMP-0010" for e in state["phishing"])
    case = request(FTO, "/api/live/email/" + target["event_id"] + "/escalate", {})
    evidence = next(e["email_evidence"] for e in case["timeline"] if e["event_id"] == target["event_id"])
    assert "To:" in evidence["headers"] and evidence["nlp_score"] == email["nlp_score"]
    report = request(FTO, "/api/live/audit/verify")
    assert report["verified"] and report["count"] > 10
    with closing(sqlite3.connect(temp / "live.sqlite3")) as db, db:
        db.execute("UPDATE portal_events SET sent=sent+1 WHERE rowid=2")
    broken = request(FTO, "/api/live/audit/verify")
    assert not broken["verified"] and broken["row_id"] == 2
    print("PASS CP2 email context, case and audit verification including deliberate edit to disposable row 2.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        with services(Path(root)) as passwords:
            if "--legacy" in sys.argv:
                subprocess.run([sys.executable, "tests/check_live_portal.py"], check=True)
            else:
                verify(Path(root), passwords)
