import io
import json
import hashlib
from pathlib import Path

import pytest

from app import create_app
from email_security.analysis import analyze, domain, registered
from email_security.classifier import Classifier
from email_security.parsing import MAX_BYTES, parse_email


def test_standard_mime_parsing_and_static_evidence():
    raw = (b"From: Editorial Desk <editor@example.org>\r\nTo: Reader <reader@example.net>\r\n"
           b"Message-ID: <local@example.org>\r\nReply-To: desk@example.com\r\n"
           b"Authentication-Results: mx.example; spf=pass; dkim=none; dmarc=fail\r\n"
           b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=item\r\n\r\n"
           b"--item\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
           b"<p>Reading material</p><a href='https://example.net/path'>https://example.org</a>"
           b"<script>ignored-content</script><img src='https://example.com/remote'>\r\n"
           b"--item\r\nContent-Type: application/octet-stream\r\n"
           b"Content-Disposition: attachment; filename=notes.pdf.exe\r\n"
           b"Content-Transfer-Encoding: base64\r\n\r\nYQ==\r\n--item--\r\n")
    message = parse_email(raw)
    assert message["sender"] == "editor@example.org" and message["recipient"] == "reader@example.net"
    assert message["message_id"] == "<local@example.org>"
    assert "ignored-content" not in message["body"]
    assert not any("remote" in item["url"] for item in message["links"])
    assert message["attachments"][0]["size"] == 1
    result = analyze(message)
    assert {"link_display_mismatch", "attachment_double_extension", "reported_dmarc_failure"} <= {
        item["id"] for item in result["rules"]}
    assert result["authentication"]["spf"]["status"] == "Pass"
    assert result["authentication"]["dkim"]["status"] == "Unknown"
    assert result["authentication"]["dmarc"]["source"] == "Unverified header claims"
    assert result["breakdown"]["attachment"] == 32


def test_weak_indicators_and_directory_comparisons():
    item = parse_email(fields={"subject": "Urgent meeting change", "body": "New room for the meeting https://example.com",
                               "sender_name": "Staff Member", "sender": "news@example.org", "reply_to": "events@example.net"})
    ordinary = analyze(item)
    assert ordinary["severity"] == "Low"
    assert ordinary["authentication"]["spf"]["status"] == "Unavailable"
    identified = analyze(item, {"employees": {"Staff Member": "staff@example.com"}})
    assert any(rule["id"] == "directory_address_mismatch" for rule in identified["rules"])
    assert domain(" BÜCHER.de. ") == "xn--bcher-kva.de"
    assert registered("mail.british.co.uk") == "british.co.uk"
    assert registered("example.github.io") == "example.github.io"


def test_email_endpoints_privacy_and_local_workflow(tmp_path):
    client = create_app(model_dir=tmp_path / "workflow", email_dir=tmp_path / "email").test_client()
    response = client.post("/api/email/analyze", json={"subject": "Meeting notes", "body": "Agenda attached in the shared folder."})
    result = response.get_json()
    assert response.status_code == 200 and result["nlp_score"] is None
    assert response.headers["Cache-Control"] == "no-store"
    assert client.get("/api/email/history").get_json() == []
    assert client.post("/api/email/analyze", json={"body": 42}).status_code == 422
    assert client.post("/api/email/analyze", json={"body": "x" * (MAX_BYTES + 20000)}).status_code == 413
    assert client.post("/api/email/analyze-file", data={"email": (io.BytesIO(b"x"), "bad.txt")}).status_code == 422
    assert client.put("/api/email/configuration", json={
        "domains": ["example.org"], "employees": {"Staff Member": "staff@example.org"}}).status_code == 200
    raw = (b"From: Staff Member <staff@outside.example>\r\nReply-To: help@other.example\r\n"
           b"Subject: Meeting room\r\nAuthentication-Results: mx; dmarc=fail\r\n\r\n"
           b"Hello, see the shared calendar.")
    response = client.post("/api/email/analyze-file", data={
        "email": (io.BytesIO(raw), "message.eml"), "save": "true"})
    result = response.get_json()
    assert response.status_code == 200 and result["severity"] != "Low" and result["related_activity"] is None
    route = "/api/email/analysis/" + result["id"]
    saved = client.get(route).get_json()
    assert "body" not in saved["message"] and "evidence" not in saved["rules"][0]
    workflow = {"status": "Investigating", "notes": "Check sender separately.", "conclusion": ""}
    assert client.put(route + "/investigation", json=workflow).get_json()["status"] == "Investigating"
    assert "attachment" in client.get(route + "/report").headers["Content-Disposition"]
    assert client.delete(route).status_code == 204 and client.get(route).status_code == 404
    assert client.post("/api/email/analyze", json={"raw": raw.decode()}).status_code == 200


def test_real_held_out_corpus_and_persisted_classifier():
    root = Path("data/email")
    if not all((root / name).exists() for name in ("model.json", "evaluation.json", "prepared/test.jsonl", "prepared/train.jsonl")):
        pytest.skip("Run the documented corpus preparation and training command to exercise real held-out inference.")
    model = Classifier.load(root / "model.json")
    def rows(name):
        with (root / "prepared" / (name + ".jsonl")).open(encoding="utf-8") as stream:
            return [json.loads(line) for line in stream]
    data = rows("test")
    training = rows("train")
    assert not {(row["subject"], row["body"]) for row in training} & {(row["subject"], row["body"]) for row in data}
    assert model.score("", "") is None
    for label in (0, 1):
        item = next(row for row in data if row["label"] == label)
        assert 0 <= model.score(item["subject"], item["body"]) <= 1
    report = json.loads((root / "evaluation.json").read_text(encoding="utf-8"))
    assert sum(report["combined"][key] for key in ("tp", "tn", "fp", "fn")) == len(data)


def test_related_activity_requires_the_original_message_and_known_evidence(monkeypatch, tmp_path):
    link_file = tmp_path / "observations.json"
    monkeypatch.setenv("FTO_EMAIL_ACTIVITY_LINKS", str(link_file))
    client = create_app(Path("data/sample"), tmp_path / "workflow", tmp_path / "email").test_client()
    overview = client.get("/api/overview").get_json()
    incident = overview["incidents"][0]
    details = client.get("/api/incidents/" + incident["id"]).get_json()
    prefix = int(incident["employee"]["employee_id"].removeprefix("EMP-"))
    recipient = f"employee{prefix:04d}@fto.example"
    raw = f"To: {recipient}\nMessage-ID: <record@example.org>\nSubject: Archive review\n\nThe archive is ready."
    mapping = {"message_id": "<record@example.org>", "recipient": recipient, "dataset": "configured",
               "incident_id": incident["id"], "event_id": details["evidenceIds"][0]}
    digest = hashlib.sha256(raw.encode()).hexdigest()
    link_file.write_text(json.dumps({digest: mapping}), encoding="utf-8")
    assert client.post("/api/email/analyze", json={"raw": raw}).get_json()["related_activity"]["incident_id"] == incident["id"]
    assert client.post("/api/email/analyze", json={"raw": raw + " Edited."}).get_json()["related_activity"] is None
    link_file.write_text(json.dumps({digest: dict(mapping, event_id="missing")}), encoding="utf-8")
    assert client.post("/api/email/analyze", json={"raw": raw}).get_json()["related_activity"] is None
