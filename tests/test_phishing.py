from datetime import UTC, date, datetime, timedelta
from email.message import EmailMessage
import io
import json

import pandas as pd
import pytest

from app import create_app
from detection.model import train as train_leak_model
from detection.pipeline import run_detection
from detection.preprocess import load_activity
from phishing.classifier import load_text_classifier, save_text_classifier, train_text_classifier
from phishing.correlation import correlate_with_leaks
from phishing.email_parser import MAX_EML_BYTES, parse_eml_bytes, parse_manual_submission
from phishing.evaluation import evaluate_phishing_run
from phishing.features import analyze_attachments, analyze_urls, check_domain_lookalike, has_unicode_or_idn_anomalies, normalize_domain
from phishing.identity import analyze_identity
from phishing.ingestion import load_email_dataset
from phishing.pipeline import analyze_manual_payload, run_phishing_detection
from phishing.rules import PhishingSettings, evaluate_rules
from phishing.scoring import score_email
from simulator.config import SimulationConfig
from simulator.email_messages import EMAIL_SCHEMAS, EmailSimConfig, PHISHING_SCENARIOS, email_csv_path, export_email_datasets, generate_emails, validate_email_datasets
from simulator.generate import export as export_activity, generate as generate_activity


@pytest.fixture(scope="module")
def train_env(tmp_path_factory):
    root = tmp_path_factory.mktemp("email_train")
    cfg = SimulationConfig(employees=12, days=7, seed=101, start_date=date(2024, 12, 1), scenarios=())
    activity = generate_activity(cfg)
    export_activity(root, activity, cfg)
    ecfg = EmailSimConfig(total_emails=400, phishing_per_scenario=8, seed=201, split="train", start_date=date(2024, 12, 1), days=7)
    emails = generate_emails(ecfg, activity["employees"], activity_dir=root)
    export_email_datasets(root, emails, activity["employees"], ecfg)
    return root, activity, emails


@pytest.fixture(scope="module")
def eval_env(tmp_path_factory):
    root = tmp_path_factory.mktemp("email_eval")
    cfg = SimulationConfig(employees=15, days=10, seed=303, incidents_per_scenario=2, start_date=date(2025, 1, 6))
    activity = generate_activity(cfg)
    export_activity(root, activity, cfg)
    ecfg = EmailSimConfig(total_emails=500, phishing_per_scenario=4, seed=404, split="eval", start_date=date(2025, 1, 6), days=10)
    emails = generate_emails(ecfg, activity["employees"], activity_dir=root)
    export_email_datasets(root, emails, activity["employees"], ecfg)
    return root, activity, emails


def test_email_generation_schemas_and_ground_truth_isolation(eval_env):
    root, activity, emails = eval_env
    assert set(emails.keys()) == set(EMAIL_SCHEMAS.keys())
    assert len(emails["email_messages"]) == 500
    labels = emails["email_ground_truth"]
    assert set(labels["scenario_type"]) == set(PHISHING_SCENARIOS)
    # Raw tables must never contain scenario names, incident IDs, or template family tags.
    forbidden = set(PHISHING_SCENARIOS) | set(labels["email_incident_id"]) | set(labels["template_family"])
    for table in ("email_messages", "email_interactions"):
        assert not (forbidden & set(emails[table].to_numpy().flatten()))
    validate_email_datasets(emails, activity["employees"])


def test_domain_normalization_unicode_and_lookalikes():
    assert normalize_domain("  FTO.EXAMPLE. ") == "fto.example"
    lk_typo = check_domain_lookalike("ft0.example")
    assert lk_typo and lk_typo["target"] == "fto.example"
    lk_uni = check_domain_lookalike("ftо.example")  # Cyrillic 'о'
    assert lk_uni and lk_uni["type"] == "unicode_homoglyph"
    idn_flag, _ = has_unicode_or_idn_anomalies("xn--ft-9ja.example")
    assert idn_flag
    assert check_domain_lookalike("fto.example") is None
    assert check_domain_lookalike("summit.example") is None


def test_identity_rules_urls_attachments_and_auth_handling(eval_env):
    _, activity, _ = eval_env
    emp = activity["employees"].iloc[0].to_dict()
    employees = {row["employee_id"]: row for row in activity["employees"].to_dict("records")}
    by_email = {row["email"].lower(): row for row in employees.values()}

    # Impersonation using real employee display_name from external lookalike domain + link mismatch + double ext
    phish = {
        "message_id": "test-phish-1",
        "timestamp": "2025-01-08T09:15:00Z",
        "sender_name": emp["display_name"],
        "sender_email": "exec@fto-corp.example",
        "recipient_email": emp["email"],
        "employee_id": emp["employee_id"],
        "direction": "inbound",
        "reply_to": "wire@quickbox.example",
        "subject": "Urgent wire transfer needed today",
        "body": "Sign in at [https://sso.fto.example/login](https://198.51.100.42/auth?redirect=token) and open bonus.pdf.exe",
        "urls": ["https://198.51.100.42/auth?redirect=token"],
        "attachment_names": ["bonus.pdf.exe"],
        "attachment_types": ["exe"],
        "attachment_sizes": [20480],
        "spf_result": "fail",
        "dkim_result": "none",
        "dmarc_result": "fail",
        "auth_source": "simulated_telemetry",
    }
    url_res = analyze_urls(phish["urls"], phish["body"])
    assert len(url_res["link_mismatches"]) == 1
    assert any(u["suspicious_reasons"] for u in url_res["urls"])
    att_res = analyze_attachments(phish["attachment_names"], phish["attachment_types"], phish["attachment_sizes"])
    assert att_res[0]["double_extension"] and att_res[0]["unsafe_extension"]

    from phishing.features import extract_email_features
    feat = extract_email_features(phish)
    ident = analyze_identity(phish, feat, employees, by_email)
    assert ident.impersonates_employee and ident.domain_lookalike and ident.reply_to_mismatch["type"] == "cross_domain"
    rules = evaluate_rules(phish, feat, ident, PhishingSettings())
    rule_ids = {r.rule_id for r in rules}
    assert {"employee_display_name_impersonation", "lookalike_domain", "reply_to_mismatch",
            "link_text_mismatch", "double_extension_attachment", "spf_failure", "dmarc_failure"} <= rule_ids
    scored = score_email(phish, feat, ident, rules, 0.9)
    assert scored["is_suspicious"] and scored["severity"] in {"High", "Critical"}
    assert 0 <= scored["risk_score"] <= 100
    assert "not independent live DNS" in scored["supporting_evidence"]["authentication"]["disclaimer"]

    # Missing auth ('none') + single weak indicator (external partner with same-domain reply-to) must NOT be flagged.
    benign = {
        "message_id": "test-benign-1",
        "timestamp": "2025-01-08T10:00:00Z",
        "sender_name": "Summit Billing",
        "sender_email": "billing@summit.example",
        "recipient_email": emp["email"],
        "employee_id": emp["employee_id"],
        "direction": "inbound",
        "reply_to": "ar-desk@summit.example",
        "subject": "Monthly statement #412",
        "body": "Hello, please find your monthly statement attached.",
        "urls": [],
        "attachment_names": ["statement.pdf"],
        "attachment_types": ["pdf"],
        "attachment_sizes": [4096],
        "spf_result": "none",
        "dkim_result": "none",
        "dmarc_result": "none",
        "auth_source": "simulated_telemetry",
    }
    b_feat = extract_email_features(benign)
    b_ident = analyze_identity(benign, b_feat, employees, by_email)
    b_rules = evaluate_rules(benign, b_feat, b_ident)
    assert not any(r.rule_id in {"spf_failure", "dkim_failure", "dmarc_failure"} for r in b_rules)
    b_scored = score_email(benign, b_feat, b_ident, b_rules, 0.1)
    assert not b_scored["is_suspicious"] and b_scored["severity"] == "Low"


def test_nlp_training_persistence_edge_cases_and_leakage_guard(train_env, eval_env, tmp_path):
    train_root, _, train_emails = train_env
    eval_root, _, _ = eval_env
    train_ds = load_email_dataset(train_root)
    model = train_text_classifier(train_ds.messages, train_emails["email_ground_truth"])
    model_path = tmp_path / "phish.joblib"
    save_text_classifier(model, model_path)
    reloaded = load_text_classifier(model_path)

    # Empty/malformed email text must return safe 0.0 score without raising.
    assert reloaded.score_texts(["", None], ["", 123]) == [0.0, 0.0]

    # Disjoint training vs evaluation run succeeds and evaluates cleanly without ground truth in raw inputs.
    eval_ds = load_email_dataset(eval_root)
    run = run_phishing_detection(eval_ds, reloaded)
    report = evaluate_phishing_run(list(run.results.values()), eval_root)
    assert report["available"] and report["combined"]["recall"] >= 0.9
    assert report["combined"]["precision"] >= 0.9
    assert set(report["scenarios"].keys()) == set(PHISHING_SCENARIOS)

    # Evaluating on training messages themselves must be rejected.
    with pytest.raises(ValueError, match="shares message IDs"):
        run_phishing_detection(train_ds, reloaded)


def test_cross_checkpoint_correlation_and_anti_false_correlation(train_env, eval_env):
    train_root, _, train_emails = train_env
    eval_root, _, eval_emails = eval_env
    model = train_text_classifier(load_email_dataset(train_root).messages, train_emails["email_ground_truth"])
    leak_model = train_leak_model(load_activity(train_root))
    leak_run = run_detection(load_activity(eval_root), leak_model)
    email_ds = load_email_dataset(eval_root)
    prun = run_phishing_detection(email_ds, model, leak_run=leak_run)

    # Expected true coupled phishing -> leak correlations should be found.
    assert len(prun.correlation["correlations"]) >= 1
    first_corr = prun.correlation["correlations"][0]
    stages = [s["stage"] for s in first_corr["observed_evidence"]]
    assert "Suspicious email received" in stages and "Recorded email interaction" in stages
    assert "Potential data leakage" in stages
    assert first_corr["temporal_associations"]["email_to_leak_seconds"] > 0

    # Decoy candidates (same employee with no click, or click after leak) must be rejected.
    assert len(prun.correlation["rejected_candidates"]) >= 1

    # Direct negative test: same employee, phishing with NO interaction must NOT correlate.
    sample_leak = next(iter(leak_run.incidents.values()))
    fake_email = {
        "message_id": "no-click-email",
        "timestamp": "2025-01-01T00:00:00Z",
        "employee_id": sample_leak["employee"]["employee_id"],
        "is_suspicious": True,
        "threat_label": "Credential phishing",
        "subject": "Fake reset",
        "sender": {"email": "bad@ft0.example"},
        "risk_score": 80,
        "severity": "Critical",
    }
    res = correlate_with_leaks([fake_email], {}, leak_run)
    assert res["correlations"] == [] and len(res["rejected_candidates"]) >= 1

    # Reversed timestamp (email clicked AFTER leak ended) must NOT correlate.
    after_time = datetime.fromisoformat(sample_leak["end"]) + timedelta(hours=1)
    later_email = dict(fake_email, message_id="after-leak", timestamp=after_time.isoformat())
    later_inter = {
        "after-leak": [{
            "interaction_id": "i1",
            "message_id": "after-leak",
            "timestamp": (after_time + timedelta(minutes=2)).isoformat(),
            "parsed_time": after_time + timedelta(minutes=2),
            "employee_id": sample_leak["employee"]["employee_id"],
            "session_id": "unrelated-session",
            "device_id": "dev-1",
            "action": "link_click",
            "target_url": "https://ft0.example",
        }]
    }
    res_rev = correlate_with_leaks([later_email], later_inter, leak_run)
    assert res_rev["correlations"] == [] and len(res_rev["rejected_candidates"]) >= 1


def test_eml_parsing_manual_analysis_and_flask_apis(train_env, eval_env, tmp_path):
    train_root, _, train_emails = train_env
    eval_root, _, _ = eval_env
    model = train_text_classifier(load_email_dataset(train_root).messages, train_emails["email_ground_truth"])
    save_text_classifier(model, tmp_path / "phishing_model.joblib")

    # Build a synthetic .eml with HTML link mismatch and unsafe attachment
    eml = EmailMessage()
    eml["From"] = "Security Desk <alert@ft0.example>"
    eml["To"] = "employee0001@fto.example"
    eml["Reply-To"] = "capture@quickbox.example"
    eml["Subject"] = "Urgent password verification"
    eml["Authentication-Results"] = "mx.fto.example; spf=fail; dkim=none; dmarc=fail"
    eml.set_content("Verify your password now.")
    eml.add_alternative('<p>Click <a href="https://ft0.example/steal">https://sso.fto.example/login</a></p><script>alert(1)</script>', subtype="html")
    eml.add_attachment(b"harmless-bytes", maintype="application", subtype="octet-stream", filename="reset.pdf.exe")
    raw_eml = eml.as_bytes()

    parsed = parse_eml_bytes(raw_eml)
    assert parsed["spf_result"] == "fail" and parsed["attachment_names"] == ["reset.pdf.exe"]
    assert "https://ft0.example/steal" in parsed["urls"]

    with pytest.raises(ValueError, match="size limit"):
        parse_eml_bytes(b"x" * (MAX_EML_BYTES + 1))

    client = create_app(eval_root, tmp_path).test_client()
    assert client.get("/api/emails/datasets").status_code == 200
    ov_resp = client.get("/api/emails/overview")
    assert ov_resp.status_code == 200
    ov = ov_resp.get_json()
    assert ov["available"] and ov["counts"]["totalEmails"] == 500
    assert ov["counts"]["suspiciousEmails"] >= 20

    first_id = ov["emails"][0]["message_id"]
    detail = client.get(f"/api/emails/{first_id}")
    assert detail.status_code == 200 and detail.get_json()["message_id"] == first_id

    assert client.get("/api/emails/impersonations").get_json()["count"] >= 1
    assert client.get("/api/emails/correlations").get_json()["available"] is True
    assert client.get("/api/emails/evaluation").get_json()["available"] is True

    # Manual JSON submission
    manual_resp = client.post("/api/emails/analyze", json={
        "sender_name": "IT Support",
        "sender_email": "help@ft0.example",
        "subject": "Urgent password reset",
        "body": "Log in at https://ft0.example/login",
        "spf_result": "fail",
    })
    assert manual_resp.status_code == 200 and manual_resp.get_json()["is_suspicious"]

    # Manual .eml upload
    eml_resp = client.post("/api/emails/analyze", data={"file": (io.BytesIO(raw_eml), "sample.eml")}, content_type="multipart/form-data")
    assert eml_resp.status_code == 200 and eml_resp.get_json()["risk_score"] >= 50

    # Invalid file extension rejected cleanly
    bad_ext = client.post("/api/emails/analyze", data={"file": (io.BytesIO(raw_eml), "bad.txt")}, content_type="multipart/form-data")
    assert bad_ext.status_code == 422

    # Save email investigation note & download report
    save_note = client.put(f"/api/emails/{first_id}/investigation", json={
        "status": "Investigating", "notes": "Confirmed lookalike", "conclusion": "Pending",
    })
    assert save_note.status_code == 200
    rep = client.get(f"/api/emails/{first_id}/report")
    assert rep.status_code == 200 and "attachment" in rep.headers["Content-Disposition"]
