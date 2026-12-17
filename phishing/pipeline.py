from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from detection.pipeline import DetectionRun
from simulator.email_messages import EmailSimConfig, generate_emails
from simulator.validation import read_csv

from .classifier import (
    EmailTextClassifier, load_email_labels, load_text_classifier,
    save_text_classifier, train_text_classifier,
)
from .correlation import correlate_with_leaks
from .email_parser import parse_eml_bytes, parse_manual_submission
from .features import extract_email_features
from .identity import analyze_identity, build_known_senders
from .ingestion import EmailDataset, load_email_dataset
from .rules import PhishingSettings, evaluate_rules
from .scoring import score_email


@dataclass
class PhishingRun:
    dataset: EmailDataset
    results: dict[str, dict]
    ordered_ids: list[str]
    suspicious_ids: list[str]
    correlation: dict
    scanned_at: str
    model_info: dict


def _evaluate_message(email: dict, employees: dict[str, dict], employees_by_email: dict[str, dict],
                      known_senders: dict[str, int], nlp_score: float,
                      settings: PhishingSettings) -> dict:
    feat = extract_email_features(email)
    ident = analyze_identity(email, feat, employees, employees_by_email, known_senders)
    matches = evaluate_rules(email, feat, ident, settings)
    return score_email(email, feat, ident, matches, nlp_score, settings)


def ensure_default_classifier(model_path: Path, employees_df) -> EmailTextClassifier:
    """Load an existing classifier or train on an isolated synthetic training corpus (never eval data)."""
    if model_path.is_file():
        return load_text_classifier(model_path)
    train_cfg = EmailSimConfig(total_emails=1800, phishing_per_scenario=25, seed=901, split="train")
    train_ds = generate_emails(train_cfg, employees_df)
    messages = []
    for row in train_ds["email_messages"].to_dict("records"):
        messages.append({
            "message_id": row["message_id"],
            "subject": row["subject"],
            "body": row["body"],
        })
    model = train_text_classifier(messages, train_ds["email_ground_truth"])
    save_text_classifier(model, model_path)
    return model


def train_and_save_from_directory(training_dir: Path, model_path: Path) -> EmailTextClassifier:
    ds = load_email_dataset(training_dir)
    labels = load_email_labels(training_dir)
    model = train_text_classifier(ds.messages, labels)
    save_text_classifier(model, model_path)
    return model


def run_phishing_detection(dataset: EmailDataset, classifier: EmailTextClassifier,
                           leak_run: DetectionRun | None = None,
                           settings: PhishingSettings = PhishingSettings()) -> PhishingRun:
    # Guard against evaluating on messages used to fit the NLP classifier.
    if hasattr(classifier, "training_message_ids"):
        overlap = classifier.training_message_ids & {m["message_id"] for m in dataset.messages}
        if overlap:
            raise ValueError("Evaluation email dataset shares message IDs with the NLP training set.")

    known_senders = build_known_senders(dataset.messages, dataset.employees_by_email)
    subjects = [msg.get("subject", "") for msg in dataset.messages]
    bodies = [msg.get("body", "") for msg in dataset.messages]
    nlp_scores = classifier.score_texts(subjects, bodies)

    analyzed = []
    for msg, nlp_score in zip(dataset.messages, nlp_scores):
        item = _evaluate_message(msg, dataset.employees, dataset.employees_by_email, known_senders, nlp_score, settings)
        item["interactions"] = [
            {k: v for k, v in inter.items() if k != "parsed_time"}
            for inter in dataset.interactions_by_message.get(msg["message_id"], [])
        ]
        analyzed.append(item)

    correlation = correlate_with_leaks(analyzed, dataset.interactions_by_message, leak_run)
    for item in analyzed:
        linked = correlation["by_message"].get(item["message_id"], [])
        item["correlated_leaks"] = [
            {
                "correlation_id": c["correlation_id"],
                "leak_incident_id": c["leak_incident_id"],
                "leak_title": c["leak_title"],
                "leak_risk": c["leak_risk"],
                "leak_severity": c["leak_severity"],
                "strength": c["suspected_causal_relationship"]["strength"],
                "summary": c["suspected_causal_relationship"]["summary"],
                "caveat": c["suspected_causal_relationship"]["caveat"],
                "observed_evidence": c["observed_evidence"],
                "temporal_associations": c["temporal_associations"],
            }
            for c in linked
        ]

    analyzed.sort(key=lambda r: (-int(r["is_suspicious"]), -r["risk_score"], r["timestamp"], r["message_id"]))
    results = {item["message_id"]: item for item in analyzed}
    ordered_ids = [item["message_id"] for item in analyzed]
    suspicious_ids = [item["message_id"] for item in analyzed if item["is_suspicious"]]
    scanned_at = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    model_info = {
        "model_type": getattr(classifier, "model_type", "custom"),
        "trained_at": getattr(classifier, "trained_at", None),
        "training_samples": getattr(classifier, "training_samples", None),
    }
    return PhishingRun(dataset, results, ordered_ids, suspicious_ids, correlation, scanned_at, model_info)


def analyze_single_email(record: dict, employees: dict[str, dict], employees_by_email: dict[str, dict],
                         classifier: EmailTextClassifier, settings: PhishingSettings = PhishingSettings()) -> dict:
    nlp_score = classifier.score_texts([record.get("subject", "")], [record.get("body", "")])[0]
    result = _evaluate_message(record, employees, employees_by_email, {}, nlp_score, settings)
    result["interactions"] = []
    result["correlated_leaks"] = []
    result["manual_submission"] = True
    return result


def analyze_manual_payload(payload: dict, dataset_root: Path, classifier: EmailTextClassifier,
                           settings: PhishingSettings = PhishingSettings()) -> dict:
    employees_df = read_csv(dataset_root, "employees")
    employees = {row["employee_id"]: row for row in employees_df.to_dict("records")}
    by_email = {row["email"].strip().lower(): row for row in employees.values()}
    record = parse_manual_submission(payload)
    return analyze_single_email(record, employees, by_email, classifier, settings)


def analyze_eml_upload(raw_bytes: bytes, dataset_root: Path, classifier: EmailTextClassifier,
                       settings: PhishingSettings = PhishingSettings()) -> dict:
    employees_df = read_csv(dataset_root, "employees")
    employees = {row["employee_id"]: row for row in employees_df.to_dict("records")}
    by_email = {row["email"].strip().lower(): row for row in employees.values()}
    record = parse_eml_bytes(raw_bytes)
    return analyze_single_email(record, employees, by_email, classifier, settings)
