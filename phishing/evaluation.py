from pathlib import Path

from simulator.email_messages import PHISHING_SCENARIOS, email_csv_path
from .classifier import load_email_labels


def _binary_metrics(positive_ids: set[str], predicted_ids: set[str], all_ids: set[str]) -> dict:
    tp = len(positive_ids & predicted_ids)
    fp = len(predicted_ids - positive_ids)
    fn = len(positive_ids - predicted_ids)
    tn = len(all_ids - positive_ids - predicted_ids)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else None
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
    }


def evaluate_phishing_run(analyzed_emails: list[dict], root: Path, nlp_threshold: float = 0.5) -> dict:
    """Compare NLP-only and combined phishing detection against separate evaluation/email_ground_truth.csv."""
    gt_path = email_csv_path(Path(root), "email_ground_truth")
    if not gt_path.is_file():
        return {"available": False}

    labels_df = load_email_labels(root)
    all_ids = {item["message_id"] for item in analyzed_emails}
    pos_rows = labels_df[labels_df["is_phishing"].astype(str).str.lower() == "true"]
    positive_ids = set(pos_rows["message_id"]) & all_ids

    combined_pred = {item["message_id"] for item in analyzed_emails if item["is_suspicious"]}
    nlp_pred = {item["message_id"] for item in analyzed_emails if item["nlp_score"] >= nlp_threshold}

    combined = _binary_metrics(positive_ids, combined_pred, all_ids)
    nlp_only = _binary_metrics(positive_ids, nlp_pred, all_ids)

    by_scenario = {}
    for scenario in PHISHING_SCENARIOS:
        scen_ids = set(pos_rows.loc[pos_rows["scenario_type"] == scenario, "message_id"]) & all_ids
        if not scen_ids:
            continue
        by_scenario[scenario] = {
            "total": len(scen_ids),
            "combined_detected": len(scen_ids & combined_pred),
            "nlp_detected": len(scen_ids & nlp_pred),
            "combined_rate": len(scen_ids & combined_pred) / len(scen_ids),
            "nlp_rate": len(scen_ids & nlp_pred) / len(scen_ids),
        }

    return {
        "available": True,
        "total_emails": len(all_ids),
        "phishing_emails": len(positive_ids),
        "legitimate_emails": len(all_ids - positive_ids),
        "nlp_threshold": nlp_threshold,
        "nlp_only": nlp_only,
        "combined": combined,
        "scenarios": by_scenario,
        "note": (
            "Evaluation metrics compare independent predictions against separate synthetic ground-truth labels. "
            "Synthetic benchmark scores may differ on real enterprise mail."
        ),
    }
