import argparse
import json
from pathlib import Path

from detection.model import load_model, train
from detection.pipeline import run_detection
from detection.preprocess import load_activity
from simulator.validation import csv_path

from .classifier import load_text_classifier
from .evaluation import evaluate_phishing_run
from .ingestion import load_email_dataset
from .pipeline import run_phishing_detection, train_and_save_from_directory
from .rules import PhishingSettings


def main() -> None:
    parser = argparse.ArgumentParser(description="Train phishing NLP classifier and run FTO email security detection.")
    parser.add_argument("--dataset", type=Path, required=True, help="Dataset root with raw/email_messages.csv.")
    parser.add_argument("--training-dir", type=Path, help="Optional labeled training email dataset root.")
    parser.add_argument("--model", type=Path, default=Path("data/detection/phishing_model.joblib"))
    parser.add_argument("--settings", type=Path, help="Optional JSON overrides for phishing rules and scoring.")
    parser.add_argument("--leak-model", type=Path, help="Optional Checkpoint 1 Isolation Forest JSON for correlation.")
    parser.add_argument("--evaluate", action="store_true", help="Evaluate detections against evaluation/email_ground_truth.csv.")
    args = parser.parse_args()

    try:
        dataset = load_email_dataset(args.dataset)
        settings = PhishingSettings.from_json(args.settings)
        classifier = (
            train_and_save_from_directory(args.training_dir, args.model)
            if args.training_dir
            else load_text_classifier(args.model)
        )
        leak_run = None
        if args.leak_model and all(csv_path(args.dataset, t).is_file() for t in ("employees", "auth_logs", "file_logs", "network_logs", "email_logs")):
            activity = load_activity(args.dataset)
            leak_run = run_detection(activity, load_model(args.leak_model))
        run = run_phishing_detection(dataset, classifier, leak_run=leak_run, settings=settings)
        summary = {
            "emails_analyzed": len(run.results),
            "suspicious_detected": len(run.suspicious_ids),
            "correlated_leaks": len(run.correlation["correlations"]),
            "evaluation": evaluate_phishing_run(list(run.results.values()), args.dataset) if args.evaluate else None,
        }
        print(json.dumps(summary, indent=2))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
