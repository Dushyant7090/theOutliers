import argparse
import json
from pathlib import Path

from .evaluation import evaluate
from .model import load_model, save_model, train
from .pipeline import run_detection
from .preprocess import load_activity
from .rules import load_settings


def main():
    parser = argparse.ArgumentParser(description="Train on earlier normal logs and detect independently on held-out logs.")
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--training-dir", type=Path, help="Train using this earlier normal-only dataset.")
    parser.add_argument("--model", type=Path, default=Path("data/detection/model.json"))
    parser.add_argument("--settings", type=Path, help="Optional JSON overrides for detection thresholds and weights.")
    parser.add_argument("--evaluate", action="store_true", help="Compare completed detections with evaluation labels.")
    args = parser.parse_args()
    try:
        activity = load_activity(args.dataset)
        settings = load_settings(args.settings)
        model = train(load_activity(args.training_dir)) if args.training_dir else load_model(args.model)
        result = run_detection(activity, model, settings)
        if args.training_dir:
            save_model(model, args.model)
        print(json.dumps({
            "activity_events": len(activity.events), "scored_sessions": len(result.session_scores),
            "detected_incidents": len(result.incidents),
            "evaluation": evaluate(result, args.dataset) if args.evaluate else None,
        }, indent=2))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
