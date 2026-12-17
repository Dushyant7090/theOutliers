import argparse
import json
from pathlib import Path

from .analysis import analyze
from .classifier import train
from .corpus import download, prepare
from .parsing import parse_email


def metrics(pairs):
    tp = sum(truth and flagged for truth, flagged in pairs)
    tn = sum(not truth and not flagged for truth, flagged in pairs)
    fp = sum(not truth and flagged for truth, flagged in pairs)
    fn = sum(truth and not flagged for truth, flagged in pairs)
    ratio = lambda a, b: a / b if b else None
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn, "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn), "accuracy": ratio(tp + tn, len(pairs))}


def main():
    parser = argparse.ArgumentParser(description="Prepare, fit and evaluate on checksummed real email corpora.")
    parser.add_argument("--directory", type=Path, default=Path("data/email"))
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--backend", choices=("sklearn", "scipy"), default="sklearn")
    args = parser.parse_args()
    root = args.directory
    try:
        if args.download:
            download(root / "corpus")
        data = root / "prepared"
        manifest = prepare(root / "corpus", data)
        pairs = {"nlp": [], "combined": []}
        with (data / "train.jsonl").open(encoding="utf-8") as stream:
            model = train([json.loads(line) for line in stream], args.backend)
        unavailable = 0
        with (data / "test.jsonl").open(encoding="utf-8") as stream:
            for line in stream:
                row = json.loads(line)
                body = row["body"][:120_000]
                message = parse_email(fields={"subject": row["subject"], "body": body})
                result = analyze(message, model=model)
                score = result["nlp_score"]
                unavailable += int(score is None)
                pairs["nlp"].append((row["label"], score is not None and score >= .5))
                pairs["combined"].append((row["label"], result["severity"] != "Low"))
        report = {**manifest, "backend": model.backend, "unscorable_nlp": unavailable,
                  "evaluation_scope": "Held-out research subject/body. No trusted identities or authenticated MIME metadata.",
                  **{key: metrics(value) for key, value in pairs.items()}}
        model.save(root / "model.json")
        (root / "evaluation.json").write_text(json.dumps(report, indent=2, allow_nan=False), encoding="utf-8")
        print(json.dumps(report, indent=2))
    except (OSError, ValueError, ImportError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
