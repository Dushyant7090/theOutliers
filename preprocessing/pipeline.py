import argparse
from dataclasses import dataclass
from pathlib import Path
import json

import pandas as pd

from simulator.config import CLASSIFICATIONS
from .baselines import fit_baselines
from .features import aggregate
from .ingestion import load_raw
from .relationships import Activity, external, preprocess
from .transformations import fit, transform


KEYS = ("event_id", "timestamp", "employee_id", "session_id", "device_id")


@dataclass
class PreparedDataset:
    activity: Activity
    sessions: pd.DataFrame
    days: pd.DataFrame
    normalized: pd.DataFrame
    evidence: dict


def prepare(directory: Path, windows=(7, 30)) -> PreparedDataset:
    if not windows or any(window < 1 for window in windows) or len(windows) != len(set(windows)):
        raise ValueError("Provide distinct positive rolling windows in days.")
    activity = preprocess(load_raw(directory))
    sessions, days, transfers = aggregate(activity, sorted(windows))
    events = sorted(activity.events.values(), key=lambda event: (event.time, event.id))
    normalized = pd.DataFrame([
        dict({key: event.row[key] for key in KEYS}, event_type=event.table.removesuffix("_logs"),
             source_dataset=event.table + ".csv", source_row=event.source_row,
             source_attributes=json.dumps({key: value for key, value in event.row.items() if key not in KEYS},
                                          sort_keys=True))
        for event in events
    ])
    evidence = {
        "sessions": [{"ml_row": index, "employee_id": row.employee_id, "session_id": row.session_id,
                      "event_ids": [event.id for event in activity.sessions[row.session_id]]}
                     for index, row in enumerate(sessions.itertuples(index=False))],
        "transfers": {},
    }
    for items in transfers.values():
        for item in items:
            employee = activity.employees[item.employee]
            read = item.read
            repositories = json.loads(employee["authorized_repositories"])
            evidence["transfers"][item.event.id] = {
                "read_event_id": read.id if read else None, "login_event_id": item.login.id if item.login else None,
                "network_copy_event_ids": [copy.id for copy in item.copies], "classification": read.row["classification"] if read else None,
                "repository": read.row["repository"] if read else None, "file_size_bytes": read.row["file_size_bytes"] if read else None,
                "employee_id": item.employee, "employee_clearance": employee["clearance_level"],
                "authorized_repositories": repositories, "approved": item.approved,
                "repository_authorized": read.row["repository"] in repositories if read else None,
                "within_clearance": CLASSIFICATIONS.index(read.row["classification"])
                <= CLASSIFICATIONS.index(employee["clearance_level"]) if read else None,
                "external": external(item.event) is not None, "destination": item.destination, "bytes": item.size,
            }
    return PreparedDataset(activity, sessions, days, normalized, evidence)


def write_json(path, data):
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(data, stream, allow_nan=False, sort_keys=True, separators=(",", ":"))
        stream.write("\n")


def run(training_dir, testing_dir, output_dir, windows=(7, 30), minimum=5, *, require_prior_training=False):
    if minimum < 1:
        raise ValueError("The minimum baseline sample size must be positive.")
    training, testing = prepare(training_dir, windows), prepare(testing_dir, windows)
    if training.activity.events.keys() & testing.activity.events.keys():
        raise ValueError("Training and testing contain overlapping event IDs.")
    training_is_prior = training.activity.last_day < testing.activity.first_day
    if require_prior_training and not training_is_prior:
        raise ValueError("The reference training period must end before the testing period begins.")
    baseline = fit_baselines(training.sessions, training.days, training.activity.employees, minimum)
    for dataset in (training, testing):
        baseline.apply(dataset.sessions, dataset.activity.employees)
    schema = fit(training.sessions)
    matrices = [transform(dataset.sessions, schema) for dataset in (training, testing)]
    metadata = {"rolling_windows_days": sorted(windows), "office_timezone": "UTC+05:30",
                "minimum_baseline_samples": minimum, "training_precedes_testing": training_is_prior,
                "dataset_splits": {}}
    for name, dataset, matrix in zip(("training", "testing"), (training, testing), matrices):
        directory = Path(output_dir) / name
        directory.mkdir(parents=True, exist_ok=True)
        for filename, frame in (("normalized_events", dataset.normalized), ("session_features", dataset.sessions),
                                ("employee_daily_features", dataset.days), ("ml_features", matrix)):
            frame.to_csv(directory / f"{filename}.csv", index=False, lineterminator="\n")
        write_json(directory / "evidence_index.json", dataset.evidence)
        metadata["dataset_splits"][name] = {
            "input": dataset.activity.counts, "normalized_events": len(dataset.normalized),
            "session_rows": len(dataset.sessions), "employee_day_rows": len(dataset.days),
            "ml_columns": len(matrix.columns), "first_day": dataset.activity.first_day.isoformat(),
            "last_day": dataset.activity.last_day.isoformat(),
        }
    artifacts = Path(output_dir) / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    write_json(artifacts / "employee_baselines.json", baseline.employee)
    write_json(artifacts / "department_baselines.json", dict(departments=baseline.department, population=baseline.population))
    write_json(artifacts / "feature_schema.json", schema)
    write_json(artifacts / "preprocessing_metadata.json", metadata)
    return metadata


def main():
    parser = argparse.ArgumentParser(description="Prepare FTO behavioral features and evidence from raw logs.")
    parser.add_argument("--training-dir", type=Path, required=True, help="Directory containing trusted normal-only data.")
    parser.add_argument("--testing-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("data/processed"))
    parser.add_argument("--windows", nargs="+", type=int, default=[7, 30])
    parser.add_argument("--minimum-baseline-samples", type=int, default=5)
    parser.add_argument("--require-prior-training", action="store_true", help="Require the training dates to precede testing.")
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.training_dir, args.testing_dir, args.output_dir, args.windows,
                             args.minimum_baseline_samples, require_prior_training=args.require_prior_training), indent=2))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
