from datetime import datetime
from pathlib import Path

from simulator.validation import csv_path, read_csv
from .pipeline import DetectionRun


def evaluate(run: DetectionRun, root: Path) -> dict:
    if not csv_path(root, "ground_truth").is_file():
        return {"available": False}
    labels = read_csv(root, "ground_truth")
    truth = {}
    for incident_id, group in labels.groupby("incident_id"):
        first = group.iloc[0]
        truth[incident_id] = (first["scenario_type"], first["employee_id"], set(group["event_id"]),
                              datetime.fromisoformat(first["incident_start"]),
                              datetime.fromisoformat(first["incident_end"]))

    choices = {}
    for incident_id, incident in run.incidents.items():
        start = datetime.fromisoformat(incident["start"])
        end = datetime.fromisoformat(incident["end"])
        evidence = set(incident["evidenceIds"])
        overlaps = []
        for ground_id, (_, employee, events, lower, upper) in truth.items():
            shared = len(evidence & events)
            if employee == incident["employee"]["employee_id"] and shared and start <= upper and lower <= end:
                overlaps.append((shared, ground_id))
        choices[incident_id] = [ground_id for _, ground_id in sorted(overlaps, key=lambda pair: (-pair[0], pair[1]))]

    matches = {}

    def assign(incident_id, visited):
        for ground_id in choices[incident_id]:
            if ground_id in visited:
                continue
            visited.add(ground_id)
            if ground_id not in matches or assign(matches[ground_id], visited):
                matches[ground_id] = incident_id
                return True
        return False

    for incident_id in sorted(choices, key=lambda item: (len(choices[item]), item)):
        assign(incident_id, set())
    tp = len(matches)
    fp = len(run.incidents) - tp
    fn = len(truth) - tp
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    by_scenario = {}
    for ground_id, (scenario, *_metadata) in truth.items():
        count = by_scenario.setdefault(scenario, {"total": 0, "matched": 0})
        count["total"] += 1
        count["matched"] += int(ground_id in matches)
    labeled_ids = set(labels["event_id"])
    positive_transfers = {transfer.event.id for transfer in run.activity.transfers
                          if any(event.id in labeled_ids for event in (transfer.event, *transfer.copies))}
    universe = {transfer.event.id for transfer in run.activity.transfers}
    predicted = run.transfer_ids
    return {
        "available": True, "tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall,
        "f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None, "scenarios": by_scenario,
        "matrix": {"tp": len(positive_transfers & predicted), "fp": len(predicted - positive_transfers),
                   "fn": len(positive_transfers - predicted), "tn": len(universe - positive_transfers - predicted)},
    }
