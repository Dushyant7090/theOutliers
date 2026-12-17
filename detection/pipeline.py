from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from simulator.normal_activity import timestamp

from .model import Model, anomaly_scores
from .preprocess import Activity
from .rules import Settings, TITLES, detect_rules


@dataclass
class DetectionRun:
    activity: Activity
    incidents: dict
    session_scores: dict
    transfer_ids: set[str]
    scanned_at: str


def run_detection(activity: Activity, model: Model, settings: Settings = Settings()) -> DetectionRun:
    scores = anomaly_scores(model, activity)
    signals = detect_rules(activity, model.baseline, settings)
    parents = {}

    def root(event_id):
        parents.setdefault(event_id, event_id)
        while parents[event_id] != event_id:
            parents[event_id] = parents[parents[event_id]]
            event_id = parents[event_id]
        return event_id

    buckets = {}
    for signal in signals:
        first = signal.transfers[0].event.id
        for transfer in signal.transfers:
            event_id = transfer.event.id
            bucket = (transfer.event.row["session_id"], transfer.destination)
            other = buckets.setdefault(bucket, event_id)
            parents[root(event_id)] = root(first)
            parents[root(other)] = root(first)

    merged = defaultdict(list)
    for signal in signals:
        merged[root(signal.transfers[0].event.id)].append(signal)
    incidents = {}
    detected = set()
    scanned_at = timestamp(datetime.now(UTC))
    for group in merged.values():
        transfers = {transfer.event.id: transfer for signal in group for transfer in signal.transfers}
        evidence = {}
        for transfer in transfers.values():
            attempts = (event for event in transfer.failures if transfer.login and
                        timedelta(0) < transfer.login.time - event.time <= timedelta(minutes=settings.auth_failure_window_minutes))
            for event in (transfer.event, transfer.read, transfer.login, *attempts, *transfer.copies):
                if event:
                    evidence[event.id] = event
        timeline = sorted(evidence.values(), key=lambda event: (event.time, event.id))
        session_ids = {event.row["session_id"] for event in timeline}
        anomaly = max(scores[session] for session in session_ids)
        rules = sorted({signal.rule for signal in group}, key=lambda rule: (-settings.rule_weights[rule], rule))
        base = settings.rule_weights[rules[0]]
        additional = settings.extra_rule_points * (len(rules) - 1)
        anomaly_points = settings.anomaly_points * anomaly
        raw_risk = round(base + additional + anomaly_points)
        risk = min(100, raw_risk)
        severity = ("Low", "Medium", "High", "Critical")[sum(risk >= limit for limit in settings.severity_thresholds)]
        employee = activity.employees[timeline[0].row["employee_id"]]
        incident_id = str(uuid5(NAMESPACE_URL, "fto:" + ",".join(sorted(transfers))))
        incidents[incident_id] = {
            "id": incident_id, "scenario": rules[0], "title": TITLES[rules[0]],
            "start": timestamp(timeline[0].time), "end": timestamp(timeline[-1].time), "detectedAt": scanned_at,
            "employee": {key: employee[key] for key in ("employee_id", "display_name", "department", "role", "clearance_level")},
            "events": [event.as_json() for event in timeline], "eventCount": len(timeline),
            "evidenceIds": [event.id for event in timeline], "transferIds": sorted(transfers),
            "destinations": sorted({transfer.destination for transfer in transfers.values()}),
            "transferDays": sorted({transfer.event.day.isoformat() for transfer in transfers.values()}),
            "bytes": sum(transfer.size for transfer in transfers.values()), "sessionCount": len(session_ids),
            "risk": risk, "severity": severity, "anomalyScore": round(anomaly, 4), "rules": rules,
            "riskBreakdown": {"base": base, "additional": additional, "anomaly": round(anomaly_points, 4),
                              "beforeCap": raw_risk, "weights": {rule: settings.rule_weights[rule] for rule in rules}},
            "reasons": list(dict.fromkeys(signal.reason for signal in group)),
        }
        detected.update(transfers)
    return DetectionRun(activity, incidents, scores, detected, scanned_at)
