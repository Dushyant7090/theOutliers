from datetime import date
from uuid import uuid4

import pandas as pd
import numpy as np
import pytest

from detection.evaluation import evaluate
from detection.model import anomaly_scores, create_tree, isolation_scores, load_model, save_model, train
from detection.pipeline import DetectionRun, run_detection
from detection.preprocess import features, load_activity, preprocess
from detection.rules import Settings, detect_rules
from simulator.config import SCENARIOS, SimulationConfig
from simulator.generate import export, generate


@pytest.fixture(scope="module")
def baseline():
    normal = generate(SimulationConfig(employees=10, days=7, seed=177, start_date=date(2024, 12, 1), scenarios=()))
    return preprocess(normal)


@pytest.fixture(scope="module")
def heldout():
    config = SimulationConfig(employees=12, days=8, seed=311, incidents_per_scenario=2)
    return config, generate(config)


def test_isolation_forest_persistence_and_time_guard(baseline, heldout, tmp_path):
    activity = preprocess(heldout[1])
    model = train(baseline)
    save_model(model, tmp_path / "test.json")
    scores = anomaly_scores(load_model(tmp_path / "test.json"), activity)
    assert scores == anomaly_scores(model, activity)
    assert len(scores) == len(activity.sessions)
    assert all(0 <= score <= 1 for score in scores.values())
    assert all(not {"id", "scenario", "label"}.intersection(name.split("_")) for name in model.columns)
    with pytest.raises(ValueError, match="end before"):
        anomaly_scores(model, baseline)


def test_isolation_trees_score_an_isolated_value_above_a_dense_cluster():
    rng = np.random.default_rng(25)
    sample = np.array([[value] for value in range(64)] + [[900]])
    trees = [create_tree(sample[rng.permutation(len(sample))], rng, 7) for _ in range(40)]
    typical, isolated = isolation_scores(trees, np.array([[32], [900]]), len(sample))
    assert isolated > typical


def test_rules_and_legitimate_exceptions(baseline, heldout):
    model = train(baseline)
    assert not detect_rules(baseline, model.baseline, Settings())
    activity = preprocess(heldout[1])
    hits = detect_rules(activity, model.baseline, Settings())
    assert {hit.rule for hit in hits} == set(SCENARIOS)
    assert all(not transfer.approved for hit in hits for transfer in hit.transfers)
    assert any(transfer.approved and transfer.size > 64 * 1024**2 for transfer in baseline.transfers)
    assert (features(baseline)["prior_active_days"] == 0).any()
    first_day = features(baseline).loc[
        [session for session, events in baseline.sessions.items() if events[-1].day == baseline.first_day]
    ]
    assert first_day["prior_average_log_bytes"].eq(0).all()


def test_evidence_risk_and_one_to_one_evaluation(baseline, heldout, tmp_path):
    config, datasets = heldout
    export(tmp_path, datasets, config)
    result = run_detection(load_activity(tmp_path), train(baseline))
    report = evaluate(result, tmp_path)
    assert report["tp"] + report["fn"] == 10
    assert report["tp"] + report["fp"] == len(result.incidents)
    assert report["tp"] >= 9
    incident = next(item for item in result.incidents.values() if item["scenario"] == "repeated_suspicious_transfers")
    assert incident["risk"] >= 74 and incident["sessionCount"] >= 3
    assert set(incident["rules"]) >= {"insider_data_leakage", "repeated_suspicious_transfers"}
    assert [event["timestamp"] for event in incident["events"]] == sorted(event["timestamp"] for event in incident["events"])
    assert set(incident["evidenceIds"]) <= result.activity.events.keys()
    duplicate = DetectionRun(result.activity, {**result.incidents, "duplicate": incident},
                             result.session_scores, result.transfer_ids, result.scanned_at)
    duplicate_report = evaluate(duplicate, tmp_path)
    assert duplicate_report["tp"] == report["tp"] and duplicate_report["fp"] == report["fp"] + 1
    assert sum(report["matrix"].values()) == len(result.activity.transfers)


def test_network_copy_does_not_double_count_an_email(heldout):
    _, frames = heldout
    labels = frames["ground_truth"].query("scenario_type == 'unauthorized_external_email'")
    email = frames["email_logs"].loc[frames["email_logs"]["event_id"].isin(labels["event_id"])].iloc[0]
    relay = frames["network_logs"].loc[frames["network_logs"]["event_id"].isin(labels["event_id"])
                                     & frames["network_logs"]["session_id"].eq(email["session_id"])].iloc[0]
    copy = dict(relay, event_id=str(uuid4()), destination_host=email["recipient_domain"], destination_type="external")
    altered = dict(frames, network_logs=pd.concat([frames["network_logs"], pd.DataFrame([copy])], ignore_index=True))
    transfers = preprocess(altered).transfers
    assert len(transfers) == len(preprocess(frames).transfers)
    transfer = next(transfer for transfer in transfers if transfer.event.id == email["event_id"])
    assert {event.id for event in transfer.copies} == {relay["event_id"], copy["event_id"]}
    assert transfer.size == email["attachment_size_bytes"]
