import json

import pandas as pd
import pytest

from preprocessing.baselines import fit_baselines
from preprocessing.features import aggregate
from preprocessing.ingestion import load_raw
from preprocessing.pipeline import prepare, run
from preprocessing.relationships import preprocess
from preprocessing.transformations import fit, transform
from simulator.validation import SCHEMAS


def fixture(root, month="01", prefix=""):
    root.mkdir()
    tables = {table: [] for table in SCHEMAS if table != "ground_truth"}
    tables["employees"].append(("E1", "Fictional", "Finance", "Analyst", "fictional@fto.example",
                                "D1", "09:00", "17:00", "internal", '["finance"]'))
    for day in (1, 2):
        shared = ("E1", f"{prefix}S{day}", "D1")

        def event(table, name, clock, *values):
            tables[table].append((f"{prefix}{day}{name}", f"2025-{month}-{day:02}T{clock}+05:30", *shared, *values))

        event("auth_logs", "failure", "08:58:00", "login", "failure", "TRUE", "OFFICE")
        event("auth_logs", "login", "09:00:00", "login", "success", "true", "office")
        event("file_logs", "read", "09:01:00", "FILE", "finance", " Confidential ", "read", "success", 100)
        if day == 1:
            event("email_logs", "email", "09:02:00", "outside.example", "external", "FILE", 100, "")
            event("network_logs", "relay", "09:02:05", "mail.fto.example", "internal", 100, 0, "FILE", "")
            event("network_logs", "copy", "09:02:10", "outside.example", "external", 100, 0, "FILE", "")
        else:
            event("network_logs", "transfer", "09:02:00", "outside.example", "external", 100, 0, "FILE", "APPROVED")
        event("auth_logs", "logout", "09:05:00", "logout", "success", "true", "office")
    for table, rows in tables.items():
        pd.DataFrame(rows, columns=SCHEMAS[table]).to_csv(root / (table + ".csv"), index=False)
    (root / "ground_truth.csv").write_text("deliberately-invalid-labels", encoding="utf8")
    return root


def test_hand_calculated_activity_and_relationships(tmp_path):
    directory = fixture(tmp_path / "raw")
    dataset = prepare(directory, (7,))
    first, second = [row for row in dataset.sessions.itertuples()]
    assert (first.failed_logins, first.successful_logins, first.login_hour, first.duration_seconds) == (1, 1, 9, 420)
    assert (first.file_operations, first.confidential_files, first.above_clearance_operations) == (1, 1, 1)
    assert first.external_outbound_bytes == first.total_outbound_bytes == first.attachment_bytes == 100
    assert first.unapproved_confidential_attachments == 1
    assert first.external_network_transfers == 1 and first.internal_network_transfers == 1
    assert second.approved_external_transfers == 1 and second.unapproved_confidential_transfers == 0
    match = dataset.evidence["transfers"]["1email"]
    assert match["read_event_id"] == "1read" and match["classification"] == "confidential"
    assert set(match["network_copy_event_ids"]) == {"1relay", "1copy"}
    assert len(dataset.normalized) == 12
    row = dataset.normalized.iloc[0]
    assert (row.event_id, row.timestamp, row.source_dataset, row.source_row) == (
        "1failure", "2025-01-01T03:28:00Z", "auth_logs.csv", 2)
    assert dataset.days["sessions"].tolist() == [1, 1]
    assert dataset.days["w7_outbound_mean_bytes"].tolist() == [0, 100]
    assert dataset.days["w7_repeat_prior_dates"].tolist() == [0, 1]
    assert dataset.days["w7_repeat_transfer_count"].tolist() == [0, 1]
    assert (first.w7_repeat_prior_dates, second.w7_repeat_prior_dates) == (0, 1)


def test_strict_history_baseline_fallback_and_imputation(tmp_path):
    frames = load_raw(fixture(tmp_path / "raw"))
    whole = preprocess(frames)
    sessions, days, _ = aggregate(whole, (7,))
    truncated = {table: frame[frame["timestamp"].str.startswith("2025-01-01")] if "timestamp" in frame else frame
                 for table, frame in frames.items()}
    earlier, earlier_days, _ = aggregate(preprocess(truncated), (7,))
    pd.testing.assert_series_equal(sessions.iloc[0], earlier.iloc[0])
    pd.testing.assert_series_equal(days.iloc[0], earlier_days.iloc[0])
    baseline = fit_baselines(sessions, days, whole.employees, 2)
    _, employee_source = baseline.lookup(whole.employees["E1"], "external_outbound_bytes")
    _, department_source = baseline.lookup(dict(whole.employees["E1"], display_name="Different"), "external_outbound_bytes")
    assert (employee_source, department_source) == ("employee", "department")
    baseline.apply(sessions, whole.employees)
    assert sessions["baseline_external_outbound_bytes_iqr_deviation"].eq(0).all()
    schema = fit(sessions)
    missing = sessions.copy()
    missing["external_outbound_bytes"] = missing["external_outbound_bytes"].astype(float)
    missing.loc[0, "external_outbound_bytes"] = float("inf")
    pd.testing.assert_frame_equal(transform(missing, schema), transform(sessions, schema))


def test_contract_persistence_schema_and_reproducibility(tmp_path):
    training = fixture(tmp_path / "train", prefix="train")
    testing = fixture(tmp_path / "test", month="02", prefix="test")
    first, second = tmp_path / "one", tmp_path / "two"
    metadata = run(training, testing, first, (7,), require_prior_training=True)
    run(training, testing, second, (7,), require_prior_training=True)
    for artifact in first.rglob("*.*"):
        assert artifact.read_bytes() == (second / artifact.relative_to(first)).read_bytes()
    schema = json.loads((first / "artifacts" / "feature_schema.json").read_text())
    for name in ("training", "testing"):
        matrix = pd.read_csv(first / name / "ml_features.csv")
        assert list(matrix.columns) == schema["columns"]
        assert len(matrix.columns) == metadata["dataset_splits"][name]["ml_columns"]
        assert not set(("employee_id", "event_id", "file_id", "scenario_type", "session_id")) & set(matrix.columns)
    with pytest.raises(ValueError, match="overlapping event IDs"):
        run(training, training, tmp_path / "reject")


def test_optional_columns_and_bad_input(tmp_path):
    directory = fixture(tmp_path / "raw")
    path = directory / "network_logs.csv"
    network = pd.read_csv(path, keep_default_na=False)
    network.drop(columns=["approval_ref"]).to_csv(path, index=False)
    assert load_raw(directory)["network_logs"]["approval_ref"].eq("").all()
    for field, invalid, message in (
        ("timestamp", "2025-01-01T09:00:00", "explicit offset"),
        ("bytes_sent", "broken", "nonnegative integer"),
        ("file_id", "missing", "unknown file reference"),
        ("event_id", "1read", "duplicate event ID"),
        ("session_id", "", "missing required"),
    ):
        damaged = network.copy()
        damaged[field] = damaged[field].astype(str)
        damaged.loc[0, field] = invalid
        damaged.to_csv(path, index=False)
        with pytest.raises(ValueError, match=message):
            load_raw(directory)
    network.to_csv(path, index=False)
    auth_path = directory / "auth_logs.csv"
    auth = pd.read_csv(auth_path)
    auth.loc[0, "action"] = "read"
    auth.to_csv(auth_path, index=False)
    with pytest.raises(ValueError, match="action is invalid"):
        load_raw(directory)
