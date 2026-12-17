from collections import Counter
import csv
from dataclasses import replace
from datetime import datetime, time
import json

import pandas as pd
import pytest

from app import create_app
from simulator.config import MAX_EMAIL_BYTES, OFFICE_TZ, SCENARIOS, SimulationConfig
from simulator.generate import export, generate
from simulator.normal_activity import ACTIVITY_TABLES
from simulator.validation import SCHEMAS, csv_path, read_csv, validate


@pytest.fixture(scope="module")
def default_data():
    return generate(SimulationConfig())


@pytest.fixture(scope="module")
def small_config():
    return SimulationConfig(employees=10, days=7, incidents_per_scenario=1)


@pytest.fixture(scope="module")
def small(small_config):
    return generate(small_config)


def test_default_generation(default_data):
    assert len(default_data["employees"]) == 100
    assert default_data["employees"]["department"].nunique() == 5
    assert 45_000 <= sum(len(default_data[table]) for table in ACTIVITY_TABLES) <= 55_000
    labels = default_data["ground_truth"].drop_duplicates("incident_id")
    assert Counter(labels["scenario_type"]) == Counter({scenario: 5 for scenario in SCENARIOS})
    assert all(len(group["employee_id"].unique()) > 1 for _, group in labels.groupby("scenario_type"))


def test_configurable_sizes(small_config, small):
    assert len(small["employees"]) == 10
    assert small["ground_truth"]["incident_id"].nunique() == 5
    bigger = generate(replace(small_config, days=10, employees=25, incidents_per_scenario=8))
    assert len(bigger["employees"]) == 25
    assert bigger["ground_truth"]["incident_id"].nunique() == 40
    one_day = generate(SimulationConfig(employees=5, days=1, scenarios=(), incidents_per_scenario=1))
    assert set(one_day["auth_logs"]["employee_id"]) == set(one_day["employees"]["employee_id"])


def test_normal_only_includes_legitimate_exceptions(small_config, small):
    normal = generate(replace(small_config, scenarios=()))
    assert normal["ground_truth"].empty
    for table in ACTIVITY_TABLES:
        assert set(normal[table]["event_id"]) < set(small[table]["event_id"])
    auth = normal["auth_logs"]
    assert (auth["outcome"] == "failure").any()
    staff = normal["employees"].set_index("employee_id")
    assert any(datetime.fromisoformat(row.timestamp).astimezone(OFFICE_TZ).time() >
               time.fromisoformat(staff.loc[row.employee_id, "work_end_local"])
               for row in auth.itertuples() if row.action == "login")
    files = normal["file_logs"].drop_duplicates("file_id").set_index("file_id")
    network = normal["network_logs"]
    backups = network[(network["bytes_sent"] > 190 * 1024**2) & network["approval_ref"].ne("")]
    assert not backups.empty
    email = normal["email_logs"]
    approved = email[email["recipient_type"].eq("external") & email["approval_ref"].ne("")]
    assert any(files.loc[item, "classification"] == "confidential" for item in approved["attachment_file_id"])


def test_each_scenario_has_reconstructible_evidence(default_data):
    archive_size = 190 * 1024**2
    by_table = {table: default_data[table].set_index("event_id") for table in ACTIVITY_TABLES}
    for _, labels in default_data["ground_truth"].groupby("incident_id"):
        scenario = labels["scenario_type"].iat[0]
        matches = {table: frame.loc[frame.index.intersection(labels["event_id"])] for table, frame in by_table.items()}
        auth, files, network, email = (matches[table] for table in ACTIVITY_TABLES)
        assert set(files["classification"]) == {"confidential"}
        assert set(network["file_id"]).issubset(files["file_id"])
        assert network["approval_ref"].eq("").all()
        if scenario == "account_compromise":
            assert sum(auth["outcome"] == "failure") >= 2
            assert not auth["device_managed"].any()
        if scenario == "large_confidential_transfer":
            assert network["bytes_sent"].min() >= archive_size
        if scenario == "unauthorized_external_email":
            assert email["recipient_type"].eq("external").all()
            assert len(email) == 1 and email["approval_ref"].eq("").all()
            assert email["attachment_size_bytes"].max() <= MAX_EMAIL_BYTES
            assert set(network["file_id"]) == set(email["attachment_file_id"])
        else:
            assert set(network["destination_type"]) == {"external"}
        if scenario == "repeated_suspicious_transfers":
            days = pd.to_datetime(network["timestamp"], utc=True).dt.tz_convert(OFFICE_TZ).dt.date
            assert days.nunique() == 3
            assert network["file_id"].nunique() == network["destination_host"].nunique() == 1


def test_csv_round_trip_and_determinism(small_config, small, tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    reopened = export(first, small, small_config)
    export(second, generate(small_config), small_config)
    for table, schema in SCHEMAS.items():
        assert csv_path(first, table).read_bytes() == csv_path(second, table).read_bytes()
        with csv_path(first, table).open(encoding="utf-8", newline="") as stream:
            rows = csv.reader(stream)
            assert tuple(next(rows)) == schema
            assert sum(1 for _ in rows) == len(small[table])
        pd.testing.assert_frame_equal(reopened[table], read_csv(first, table))
    assert pd.api.types.is_integer_dtype(reopened["network_logs"]["bytes_sent"])
    assert pd.api.types.is_bool_dtype(reopened["auth_logs"]["device_managed"])
    assert not generate(replace(small_config, seed=43))["employees"].equals(small["employees"])


def test_permissions_and_ground_truth_isolation(small):
    forbidden = {*SCENARIOS, *small["ground_truth"]["incident_id"]}
    for table in ("employees", *ACTIVITY_TABLES):
        assert not set(("scenario_type", "incident_id")) & set(small[table].columns)
        assert not forbidden & set(small[table].to_numpy().flatten())
    for employee in small["employees"].itertuples():
        assert "shared" in json.loads(employee.authorized_repositories)


@pytest.mark.parametrize(("changes", "message"), [
    ({"employees": 4}, "five employees"),
    ({"days": 0}, "one day"),
    ({"days": 2}, "three simulation days"),
    ({"seed": -1}, "nonnegative"),
    ({"incidents_per_scenario": 0}, "at least one"),
    ({"scenarios": ("invalid",)}, "supported names"),
    ({"scenarios": (SCENARIOS[0], SCENARIOS[0])}, "distinct"),
])
def test_invalid_config(changes, message):
    with pytest.raises(ValueError, match=message):
        SimulationConfig(**changes)


@pytest.mark.parametrize(("table", "column", "value", "message"), [
    ("network_logs", "employee_id", "unknown", "employee, session or device"),
    ("network_logs", "file_id", "unknown", "preceding matching file read"),
    ("email_logs", "attachment_size_bytes", -1, "nonnegative integer bytes"),
    ("ground_truth", "event_id", "unknown", "ground truth event reference"),
    ("ground_truth", "incident_end", "2025-01-01T00:00:00Z", "incident metadata|incident window"),
    ("auth_logs", "timestamp", "2025-01-06T12:00:00", "UTC format"),
    ("file_logs", "timestamp", "2025-01-06T00:00:00Z", "authenticated session"),
])
def test_corruption_rejected(small_config, small, table, column, value, message):
    corrupted = dict(small, **{table: small[table].copy()})
    corrupted[table].loc[0, column] = value
    with pytest.raises(ValueError, match=message):
        validate(corrupted, small_config)


def test_duplicate_event_across_tables(small_config, small):
    network = small["network_logs"].copy()
    network.loc[0, "event_id"] = small["auth_logs"].loc[0, "event_id"]
    with pytest.raises(ValueError, match="duplicate event ID"):
        validate(dict(small, network_logs=network), small_config)


def test_dashboard_endpoints(small_config, small, tmp_path):
    export(tmp_path, small, small_config)
    client = create_app(tmp_path, tmp_path / "models").test_client()
    overview = client.get("/api/overview")
    assert overview.status_code == 200
    summary = overview.get_json()
    assert summary["synthetic"] and summary["totalIncidents"] == 5
    assert summary["totalEvents"] == sum(summary["counts"][table] for table in ACTIVITY_TABLES)
    assert summary["totalIncidentBytes"] == sum(point["incidentBytes"] for point in summary["series"])
    assert summary["totalIncidentBytes"] == sum(destination["bytes"] for destination in summary["destinations"])
    for incident in summary["incidents"]:
        response = client.get(f"/api/incidents/{incident['id']}")
        assert response.status_code == 200
        events = response.get_json()["events"]
        assert len(events) == incident["eventCount"]
        assert [event["timestamp"] for event in events] == sorted(event["timestamp"] for event in events)
        assert set(event["event_id"] for event in events) <= set().union(*(small[table]["event_id"] for table in ACTIVITY_TABLES))
        assert 0 <= response.get_json()["risk"] <= 100
        assert response.get_json()["risk"] == min(100, response.get_json()["riskBreakdown"]["beforeCap"])
    saved_id = summary["incidents"][0]["id"]
    record = {"status": "Investigating", "notes": "Review approvals", "conclusion": "Pending review"}
    assert client.put(f"/api/incidents/{saved_id}/investigation", json=record).status_code == 200
    assert client.put(f"/api/incidents/{saved_id}/investigation", json=dict(record, status="other")).status_code == 422
    reopened_client = create_app(tmp_path, tmp_path / "models").test_client()
    report = reopened_client.get(f"/api/incidents/{saved_id}/report")
    assert report.status_code == 200 and "attachment" in report.headers["Content-Disposition"]
    assert record.items() <= report.get_json()["investigation"].items()
    assert report.get_json()["evidenceIds"]
    assert client.get("/api/evaluation").get_json()["tp"] == 5
    csv_path(tmp_path, "ground_truth").unlink()
    regenerated = client.post("/api/detect")
    assert regenerated.status_code == 200
    assert {row["id"] for row in regenerated.get_json()["incidents"]} == {row["id"] for row in summary["incidents"]}
    assert client.get("/api/evaluation").get_json() == {"available": False}
    assert client.get("/api/incidents/unknown").status_code == 404
    assert create_app(tmp_path / "absent").test_client().get("/api/overview").status_code == 503
