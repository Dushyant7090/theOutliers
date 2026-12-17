import argparse
from dataclasses import asdict
from datetime import date
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pandas as pd
from numpy.random import SeedSequence, default_rng

from .config import SCENARIOS, SimulationConfig
from .employees import create_employees, create_files
from .leak_scenarios import generate_incidents
from .normal_activity import ActivityLog, generate_normal
from .validation import SCHEMAS, csv_path, read_csv, validate


def generate(config: SimulationConfig) -> dict[str, pd.DataFrame]:
    staff_rng, activity_rng, incident_rng, id_rng = (
        default_rng(seed) for seed in SeedSequence(config.seed).spawn(4)
    )
    employees = create_employees(config.employees, config.seed, staff_rng)
    catalog = create_files(staff_rng)
    log = ActivityLog(id_rng)
    generate_normal(config, employees, catalog, log, activity_rng)
    ground_truth = generate_incidents(config, employees, catalog, log, incident_rng)
    staff = [dict(asdict(row), work_start_local=row.work_start_local.isoformat(timespec="minutes"),
                  work_end_local=row.work_end_local.isoformat(timespec="minutes"),
                  authorized_repositories=json.dumps(row.authorized_repositories, separators=(",", ":")))
             for row in employees]
    rows = {"employees": staff, **log.events, "ground_truth": ground_truth}
    datasets = {name: pd.DataFrame.from_records(rows[name], columns=schema) for name, schema in SCHEMAS.items()}
    for name in log.events:
        datasets[name] = datasets[name].sort_values(["timestamp", "event_id"], ignore_index=True)
    validate(datasets, config)
    return datasets


def export(output: Path, datasets: dict[str, pd.DataFrame], config: SimulationConfig) -> dict[str, pd.DataFrame]:
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".fto-", dir=output) as temporary:
        staging = Path(temporary)
        for name, dataset in datasets.items():
            path = csv_path(staging, name)
            path.parent.mkdir(exist_ok=True)
            dataset.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")
        validate({name: read_csv(staging, name) for name in SCHEMAS}, config)
        for name in SCHEMAS:
            destination = csv_path(output, name)
            destination.parent.mkdir(exist_ok=True)
            csv_path(staging, name).replace(destination)
    published = {name: read_csv(output, name) for name in SCHEMAS}
    validate(published, config)
    return published


def main() -> None:
    defaults = SimulationConfig()
    parser = argparse.ArgumentParser(description="Generate and verify synthetic FTO datasets.")
    parser.add_argument("--employees", type=int, default=defaults.employees)
    parser.add_argument("--days", type=int, default=defaults.days)
    parser.add_argument("--seed", type=int, default=defaults.seed)
    parser.add_argument("--start-date", type=date.fromisoformat, default=defaults.start_date)
    parser.add_argument("--scenarios", nargs="+", choices=("none", *SCENARIOS), default=defaults.scenarios)
    parser.add_argument("--incidents-per-scenario", type=int, default=defaults.incidents_per_scenario)
    parser.add_argument("--output-dir", type=Path, default=Path("data"))
    args = parser.parse_args()
    if "none" in args.scenarios and args.scenarios != ["none"]:
        parser.error("--scenarios none must appear on its own.")
    try:
        config = SimulationConfig(args.employees, args.days, args.seed, args.start_date,
                                  () if args.scenarios == ["none"] else tuple(args.scenarios),
                                  args.incidents_per_scenario)
    except ValueError as error:
        parser.error(str(error))
    published = export(args.output_dir, generate(config), config)
    for name, frame in published.items():
        print(f"{csv_path(args.output_dir, name)}  {len(frame):,} rows")
    print(f"Activity events  {sum(len(published[name]) for name in SCHEMAS if name.endswith('_logs')):,}")
    counts = published["ground_truth"].drop_duplicates("incident_id")["scenario_type"].value_counts()
    for scenario in config.scenarios:
        print(f"{scenario}  {counts[scenario]} incidents")
    print("All six CSVs reopened and validated.")


if __name__ == "__main__":
    main()
