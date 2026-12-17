from datetime import timedelta

from numpy.random import Generator

from .config import EXTERNAL_DOMAINS, MAX_EMAIL_BYTES, SimulationConfig
from .employees import accessible_files
from .normal_activity import ActivityLog, local_at


def simulate_incident(scenario, employee, files, config, log, rng):
    if scenario == "large_confidential_transfer":
        choices = [item for item in files if item.file_size_bytes >= 190 * 1024**2]
    else:
        choices = [item for item in files if item.file_size_bytes <= MAX_EMAIL_BYTES]
    item = rng.choice(choices)
    repeated = scenario == "repeated_suspicious_transfers"
    offsets = sorted(rng.choice(config.days, size=3 if repeated else 1, replace=False))
    host = str(rng.choice(EXTERNAL_DOMAINS))
    compromise = scenario == "account_compromise"
    unmanaged = compromise or rng.random() < 0.27
    device = log.identifier() if unmanaged else employee.primary_device_id
    evidence = []
    for offset in offsets:
        day = config.start_date + timedelta(days=int(offset))
        after_hours = rng.random() < 0.36
        start = local_at(day, employee.work_end_local if after_hours else employee.work_start_local)
        start += timedelta(minutes=int(rng.integers(8, 77) if after_hours else rng.integers(13, 385)),
                           seconds=int(rng.integers(0, 60)))
        zone = "remote" if unmanaged or rng.random() < 0.33 else "office"
        session = log.session(employee, device_id=device, managed=not unmanaged, zone=zone)
        if compromise:
            # These failures look like ordinary authentication telemetry.
            lead_seconds = sorted(rng.choice(range(50, 601), size=int(rng.integers(2, 5)), replace=False))
            for seconds in reversed(lead_seconds):
                evidence.append(log.auth(session, start - timedelta(seconds=int(seconds)), "failure"))
        evidence.append(log.auth(session, start))
        read_at = start + timedelta(seconds=int(rng.integers(65, 720)))
        transfer_at = read_at + timedelta(seconds=int(rng.integers(50, 850)))
        items = [item]
        if scenario == "insider_data_leakage" and rng.random() < 0.75:
            items.append(rng.choice([candidate for candidate in choices if candidate != item]))
        for index, selected in enumerate(items):
            evidence.append(log.read(session, read_at + timedelta(seconds=index * 13), selected))
            at = transfer_at + timedelta(seconds=index * 23)
            if scenario == "unauthorized_external_email":
                evidence.append(log.email(session, at, host, item=selected))
                evidence.append(log.network(session, at + timedelta(seconds=int(rng.integers(1, 20))),
                                            "mail.fto.example", "internal", item=selected))
            else:
                evidence.append(log.network(session, at, host, "external", item=selected))
        log.auth(session, transfer_at + timedelta(minutes=int(rng.integers(3, 21))), action="logout")
    return evidence


def generate_incidents(config: SimulationConfig, employees, catalog, log: ActivityLog,
                       rng: Generator) -> list[dict]:
    eligible = {employee: [item for item in accessible_files(employee, catalog)
                           if item.classification == "confidential"]
                for employee in employees if employee.clearance_level == "confidential"}
    employees = list(eligible)
    ground_truth = []
    for scenario in config.scenarios:
        # Sample without replacement within each cycle so small datasets vary too.
        selection = []
        while len(selection) < config.incidents_per_scenario:
            selection.extend(rng.permutation(employees))
        for employee in selection[:config.incidents_per_scenario]:
            events = simulate_incident(scenario, employee, eligible[employee], config, log, rng)
            incident_id = log.identifier()
            timestamps = [event["timestamp"] for event in events]
            for event in events:
                ground_truth.append(dict(
                    incident_id=incident_id, scenario_type=scenario, employee_id=employee.employee_id,
                    event_id=event["event_id"], incident_start=min(timestamps), incident_end=max(timestamps),
                ))
    return ground_truth
