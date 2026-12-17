from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import timedelta
import json
from itertools import groupby
from pathlib import Path

import numpy as np

from .preprocess import Activity, Transfer


TITLES = {
    "insider_data_leakage": "Unapproved confidential transfer",
    "account_compromise": "Possible account compromise",
    "unauthorized_external_email": "Unapproved external attachment",
    "large_confidential_transfer": "Unusually large confidential transfer",
    "repeated_suspicious_transfers": "Repeated confidential transfers",
}


@dataclass(frozen=True)
class Settings:
    failed_logins: int = 2
    auth_failure_window_minutes: int = 15
    repeat_days: int = 3
    repeat_window_days: int = 30
    min_large_transfer_bytes: int = 64 * 1024**2
    baseline_multiplier: float = 3
    min_baseline_transfers: int = 20
    rule_weights: dict = field(default_factory=lambda: dict(zip(TITLES, (40, 70, 58, 65, 74))))
    extra_rule_points: int = 6
    anomaly_points: int = 16
    severity_thresholds: tuple[int, int, int] = (35, 60, 85)

    def __post_init__(self):
        if (self.failed_logins < 1 or self.auth_failure_window_minutes < 1
                or not 2 <= self.repeat_days <= self.repeat_window_days
                or min(self.min_large_transfer_bytes, self.baseline_multiplier, self.min_baseline_transfers) <= 0):
            raise ValueError("Detection thresholds must be positive and the repeat window must cover the required days.")
        if set(self.rule_weights) != set(TITLES) or any(not 0 <= score <= 100 for score in self.rule_weights.values()):
            raise ValueError("Provide a 0–100 weight for every rule.")
        medium, high, critical = self.severity_thresholds
        if not 0 < medium < high < critical <= 100 or min(self.extra_rule_points, self.anomaly_points) < 0:
            raise ValueError("Severity thresholds must increase within 0–100 and scoring weights must be nonnegative.")


def load_settings(path: Path | None) -> Settings:
    return Settings(**json.loads(path.read_text(encoding="utf-8"))) if path else Settings()


def identity(employee: dict) -> tuple:
    return tuple(employee[key] for key in ("employee_id", "email", "department", "display_name"))


def baselines(activity: Activity) -> dict:
    groups = defaultdict(list)
    for transfer in activity.transfers:
        # Approved bulk operations set aside for the large-transfer rule remain in the ML training data.
        if transfer.approved:
            continue
        employee = activity.employees[transfer.employee]
        for key in (("department", employee["department"]), ("employee", *identity(employee)), ("global",)):
            groups[key].append(transfer.size)
    return {key: (len(sizes), float(np.quantile(sizes, 0.99))) for key, sizes in groups.items()}


@dataclass(frozen=True)
class Signal:
    rule: str
    transfers: tuple[Transfer, ...]
    reason: str


def large_threshold(employee: dict, baseline: dict, config: Settings) -> int:
    department = baseline.get(("department", employee["department"]), (0, 0))
    population = baseline.get(("global",), (0, 0))
    personal = baseline.get(("employee", *identity(employee)), (0, 0))
    typical = department[1] if department[0] >= config.min_baseline_transfers else population[1]
    if personal[0] >= config.min_baseline_transfers:
        typical = max(typical, personal[1])
    return max(config.min_large_transfer_bytes, int(typical * config.baseline_multiplier))


def detect_rules(activity: Activity, baseline: dict, config: Settings) -> list[Signal]:
    signals = []
    recurring = defaultdict(list)
    for transfer in activity.transfers:
        if not transfer.confidential or transfer.approved:
            continue
        target = transfer.destination
        signals.append(Signal("insider_data_leakage", (transfer,),
                              f"A confidential file was sent to {target} without recorded approval."))
        if transfer.via_email:
            signals.append(Signal("unauthorized_external_email", (transfer,),
                                  f"A confidential attachment was sent to {target} without recorded approval."))
        login = transfer.login
        if login and not login.row["device_managed"]:
            window = timedelta(minutes=config.auth_failure_window_minutes)
            failures = sum(timedelta(0) < login.time - event.time <= window for event in transfer.failures)
            if failures >= config.failed_logins:
                signals.append(Signal("account_compromise", (transfer,),
                                      f"{failures} failed sign-ins preceded a successful unmanaged-device sign-in and an unapproved send."))
        limit = large_threshold(activity.employees[transfer.employee], baseline, config)
        if transfer.size > limit:
            signals.append(Signal("large_confidential_transfer", (transfer,),
                                  f"The {transfer.size:,}-byte transfer exceeded the {limit:,}-byte behavioral threshold."))
        recurring[transfer.employee, transfer.file_id, target].append(transfer)
    for group in recurring.values():
        dates = deque()
        for day, daily in groupby(group, key=lambda transfer: transfer.event.day):
            dates.append((day, tuple(daily)))
            while (day - dates[0][0]).days >= config.repeat_window_days:
                dates.popleft()
            if len(dates) >= config.repeat_days:
                window = tuple(item for _, transfers in dates for item in transfers)
                signals.append(Signal("repeated_suspicious_transfers", window,
                                      f"The same account sent the same confidential file to {window[-1].destination} on {len(dates)} dates."))
    return signals
