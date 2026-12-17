from dataclasses import dataclass
from datetime import date, timedelta, timezone


OFFICE_TZ = timezone(timedelta(hours=5, minutes=30))
SCENARIOS = (
    "insider_data_leakage",
    "account_compromise",
    "unauthorized_external_email",
    "large_confidential_transfer",
    "repeated_suspicious_transfers",
)
CLASSIFICATIONS = ("public", "internal", "confidential")
CORPORATE_DOMAIN = "fto.example"
EXTERNAL_DOMAINS = ("summit.example", "meridian.example", "harbor.example", "vector.example")
MAX_EMAIL_BYTES = 25 * 1024**2


@dataclass(frozen=True)
class Department:
    repository: str
    roles: tuple[str, str]
    start_hour: int
    event_rates: tuple[float, float, float]
    network_scale: int


DEPARTMENTS = {
    "Engineering": Department("product", ("Engineer", "Engineering Lead"), 9, (9, 10, 3), 1_000_000),
    "Finance": Department("finance", ("Analyst", "Finance Lead"), 9, (10, 6, 5), 250_000),
    "HR": Department("people", ("Coordinator", "People Lead"), 8, (8, 5, 8), 160_000),
    "Sales": Department("customers", ("Account Executive", "Sales Lead"), 10, (5, 6, 10), 550_000),
    "IT": Department("operations", ("Administrator", "Operations Lead"), 8, (6, 12, 3), 2_500_000),
}
REPOSITORIES = ("shared", *(profile.repository for profile in DEPARTMENTS.values()))


@dataclass(frozen=True)
class SimulationConfig:
    employees: int = 100
    days: int = 30
    seed: int = 42
    start_date: date = date(2025, 1, 6)
    scenarios: tuple[str, ...] = SCENARIOS
    incidents_per_scenario: int = 5

    def __post_init__(self):
        if self.employees < len(DEPARTMENTS):
            raise ValueError("At least five employees are required to represent all departments.")
        if self.days < 1 or self.start_date.toordinal() + self.days >= date.max.toordinal():
            raise ValueError("The simulation needs at least one day and a valid ending date.")
        if self.seed < 0:
            raise ValueError("Seed must be nonnegative.")
        if self.incidents_per_scenario < 1:
            raise ValueError("Incidents per scenario must be at least one. Use --scenarios none for zero.")
        if set(self.scenarios) - set(SCENARIOS) or len(set(self.scenarios)) != len(self.scenarios):
            raise ValueError("Scenarios must be distinct supported names.")
        if "repeated_suspicious_transfers" in self.scenarios and self.days < 3:
            raise ValueError("Repeated suspicious transfers require at least three simulation days.")
