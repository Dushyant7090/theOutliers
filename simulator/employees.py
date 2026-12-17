from collections import defaultdict
from dataclasses import dataclass
from datetime import time
from uuid import UUID

from faker import Faker
from numpy.random import Generator

from .config import CLASSIFICATIONS, CORPORATE_DOMAIN, DEPARTMENTS, REPOSITORIES


def opaque_id(rng: Generator) -> str:
    return str(UUID(bytes=rng.bytes(16), version=4))


@dataclass(frozen=True)
class Employee:
    employee_id: str
    display_name: str
    department: str
    role: str
    email: str
    primary_device_id: str
    work_start_local: time
    work_end_local: time
    clearance_level: str
    authorized_repositories: tuple[str, ...]


@dataclass(frozen=True)
class CorporateFile:
    file_id: str
    repository: str
    classification: str
    file_size_bytes: int


def create_employees(count: int, seed: int, rng: Generator) -> list[Employee]:
    faker = Faker("en_US")
    faker.seed_instance(seed)
    departments = list(DEPARTMENTS)
    assignments = [departments[index % len(departments)] for index in range(count)]
    rng.shuffle(assignments)
    department_sizes: dict[str, int] = defaultdict(int)
    employees = []
    for index, department in enumerate(assignments, start=1):
        profile = DEPARTMENTS[department]
        # Each department has a confidential user even in the smallest dataset.
        lead = department_sizes[department] == 0 or rng.random() < 0.24
        department_sizes[department] += 1
        start_hour = profile.start_hour + int(rng.choice([-1, 0, 0, 0, 1]))
        minute = int(rng.choice([0, 0, 30]))
        employees.append(Employee(
            f"EMP-{index:04d}", faker.name(), department, profile.roles[lead],
            f"employee{index:04d}@{CORPORATE_DOMAIN}", opaque_id(rng),
            time(start_hour, minute), time(start_hour + 8, minute),
            "confidential" if lead else "internal", ("shared", profile.repository),
        ))
    return employees


def create_files(rng: Generator) -> list[CorporateFile]:
    catalog = []
    for repository in REPOSITORIES:
        for index in range(64):
            level = CLASSIFICATIONS[index % len(CLASSIFICATIONS)]
            # Each repository has ordinary files and both smaller and larger archives.
            if index >= 54:
                size = int(rng.integers(190, 1700)) * 1024**2
            else:
                size = min(int(rng.lognormal(13.3, 1.75)), 22 * 1024**2)
            catalog.append(CorporateFile(opaque_id(rng), repository, level, max(512, size)))
    return catalog


def accessible_files(employee: Employee, catalog: list[CorporateFile]) -> list[CorporateFile]:
    level = CLASSIFICATIONS.index(employee.clearance_level)
    return [item for item in catalog if item.repository in employee.authorized_repositories
            and CLASSIFICATIONS.index(item.classification) <= level]
