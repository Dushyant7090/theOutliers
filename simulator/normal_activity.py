from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta

from numpy.random import Generator

from .config import CORPORATE_DOMAIN, DEPARTMENTS, EXTERNAL_DOMAINS, MAX_EMAIL_BYTES, OFFICE_TZ
from .employees import CorporateFile, Employee, accessible_files, opaque_id


ACTIVITY_TABLES = ("auth_logs", "file_logs", "network_logs", "email_logs")


def local_at(day: date, clock: time) -> datetime:
    return datetime.combine(day, clock, OFFICE_TZ)


def timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class Session:
    employee_id: str
    session_id: str
    device_id: str
    device_managed: bool
    source_zone: str


class ActivityLog:
    def __init__(self, id_rng: Generator):
        self.id_rng = id_rng
        self.events: dict[str, list[dict]] = {table: [] for table in ACTIVITY_TABLES}

    def identifier(self) -> str:
        return opaque_id(self.id_rng)

    def session(self, employee: Employee, *, device_id=None, managed=True, zone="office") -> Session:
        return Session(employee.employee_id, self.identifier(), device_id or employee.primary_device_id,
                       managed, zone)

    def add(self, table: str, session: Session, when: datetime, **fields) -> dict:
        event = dict(
            event_id=self.identifier(), timestamp=timestamp(when),
            employee_id=session.employee_id, session_id=session.session_id, device_id=session.device_id,
            **fields,
        )
        self.events[table].append(event)
        return event

    def auth(self, session: Session, when: datetime, outcome="success", action="login") -> dict:
        return self.add("auth_logs", session, when, action=action, outcome=outcome,
                        device_managed=session.device_managed, source_zone=session.source_zone)

    def read(self, session: Session, when: datetime, item: CorporateFile, action="read") -> dict:
        return self.add("file_logs", session, when, file_id=item.file_id, repository=item.repository,
                        classification=item.classification, action=action, outcome="success",
                        file_size_bytes=item.file_size_bytes)

    def network(self, session: Session, when: datetime, host: str, destination_type: str,
                *, sent: int = 0, received: int = 0, item: CorporateFile | None = None,
                approval: str = "") -> dict:
        return self.add("network_logs", session, when, destination_host=host,
                        destination_type=destination_type, bytes_sent=item.file_size_bytes if item else sent,
                        bytes_received=received, file_id=item.file_id if item else "", approval_ref=approval)

    def email(self, session: Session, when: datetime, domain: str, *, item: CorporateFile | None = None,
              approval: str = "") -> dict:
        return self.add("email_logs", session, when, recipient_domain=domain,
                        recipient_type="internal" if domain == CORPORATE_DOMAIN else "external",
                        attachment_file_id=item.file_id if item else "",
                        attachment_size_bytes=item.file_size_bytes if item else 0, approval_ref=approval)


def generate_normal(config, employees, catalog, log: ActivityLog, rng: Generator) -> None:
    available = {employee.employee_id: accessible_files(employee, catalog) for employee in employees}
    remote_devices = {employee.employee_id: log.identifier() for employee in employees}
    days = [config.start_date + timedelta(days=offset) for offset in range(config.days)]
    first_workday = next((day for day in days if day.weekday() < 5), days[0])
    for day in days:
        weekend = day.weekday() >= 5
        for employee in employees:
            if day != first_workday and rng.random() >= (0.045 if weekend else 0.965):
                continue
            remote = rng.random() < (0.8 if weekend else 0.32)
            unmanaged = remote and rng.random() < 0.18
            session = log.session(employee, device_id=remote_devices[employee.employee_id] if unmanaged else None,
                                  managed=not unmanaged, zone="remote" if remote else "office")
            overtime = rng.random() < 0.065
            start = local_at(day, employee.work_end_local if overtime else employee.work_start_local)
            start += timedelta(minutes=int(rng.integers(-10, 41)))
            duration = int(rng.integers(45, 115) if (overtime or weekend) else rng.integers(325, 480))
            if rng.random() < 0.065:
                for seconds in range(int(rng.integers(1, 4)), 0, -1):
                    log.auth(session, start - timedelta(seconds=47 * seconds), "failure")
            log.auth(session, start)
            profile = DEPARTMENTS[employee.department]
            files = available[employee.employee_id]
            rates = rng.poisson(profile.event_rates)
            for kind, count in zip(("file", "network", "email"), rates):
                if weekend or overtime:
                    count //= 2
                for _ in range(int(count)):
                    when = start + timedelta(seconds=int(rng.integers(180, duration * 60)))
                    if kind == "file":
                        log.read(session, when, rng.choice(files), str(rng.choice(["read", "read", "write"])))
                    elif kind == "network":
                        if rng.random() < 0.09:
                            item = rng.choice(files)
                            log.read(session, when - timedelta(seconds=90), item)
                            log.network(session, when, "storage.fto.example", "internal", item=item)
                        else:
                            host = str(rng.choice(("workspace.fto.example", *EXTERNAL_DOMAINS)))
                            destination = "internal" if host.endswith(".fto.example") else "external"
                            sent = int(rng.lognormal(0, 1.25) * profile.network_scale)
                            log.network(session, when, host, destination, sent=sent, received=int(sent * 1.6))
                    else:
                        domain = CORPORATE_DOMAIN if rng.random() < 0.77 else str(rng.choice(EXTERNAL_DOMAINS))
                        if rng.random() < 0.12:
                            candidates = [item for item in files if item.file_size_bytes <= MAX_EMAIL_BYTES]
                            item = rng.choice(candidates)
                            log.read(session, when - timedelta(seconds=75), item)
                            approval = log.identifier() if domain != CORPORATE_DOMAIN and item.classification == "confidential" else ""
                            log.email(session, when, domain, item=item, approval=approval)
                            log.network(session, when + timedelta(seconds=1), "mail.fto.example", "internal",
                                        item=item, approval=approval)
                        else:
                            log.email(session, when, domain)
            log.auth(session, start + timedelta(minutes=duration, seconds=2), action="logout")

    # Seed the comparison cases even in miniature or normal-only runs.
    cleared = [employee for employee in employees if employee.clearance_level == "confidential"]
    for index, day in enumerate(days[::7]):
        employee = cleared[index % len(cleared)]
        files = [item for item in available[employee.employee_id] if item.classification == "confidential"]
        small = rng.choice([item for item in files if item.file_size_bytes <= MAX_EMAIL_BYTES])
        archive = rng.choice([item for item in files if item.file_size_bytes > MAX_EMAIL_BYTES])
        session = log.session(employee, device_id=remote_devices[employee.employee_id], managed=False, zone="remote")
        start = local_at(day, employee.work_end_local) + timedelta(minutes=31)
        log.auth(session, start, "failure")
        log.auth(session, start + timedelta(minutes=3))
        approval = log.identifier()
        domain = str(rng.choice(EXTERNAL_DOMAINS))
        log.read(session, start + timedelta(minutes=9), small)
        log.email(session, start + timedelta(minutes=13), domain, item=small, approval=approval)
        log.network(session, start + timedelta(minutes=13, seconds=11), "mail.fto.example", "internal",
                    item=small, approval=approval)
        log.network(session, start + timedelta(minutes=17), domain, "external", item=small, approval=approval)
        log.read(session, start + timedelta(minutes=21), archive)
        log.network(session, start + timedelta(minutes=30), str(rng.choice(EXTERNAL_DOMAINS)), "external",
                    item=archive, approval=log.identifier())
        log.auth(session, start + timedelta(minutes=43), action="logout")
