"""Northstar event journal and case records. The live monitor serializes access."""

from contextlib import closing
from datetime import UTC, datetime
import json
from pathlib import Path
import forensics
from tempfile import TemporaryDirectory
from uuid import uuid4

from detection.investigations import Investigations


FILE_EVENTS = {"document_downloaded": "Download", "bulk_export": "Bulk export", "telemetry_exported": "Audit export"}
SENSITIVE = {"CONFIDENTIAL", "RESTRICTED"}


def outbound(event):
    """Count delivered file payloads only. A share decision is not a delivery receipt."""
    kind = event["event_type"]
    metadata = event["metadata"]
    if kind in FILE_EVENTS and event["status"] == "success":
        return {"kind": FILE_EVENTS[kind], "destination": event["ip_address"], "result": "Sent",
                "bytes": event["bytes_transferred"], "requested": 0}
    if kind == "external_transfer_attempt" and event["external_destination"]:
        decision = {"success": "Approved", "blocked": "Blocked"}.get(event["status"], "Requested")
        return {"kind": "External share", "destination": event["external_destination"], "result": decision,
                "bytes": 0, "requested": metadata.get("requested_bytes", event["bytes_transferred"])}
    return None


class LiveEvidence:
    def __init__(self, path=None):
        self.temp = TemporaryDirectory() if path is None else None
        self.path = Path(path) if path else Path(self.temp.name) / "live.sqlite3"
        self.workflow = Investigations(self.path)
        with closing(self.workflow.connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS portal_events (
                    id TEXT PRIMARY KEY, observed REAL NOT NULL, employee TEXT NOT NULL, session TEXT NOT NULL,
                    kind TEXT, result TEXT, sent INTEGER, sensitive INTEGER, payload TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS observed_time ON portal_events(observed);
                CREATE INDEX IF NOT EXISTS employee_session ON portal_events(employee,session);
                CREATE INDEX IF NOT EXISTS employee_time ON portal_events(employee,observed);
                CREATE TABLE IF NOT EXISTS portal_cases (
                    id TEXT PRIMARY KEY, employee TEXT, session TEXT, payload TEXT, UNIQUE(employee, session));
            """)

            forensics.initialize(db)

    def context(self, event, stamp):
        with closing(self.workflow.connect()) as db:
            behavior, ids = forensics.baseline(db, event, stamp)
            email = db.execute("""SELECT id FROM portal_events WHERE employee=? AND observed BETWEEN ? AND ?
                AND json_extract(payload,'$.event_type')='phishing_targeted' ORDER BY observed DESC LIMIT 1""",
                               (event["employee_id"], stamp.timestamp()-86400, stamp.timestamp())).fetchone()
        return behavior, ids, email[0] if email else None

    def indicators(self):
        with closing(self.workflow.connect()) as db:
            rows = db.execute("""SELECT payload FROM portal_events WHERE
                json_extract(payload,'$.event_type') IN ('honeytoken_triggered','phishing_targeted')
                ORDER BY observed DESC""")
            tokens, phishing = {}, {}
            for row in rows:
                event = json.loads(row[0])
                if event["event_type"] == "honeytoken_triggered":
                    tokens.setdefault(event["metadata"]["canary_id"], event["employee_id"])
                elif datetime.now(UTC).timestamp() - datetime.fromisoformat(event["observed_at"]).timestamp() <= 86400:
                    phishing.setdefault(event["employee_id"], event)
            return dict(honeytokens=tokens, phishing=list(phishing.values()))

    def get_event(self, event_id):
        with closing(self.workflow.connect()) as db:
            row = db.execute("SELECT payload FROM portal_events WHERE id=?", (event_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def append(self, item, stamp):
        flow = item["outbound"] or {}
        with closing(self.workflow.connect()) as db, db:
            forensics.append_event(db, item,
                       (item["event_id"], stamp.timestamp(), item["employee_id"], item["session_id"],
                        flow.get("kind"), flow.get("result"), flow.get("bytes", 0),
                        item["classification"].upper() in SENSITIVE, json.dumps(item)))

    def recent_sensitive(self, employee, stamp):
        with closing(self.workflow.connect()) as db:
            rows = db.execute("""SELECT id FROM portal_events WHERE employee=? AND sensitive=1 AND sent>0
                AND observed BETWEEN ? AND ? ORDER BY observed DESC, rowid DESC LIMIT 2""",
                              (employee, stamp.timestamp() - 300, stamp.timestamp())).fetchall()
        return [row[0] for row in reversed(rows)]

    def unknown_failures(self, email, stamp):
        with closing(self.workflow.connect()) as db:
            rows = db.execute("""SELECT payload FROM portal_events WHERE employee='UNKNOWN'
                AND observed BETWEEN ? AND ? AND json_extract(payload,'$.event_type')='auth_login_failed'
                AND json_extract(payload,'$.metadata.attempted_email')=?
                ORDER BY observed DESC, rowid DESC LIMIT 3""",
                              (stamp.timestamp() - 300, stamp.timestamp(), email)).fetchall()
        return [json.loads(row[0]) for row in reversed(rows)]

    def overview(self, hours, bucket, category, search, page):
        count = 24 if hours == 24 else 12
        step = hours * 3600 // count
        if bucket is not None and not 0 <= bucket < count:
            raise ValueError("Select a valid time interval.")
        if category not in ("all", "sent", "blocked", "approved") or len(search) > 128 or not 1 <= page <= 100000:
            raise ValueError("Invalid transfer filter.")
        end = datetime.now(UTC).timestamp()
        start = end - hours * 3600
        series = [dict(start=start + i * step, sent=0, blocked=0, approved=0, files=0) for i in range(count)]
        where = "observed BETWEEN ? AND ? AND kind IS NOT NULL"
        args = [start, end]
        with closing(self.workflow.connect()) as db:
            rows = db.execute("""SELECT CAST((observed-?)/? AS INTEGER) AS bin, SUM(sent), SUM(result='Sent'),
                SUM(result='Blocked'), SUM(result='Approved'), SUM(sent*sensitive)
                FROM portal_events WHERE """ + where + " GROUP BY bin", [start, step, *args])
            sensitive = 0
            for index, sent, files, blocked, approved, amount in rows:
                series[min(index, count - 1)].update(sent=sent, files=files, blocked=blocked, approved=approved)
                sensitive += amount
            if bucket is not None:
                where += " AND observed>=? AND observed<?"
                args += [series[bucket]["start"], series[bucket]["start"] + step]
            if category != "all":
                where += " AND result=?"
                args.append(category.title())
            if search:
                where += """ AND instr(lower(employee || ' ' || json_extract(payload,'$.employee_name') || ' ' ||
                    json_extract(payload,'$.resource') || ' ' || json_extract(payload,'$.ip_address') || ' ' ||
                    json_extract(payload,'$.outbound.destination') || ' ' || kind || ' ' ||
                    coalesce(json_extract(payload,'$.metadata.filename'),'')),?)>0"""
                args.append(search.lower())
            total = db.execute("SELECT count(*) FROM portal_events WHERE " + where, args).fetchone()[0]
            rows = db.execute("SELECT payload FROM portal_events WHERE " + where +
                              " ORDER BY observed DESC, rowid DESC LIMIT 12 OFFSET ?", [*args, (page - 1) * 12])
            transfers = [json.loads(row[0]) for row in rows]
            last = db.execute("SELECT max(observed) FROM portal_events").fetchone()[0]
        totals = {field: sum(b[field] for b in series) for field in ("files", "sent", "blocked", "approved")}
        return dict(series=series, totals=dict(totals, sensitive=sensitive), last_event=last, transfers=transfers,
                    matches=total, hours=hours, step=step)

    def load_cases(self):
        with closing(self.workflow.connect()) as db:
            rows = db.execute("""SELECT c.employee,c.session,c.payload,i.status FROM portal_cases c
                LEFT JOIN investigations i ON i.incident_id=c.id ORDER BY c.rowid DESC""")
            return {(row[0], row[1]): dict(json.loads(row[2]), workflow_status=row[3] or "Open") for row in rows}

    def save_case(self, case):
        with closing(self.workflow.connect()) as db, db:
            db.execute("""INSERT INTO portal_cases VALUES (?,?,?,?) ON CONFLICT(id)
                DO UPDATE SET payload=excluded.payload""",
                       (case["investigation_id"], case["employee_id"], case["session_id"], json.dumps(case)))

    def detail(self, case):
        ids = {eid for rule in case["rules"] for eid in rule["evidence_ids"]}
        placeholders = ",".join("?" for _ in ids)
        with closing(self.workflow.connect()) as db:
            rows = db.execute(f"""SELECT payload FROM portal_events WHERE employee=? AND
                (session=? OR id IN ({placeholders}) OR json_extract(payload,'$.metadata.alert_id')=?)
                ORDER BY observed, rowid""", (case["employee_id"], case["session_id"], *ids, case["id"]))
            timeline = [json.loads(row[0]) for row in rows]
            if timeline and case["employee_id"] != "UNKNOWN":
                anchor = datetime.fromisoformat(case["escalated_at"]).timestamp()
                related = db.execute("""SELECT payload FROM portal_events WHERE employee=? AND observed BETWEEN ? AND ?
                    AND (json_extract(payload,'$.event_type') LIKE 'branch_%'
                     OR json_extract(payload,'$.event_type') IN ('rogue_branch_blocked','phishing_targeted','honeytoken_triggered')
                     OR json_extract(payload,'$.event_type') LIKE 'vault_%'
                     OR ?='email') ORDER BY observed,rowid""",
                     (case["employee_id"], anchor-86400, anchor+86400, case.get("origin", "")))
                merged = {e["event_id"]: e for e in timeline}
                for row in related:
                    event = json.loads(row[0])
                    merged.setdefault(event["event_id"], dict(event, related_context=True))
                timeline = sorted(merged.values(), key=lambda e: (e["observed_at"], e["sequence"]))
                for event in timeline:
                    if event["event_type"] == "phishing_targeted":
                        report = db.execute("SELECT report FROM email_evidence WHERE event_id=?", (event["event_id"],)).fetchone()
                        if report:
                            event["email_evidence"] = json.loads(report[0])
        return dict(case, timeline=timeline, investigation=self.workflow.get(case["investigation_id"]),
                    outbound_bytes=sum((e["outbound"] or {}).get("bytes", 0) for e in timeline))

    def open_case(self, cases, alert):
        key = alert["employee_id"], alert["session_id"]
        if key not in cases:
            case = {k: v for k, v in alert.items() if k != "timeline"}
            case.update(source="Live Portal", investigation_id=str(uuid4()), workflow_status="Open",
                        escalated_at=datetime.now(UTC).isoformat())
            self.save_case(case)
            cases[key] = case
        return self.detail(cases[key])
