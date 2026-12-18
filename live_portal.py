"""Local portal telemetry triage and containment, isolated from benchmark scans."""

from collections import OrderedDict, defaultdict, deque
from contextlib import closing
from branch_trust import register_branches
from forensics import match_leak, verify_chain
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import csv
from datetime import UTC, datetime, time, timedelta
from hmac import compare_digest
from ipaddress import ip_address, ip_network
import json
import os
from threading import Lock, RLock
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID, uuid4

from flask import Blueprint, jsonify, request

from live_evidence import LiveEvidence, SENSITIVE, outbound
from simulator.config import OFFICE_TZ


FIELDS = frozenset("""
event_id timestamp source employee_id employee_name email department role session_id
event_type action resource resource_department classification status device_managed
ip_address location bytes_transferred external_destination metadata
""".split())
OFFICE_NETWORK = ip_network("10.24.8.0/24")
AUTH_FAILURE_WINDOW = timedelta(minutes=5)
PRE_AUTH = {"auth_login_attempt", "auth_login_failed"}
CONTROL_EVENTS = {"session_terminated_account_locked", "account_unlocked", "blocked_login_locked_account", "blocked_session_request"}
ACTIVE = {"open", "escalated", "contained"}
TECHNICAL_VECTORS = {
    "rogue_branch_blocked": (50, "An unauthenticated branch request was rejected.", "T1557"),
    "forced_browsing_admin_endpoint": (100, "The portal denied access to an administrator-only endpoint.", "T1548"),
    "idor_object_access": (45, "The session requested a resource outside its authorized department or repository.", "T1530"),
    "path_traversal_attempt": (45, "The requested resource identifier failed the portal's path validation.", "T1083"),
    "mass_assignment_or_header_tampering": (100, "The request supplied client-controlled identity or permission fields.", "T1098"),
    "token_manipulation_or_replay": (100, "The portal rejected an unrecognized or revoked authentication token.", "T1550"),
    "session_hijack_suspected": (100, "An existing session appeared with a different IP address or User-Agent.", "T1550"),
    "containment_bypass_attempt": (100, "The portal denied a request to its internal containment service.", "T1562"),
    "containment_self_unlock_attempt": (100, "The portal rejected an unauthorized request to unlock an account.", "T1562"),
    "brute_force_or_enumeration": (45, "The request rate exceeded the portal's security threshold.", "T1110"),
    "brute_force_account_locked": (100, "Northstar locked the account after three consecutive failed sign-ins.", "T1110"),
    "brute_force_unknown_email": (100, "Northstar blocked repeated sign-in attempts for an email outside the employee directory.", "T1110"),
}
LOGIN_LOCK_ACTOR = "Northstar Sign-In Policy"


def checkpoint(event):
    kind = event["event_type"]
    if kind == "phishing_targeted":
        return "CP2"
    if kind.startswith("branch_") or kind == "rogue_branch_blocked":
        return "CP3"
    if kind.startswith(("vault_", "document_", "honeytoken_")) or kind == "bulk_export":
        return "CP4"
    return "CP1"


def now():
    return datetime.now(UTC).isoformat()


def instant(value):
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError("Portal timestamps require an explicit timezone.")
    return result


def checked_event(payload):
    if not isinstance(payload, dict) or set(payload) != FIELDS or payload["source"] != "corporate_portal":
        raise ValueError("Expected the corporate portal's 21-field event.")
    nontext = {"metadata", "external_destination", "bytes_transferred", "device_managed"}
    if any(not isinstance(payload[key], str) or len(payload[key]) > 4096 for key in FIELDS - nontext):
        raise ValueError("Portal event text fields are invalid.")
    if (type(payload["device_managed"]) is not bool or type(payload["bytes_transferred"]) is not int
            or payload["bytes_transferred"] < 0 or not isinstance(payload["metadata"], dict)
            or (payload["external_destination"] is not None and
                (not isinstance(payload["external_destination"], str) or len(payload["external_destination"]) > 2048))
            or not payload["employee_id"] or not payload["session_id"] or not payload["event_type"]):
        raise ValueError("Portal event metadata, context or identifiers are invalid.")
    requested = payload["metadata"].get("requested_bytes", 0)
    if (type(requested) is not int or not 0 <= requested <= 2**50 or payload["bytes_transferred"] > 2**50):
        raise ValueError("Invalid transfer size.")
    UUID(payload["event_id"])
    ip_address(payload["ip_address"])
    stamp = instant(payload["timestamp"])
    recorded = payload["metadata"].get("recorded_at_utc")
    if recorded is not None:
        if not isinstance(recorded, str):
            raise ValueError("recorded_at_utc must be a timestamp.")
        stamp = instant(recorded)
    return stamp.astimezone(UTC)


def employee_directory(paths):
    employees = {}
    for path in paths:
        if path.is_file():
            with path.open(encoding="utf-8-sig", newline="") as stream:
                for row in json.load(stream) if path.suffix == ".json" else csv.DictReader(stream):
                    employees.setdefault(row["employee_id"], row)
    return employees


class PortalUnavailable(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class PortalControl:
    def __init__(self, secret):
        self.secret = secret
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def call(self, action, body=None):
        headers = {"X-FTO-Containment-Secret": self.secret}
        if body is not None:
            headers["Content-Type"] = "application/json"
        url = "http://127.0.0.1:8005/api/internal/containment/" + action
        try:
            with self.opener.open(Request(url, json.dumps(body).encode() if body is not None else None,
                                          headers=headers), timeout=1.5 if body is not None else .45) as response:
                result = json.load(response)
            if not isinstance(result, dict):
                raise ValueError("Unexpected response")
            return result
        except (OSError, URLError, ValueError) as error:
            raise PortalUnavailable("Northstar did not confirm the containment request.") from error


class LiveMonitor:
    def __init__(self, directory, portal, database=None):
        self.directory = directory
        self.portal = portal
        self.lock = RLock()
        self.control_lock = Lock()
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="fto-containment")
        self.auto_contain = True
        self.journal = LiveEvidence(database)
        self.events = deque(maxlen=1000)
        self.sessions = {}
        self.alerts = {}
        self.investigations = self.journal.load_cases()
        self.actions = []
        self.failures = defaultdict(deque)
        self.locked = {}
        self.pending = {}
        self.total = 0
        self.reset_at = None
        self.email_results = OrderedDict()
        self.restrictions = set()

    def record_email(self, result, headers):
        message = result["message"]
        recipient = message["recipient"].casefold()
        impersonated = (result["identity"].get("registered_address_for_name") or "").casefold()
        suspicious = result["verdict"] != "Likely legitimate"
        targets = []
        for row in self.directory.values():
            email = row["email"].casefold()
            if not (suspicious and email == recipient or
                    email == impersonated and email != result["identity"]["sender"]):
                continue
            identifier = str(uuid4())
            event = dict(event_id=identifier, timestamp=now(), source="corporate_portal",
                         employee_id=row["employee_id"], employee_name=row["display_name"], email=row["email"],
                         department=row["department"], role=row["role"], session_id="email-" + identifier,
                         event_type="phishing_targeted", action="analyze", resource="Email Security",
                         resource_department=row["department"], classification="INTERNAL", status="observed",
                         device_managed=False, ip_address="127.0.0.1", location="Portal service", bytes_transferred=0,
                         external_destination=None, metadata=dict(analysis_id=result["id"], verdict=result["verdict"],
                         nlp_score=result["nlp_score"], tags=["T1566"], device_posture="unknown"))
            with self.lock:
                self.ingest(event)
                self.email_results[identifier] = dict(message=message, headers=headers, nlp_score=result["nlp_score"],
                                                       verdict=result["verdict"], rules=result["rules"])
                while len(self.email_results) > 20:
                    self.email_results.popitem(last=False)
            targets.append(dict(event_id=identifier, employee_id=row["employee_id"]))
        return targets

    def escalate_email(self, identifier):
        event = self.journal.get_event(identifier)
        if not event or event["event_type"] != "phishing_targeted":
            raise ValueError("Email evidence not found.")
        with closing(self.journal.workflow.connect()) as db, db:
            if identifier in self.email_results:
                db.execute("INSERT OR IGNORE INTO email_evidence VALUES (?,?)",
                           (identifier, json.dumps(self.email_results[identifier])))
            elif not db.execute("SELECT 1 FROM email_evidence WHERE event_id=?", (identifier,)).fetchone():
                raise ValueError("Email content expired. Analyze the original message again.")
        alert = {k: event[k] for k in ("employee_id", "employee_name", "department", "session_id", "severity", "risk")}
        alert.update(id=identifier, origin="email", status="review", context=["Email Security"], containment="Review",
                     terminated_sessions_count=0, created_at=now(), updated_at=now(),
                     rules=[dict(id="phishing_targeted", hits=1, points=25, tags=["T1566"],
                                 reason=event["metadata"]["verdict"], evidence_ids=[identifier])])
        return self.journal.open_case(self.investigations, alert)

    def outside_hours(self, event, observed, profile):
        metadata = event["metadata"]
        if metadata.get("simulated_context") is True:
            return metadata.get("time_context") == "off_hours"
        if profile and profile.get("work_start_local") and profile.get("work_end_local"):
            start, end = (time.fromisoformat(profile[key]) for key in ("work_start_local", "work_end_local"))
            current = observed.astimezone(OFFICE_TZ).time()
            return not (start <= current < end if start <= end else current >= start or current < end)
        return False

    def ingest(self, event):
        observed = checked_event(event)
        with self.lock:
            if self.journal.get_event(event["event_id"]) or (self.reset_at and observed < self.reset_at):
                return None, True
            self.total += 1
            employee = event["employee_id"]
            kind = event["event_type"]
            vector = event["metadata"].get("vector")
            technical = TECHNICAL_VECTORS.get(vector) if isinstance(vector, str) and event["status"] == "blocked" else None
            key = employee, event["session_id"]
            state = None
            if kind not in CONTROL_EVENTS and employee != "UNKNOWN" and event["session_id"] != "sess_unauthenticated":
                state = self.sessions.setdefault(key, {"risk": 0, "context": set(), "rules": {}, "timeline": deque(maxlen=50),
                                                       "alert": None, "closed": False})
                if kind == "brute_force_account_locked" and employee in self.locked:
                    state["alert"] = self.locked[employee]["alert_id"]
                    state["closed"] = True
            behavior, evidence, targeted = self.journal.context(event, observed)
            was = state["risk"] if state else 0
            forced = False
            if state and not state["closed"]:
                forced = self.triage(event, observed, state, was, behavior, evidence, targeted)
            risk = state["risk"] if state else 0
            if technical and (not state or state["closed"]):
                risk = max(risk, technical[0])
            item = dict(event, sequence=self.total, observed_at=observed.isoformat(), risk_delta=risk - was, risk=risk,
                        severity="Critical" if forced or risk >= 80 else "High" if risk >= 45 else "Medium" if risk >= 36 else "Low",
                        technical_violation=({"vector": vector, "reason": technical[1], "tag": technical[2]} if technical else None))
            item["outbound"] = outbound(event)
            item["checkpoint"] = checkpoint(event)
            if state and any(code.startswith("insider_") for code in state["rules"]):
                item["behavior"] = behavior
            self.journal.append(item, observed)
            self.events.append(item)
            if (employee == "UNKNOWN" and technical and vector in {"brute_force_unknown_email", "rogue_branch_blocked"}
                    and event["session_id"] != "sess_unauthenticated"):
                branch = vector == "rogue_branch_blocked"
                email = "Unverified branch" if branch else event["metadata"].get("attempted_email")
                if isinstance(email, str) and email:
                    attempts = [] if branch else self.journal.unknown_failures(email, observed)
                    rule = {"id": vector, "points": risk, "reason": technical[1],
                            "tags": ["T1557", "T1071"] if branch else [technical[2]],
                            "hits": 1, "evidence_ids": [e["event_id"] for e in attempts] + [event["event_id"]]}
                    # An attempted address is evidence, never an authenticated identity.
                    self.alerts[item["event_id"]] = {
                        "id": item["event_id"], "employee_id": employee, "employee_name": email,
                        "department": "Unknown", "session_id": event["session_id"], "status": "open",
                        "containment": "Connection blocked" if branch else "Sign-in throttled",
                        "terminated_sessions_count": 0, "created_at": now(),
                        "severity": item["severity"], "risk": risk, "context": ["Unknown branch" if branch else "Unknown email"],
                        "rules": [rule], "timeline": [*attempts, item], "updated_at": now(),
                    }
            if state:
                state["timeline"].append(item)
                if technical and state["closed"] and state["alert"] and state["alert"] in self.alerts:
                    alert = self.alerts[state["alert"]]
                    alert["timeline"] = list(state["timeline"])
                    self.sync_case(alert)
                if kind == "auth_logout":
                    state["closed"] = True
                if not state["closed"] and kind not in PRE_AUTH and (risk >= 45 or forced):
                    alert = self.update_alert(event, state, item)
                    if (kind != "brute_force_account_locked" and alert["severity"] == "Critical"
                            and self.auto_contain and employee not in self.locked
                            and employee not in self.pending and alert["status"] in {"open", "escalated"}):
                        self.pending[employee] = alert["id"]
                        self.executor.submit(self.automatic, employee, alert["id"])
            return self.total, False

    def triage(self, event, observed, state, previous, behavior, evidence, targeted):
        employee = event["employee_id"]
        kind, status = event["event_type"], event["status"]
        profile = self.directory.get(employee)
        department = profile["department"] if profile and profile.get("email", "").casefold() == event["email"].casefold() else event["department"]
        profile = profile if profile and profile.get("email", "").casefold() == event["email"].casefold() else None

        def hit(code, points, why, tags, *, repeat=False, associated=()):
            rule = state["rules"].get(code)
            if rule and not repeat:
                return
            if not rule:
                rule = state["rules"][code] = {"id": code, "points": points, "reason": why, "tags": tags,
                                               "hits": 0, "evidence_ids": []}
            rule["hits"] += 1
            rule["evidence_ids"] = list(dict.fromkeys((*rule["evidence_ids"], *associated, event["event_id"])))[-50:]
            state["risk"] = min(100, state["risk"] + points)

        if kind == "phishing_targeted":
            hit(kind, 25, "A suspicious email targeted this identity.", ["T1566"])
            return False
        if kind == "honeytoken_triggered":
            preview = event["action"] == "preview"
            points = 65 if preview else 95
            code = "honeytoken_preview" if preview else "honeytoken_triggered"
            hit(code, points, "Decoy file accessed: " + event["resource"], ["T1083" if preview else "T1530", "D3-DF"])
            state["risk"] = max(previous, points)
            return not preview
        if targeted and kind not in PRE_AUTH:
            hit("phishing_targeted", 25, "Suspicious email targeting this identity in the last 24 hours.",
                ["T1566"], associated=[targeted])
        if kind in {"rogue_branch_blocked", "branch_message_tampered", "vault_access_denied_acl"}:
            reason, tags = {
                "rogue_branch_blocked": ("Untrusted branch connection blocked.", ["T1557", "T1071"]),
                "branch_message_tampered": ("Encrypted envelope failed authentication.", ["T1557"]),
                "vault_access_denied_acl": ("A document access policy denied this operation.", ["T1530"]),
            }[kind]
            hit(kind, 50, reason, tags)
            return False
        failures = self.failures[employee]
        while failures and observed - failures[0][0] > AUTH_FAILURE_WINDOW:
            failures.popleft()
        if kind == "auth_login_failed":
            failures.append((observed, event["event_id"]))
            if len(failures) >= 3:
                hit("auth_failures", 30, "At least three login failures were recorded within five minutes.", ["T1110"],
                    associated=[event_id for _, event_id in failures])
            return False
        if kind in PRE_AUTH:
            return False
        if not event["device_managed"] and event["metadata"].get("device_posture") != "unknown":
            state["context"].add("Unmanaged device")
            hit("unmanaged", 25, "The portal reported an unmanaged device.", ["T1078"])
        address = ip_address(event["ip_address"])
        if not address.is_loopback and address not in OFFICE_NETWORK:
            state["context"].add("External IP")
            hit("external_ip", 25, "The IP address is outside the Bengaluru office network.", ["T1078"])
        if self.outside_hours(event, observed, profile):
            state["context"].add("Off-hours")
            hit("off_hours", 20, "Portal access occurred outside the account's expected hours.", ["T1078"])
        if kind == "auth_login_success" and failures:
            hit("auth_failures", 30, "A successful sign-in followed recent failed attempts for the same account.", ["T1110"],
                associated=[event_id for _, event_id in failures])
            failures.clear()
        # Collection signals cannot supply the independent context for another collection hit.
        collection_points = sum(rule["points"] for code, rule in state["rules"].items()
                                if code == "rapid_collection" or code.startswith("insider_"))
        contextual = max(previous, state["risk"]) - collection_points >= 35
        sensitive = event["classification"].upper() in SENSITIVE
        target = event["resource_department"]
        vector = event["metadata"].get("vector")
        if isinstance(vector, str) and vector in TECHNICAL_VECTORS and status == "blocked":
            points, reason, tag = TECHNICAL_VECTORS[vector]
            hit(vector, points, reason, [tag], repeat=True)
            return points >= 80
        if kind == "unauthorized_access_attempt" and status == "blocked" and target not in {department, "Shared"}:
            hit("cross_department", 40, f"The portal blocked access from {department} to a restricted {target} resource.",
                ["T1087", "T1530"], repeat=True)
        escalation = kind == "privilege_escalation_attempt"
        if escalation:
            hit("privilege_escalation", 55, "The portal blocked a privilege or IAM operation for this account.",
                ["T1548", "T1098"], repeat=True)
        share = (kind == "external_transfer_attempt" and bool(event["external_destination"])
                 and (status == "blocked" or not event["metadata"].get("approval_ref")))
        if share:
            hit("external_share", 50, "An external transfer was attempted without recorded approval.", ["T1048"], repeat=True)
        flow = outbound(event)
        if sensitive and status == "success" and kind in {"document_downloaded", "bulk_export", "document_viewed"}:
            if flow and behavior["volume_bytes"] > 3 * behavior["baseline_bytes"]:
                hit("insider_volume_spike", 35, "24-hour volume exceeded three times the rolling baseline.",
                    ["T1530"], associated=evidence)
            if flow and behavior["blind_files"] >= 2:
                hit("insider_blind_harvesting", 30, "Two or more files exported without preview in this session.",
                    ["T1005"], associated=evidence)
            if behavior["distinct_files"] >= behavior["breadth_threshold"]:
                hit("insider_behavioral_anomaly", 35, "Sensitive file breadth exceeded the typical 24-hour range.",
                    ["T1083"], associated=evidence)
            if any(code.startswith("insider_") for code in state["rules"]):
                state["behavior"] = behavior
        if sensitive and flow and flow["bytes"] and "rapid_collection" not in state["rules"]:
            recent = self.journal.recent_sensitive(employee, observed)
            if len(recent) == 2:
                hit("rapid_collection", 45, "Three sensitive file responses for this account within five minutes.",
                    ["T1530"], associated=recent)
        if flow and flow["bytes"] and sensitive and contextual:
            hit("sensitive_collection", 45, "A confidential or restricted download/export followed anomalous session activity.",
                ["T1530"], repeat=True)
        return escalation or (contextual and sensitive and (share or kind == "bulk_export" and status == "success"))

    def update_alert(self, event, state, item):
        employee = event["employee_id"]
        if event["event_type"] == "brute_force_account_locked":
            state["alert"] = event["metadata"].get("alert_id") or state["alert"]
        alert = self.alerts.get(state["alert"])
        if not alert:
            identifier = state["alert"] or str(uuid4())
            state["alert"] = identifier
            alert = self.alerts[identifier] = {
                "id": identifier, "employee_id": employee, "employee_name": event["employee_name"],
                "department": event["department"], "session_id": event["session_id"], "status": "open",
                "containment": "Monitoring", "terminated_sessions_count": 0, "created_at": now(),
            }
        severity = "Critical" if item["severity"] == "Critical" or alert.get("severity") == "Critical" else "High"
        alert.update(behavior=state.get("behavior"), risk=state["risk"], severity=severity, context=sorted(state["context"]),
                     rules=deepcopy(list(state["rules"].values())), timeline=list(state["timeline"]), updated_at=now())
        self.sync_case(alert)
        return alert

    def sync_case(self, alert):
        case = self.investigations.get((alert["employee_id"], alert["session_id"]))
        if case:
            case.update({k: deepcopy(v) for k, v in alert.items() if k != "timeline"})
            self.journal.save_case(case)

    def sync_login_locks(self, accounts):
        """Recover persistent portal locks even if the live event stream was restarted."""
        with self.lock:
            for lock in accounts:
                if lock.get("locked_by") != LOGIN_LOCK_ACTOR:
                    continue
                employee, identifier = lock["employee_id"], lock["alert_id"]
                if self.locked.get(employee, {}).get("alert_id") == identifier:
                    continue
                action = dict(lock, action="lock", locked=True, recorded_at=now())
                self.locked[employee] = action
                self.actions.append(action)
                self.alerts.setdefault(identifier, {
                    "id": identifier, "employee_id": employee,
                    "employee_name": lock["employee_name"], "department": lock["department"],
                    "session_id": lock["session_id"], "severity": "Critical", "risk": 100, "context": [],
                    "rules": [{"id": "brute_force_account_locked", "points": 100, "reason": lock["reason"],
                               "tags": ["T1110"], "hits": 1, "evidence_ids": []}],
                    "timeline": [], "created_at": lock["locked_at"], "updated_at": lock["locked_at"],
                })
                for key, session in self.sessions.items():
                    if key[0] == employee:
                        session["closed"] = True
                for alert in self.alerts.values():
                    if alert["employee_id"] == employee and (alert["id"] == identifier or alert["status"] in ACTIVE):
                        alert.update(status="contained", containment="Locked after failed sign-ins",
                                     terminated_sessions_count=lock["terminated_sessions_count"])
                        self.sync_case(alert)

    def automatic(self, employee, alert_id):
        try:
            self.contain(employee, alert_id, True)
        except (PortalUnavailable, ValueError):
            pass

    def contain(self, employee, alert_id=None, automatic=False):
        if employee == "UNKNOWN":
            raise ValueError("An unknown email has no employee account to lock.")
        with self.control_lock:
            with self.lock:
                try:
                    if automatic and (not self.auto_contain or self.pending.get(employee) != alert_id):
                        if self.pending.get(employee) == alert_id:
                            self.pending.pop(employee, None)
                        return None
                    candidates = [alert for alert in self.alerts.values()
                                  if alert["employee_id"] == employee and alert["status"] in ACTIVE]
                    chosen = (self.alerts.get(alert_id) if alert_id
                              else max(candidates, key=lambda alert: (alert["risk"], alert["updated_at"]), default=None))
                    if not chosen or chosen not in candidates:
                        raise ValueError("No eligible live alert for this employee.")
                    if employee in self.locked:
                        return deepcopy(self.locked[employee])
                    actor = "FTO Auto-Containment" if automatic else "FTO Analyst"
                    body = {"employee_id": employee, "session_id": chosen["session_id"], "alert_id": chosen["id"],
                            "reason": chosen["rules"][-1]["reason"], "locked_by": actor, "revoke_all_sessions": True}
                except Exception:
                    if automatic:
                        self.pending.pop(employee, None)
                    raise
            try:
                result = self.portal.call("lock", body)
                count = result.get("terminated_sessions_count")
                terminated_ids = result.get("terminated_session_ids")
                if (result.get("locked") is not True or type(count) is not int or count < 0
                        or not isinstance(terminated_ids, list) or len(terminated_ids) != count):
                    raise PortalUnavailable("Northstar did not confirm full session revocation.")
                with self.lock:
                    action = dict(result, action="lock", recorded_at=now(), employee_id=employee)
                    self.locked[employee] = action
                    self.actions.append(action)
                    for key, state in self.sessions.items():
                        if key[0] == employee:
                            state["closed"] = True
                    for alert in self.alerts.values():
                        if alert["employee_id"] != employee or alert["status"] not in ACTIVE:
                            continue
                        alert.update(status="contained", containment="Auto-contained" if automatic else "Manually locked",
                                     terminated_sessions_count=count, containment_error=None)
                        self.sync_case(alert)
                    return deepcopy(action)
            except PortalUnavailable as error:
                with self.lock:
                    chosen["containment_error"] = str(error)
                    self.actions.append({"action": "lock_failed", "employee_id": employee,
                                         "alert_id": chosen["id"], "recorded_at": now()})
                raise
            finally:
                with self.lock:
                    self.pending.pop(employee, None)

    def restore(self, employee):
        if self.portal.call("unlock", {"employee_id": employee}).get("unlocked") is not True:
            raise PortalUnavailable("Northstar did not confirm that the account was unlocked.")
        with self.lock:
            self.locked.pop(employee, None)
            self.pending.pop(employee, None)
            self.failures.pop(employee, None)
            for alert in self.alerts.values():
                if alert["employee_id"] == employee and alert["status"] in ACTIVE:
                    alert.update(status="dismissed", containment="Restored", containment_error=None)
                    self.sync_case(alert)
            self.actions.append({"action": "unlock", "employee_id": employee, "recorded_at": now()})

    def reset(self):
        with self.control_lock:
            with self.lock:
                employees = [employee for employee, lock in self.locked.items() if lock.get("locked_by") != LOGIN_LOCK_ACTOR]
                self.pending.clear()
            for employee in employees:
                self.restore(employee)
            with self.lock:
                self.reset_at = datetime.now(UTC)
                self.events.clear()
                self.sessions.clear()
                self.alerts.clear()
                self.actions.clear()
                self.locked.clear()
                self.failures.clear()
                self.total = 0

    def snapshot(self, connected, sessions=None, telemetry=None):
        with self.lock:
            alerts = sorted(self.alerts.values(), key=lambda item: (item["status"] in ACTIVE, item["updated_at"]), reverse=True)
            return deepcopy({
                **self.journal.indicators(), "restrictions": sorted(self.restrictions),
                "connected": connected, "active_sessions": sessions, "telemetry": telemetry,
                "auto_contain_critical": self.auto_contain,
                "events": list(reversed(self.events))[:200], "alerts": alerts, "investigations": [
                    {k: case[k] for k in ("id", "investigation_id", "employee_name", "employee_id", "department",
                                          "severity", "risk", "workflow_status", "escalated_at", "session_id")}
                    for case in sorted(self.investigations.values(), key=lambda c: c["escalated_at"], reverse=True)],
                "actions": self.actions[-50:],
                "counts": {"events": self.total, "shortlisted": sum(bool(state["alert"]) for state in self.sessions.values()),
                           "active": sum(alert["status"] in ACTIVE for alert in alerts), "locked": len(self.locked),
                           "terminated": sum(action.get("terminated_sessions_count", 0) for action in self.actions if action["action"] == "lock")},
            })


def register_live(app, directory_paths, portal=None, database=None):
    configured = os.environ.get("CONTAINMENT_SHARED_SECRET", "")
    secret = configured if len(configured) >= 32 else ""
    monitor = LiveMonitor(employee_directory(directory_paths), portal or PortalControl(secret), database)
    api = Blueprint("live_portal", __name__)

    @api.before_request
    def local_only():
        origin = request.headers.get("Origin")
        host = urlsplit(request.host_url).hostname
        if (request.remote_addr not in {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
                or host not in {"localhost", "127.0.0.1", "::1"}
                or request.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}
                or (origin and origin.rstrip("/") != request.host_url.rstrip("/"))):
            return jsonify(error="Live containment is available only from the local FTO interface."), 403
        if request.endpoint == "live_portal.verify_file":
            request.max_content_length = 8 * 1024 * 1024
            return
        if request.method in {"POST", "PUT"}:
            request.max_content_length = 2 * 1024 * 1024 if request.endpoint == "live_portal.ingest" else 65_536
            if not request.is_json:
                return jsonify(error="Send a JSON object."), 415
        if request.endpoint in {"live_portal.ingest", "live_portal.reset"}:
            supplied = request.headers.get("X-FTO-Containment-Secret", "")
            if origin or not secret or not compare_digest(supplied.encode(), secret.encode()):
                return jsonify(error="Portal service authentication required."), 401

    @api.after_request
    def noncacheable(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @api.errorhandler(PortalUnavailable)
    def unreachable(error):
        return jsonify(error=str(error)), 502

    @api.post("/api/events/ingest")
    def ingest():
        sequence, duplicate = monitor.ingest(request.get_json(silent=True))
        return jsonify(accepted=True, sequence=sequence, duplicate_or_stale=duplicate), 200 if duplicate else 202

    @api.get("/api/live/state")
    def state():
        try:
            with monitor.control_lock:
                status = monitor.portal.call("status")
                connected = isinstance(status.get("active_sessions"), list)
                monitor.sync_login_locks(status.get("locked_accounts", []))
                monitor.restrictions = set(status.get("restrictions", []))
        except PortalUnavailable:
            connected = False
        if not connected:
            return jsonify(monitor.snapshot(False))
        return jsonify(monitor.snapshot(True, len(status["active_sessions"]), status.get("telemetry")))

    @api.get("/api/live/overview")
    def overview():
        hours = int(request.args.get("hours", "24"))
        if hours not in (1, 24):
            raise ValueError("Select 1 or 24 hours.")
        bucket = int(request.args["bucket"]) if "bucket" in request.args else None
        with monitor.lock:
            return jsonify(monitor.journal.overview(hours, bucket, request.args.get("category", "all"),
                                                    request.args.get("q", "").strip(), int(request.args.get("page", 1))))

    @api.post("/api/live/settings")
    def settings():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or type(data.get("auto_contain_critical")) is not bool:
            raise ValueError("auto_contain_critical must be true or false.")
        with monitor.lock:
            monitor.auto_contain = data["auto_contain_critical"]
        return jsonify(auto_contain_critical=monitor.auto_contain)

    @api.post("/api/live/contain/<employee>")
    def contain(employee):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or (payload.get("alert_id") is not None and not isinstance(payload["alert_id"], str)):
            raise ValueError("Provide a JSON object with an optional alert_id.")
        return jsonify(monitor.contain(employee, payload.get("alert_id")))

    @api.post("/api/live/unlock/<employee>")
    def unlock(employee):
        with monitor.control_lock:
            if employee not in monitor.locked:
                monitor.sync_login_locks(monitor.portal.call("status").get("locked_accounts", []))
            with monitor.lock:
                if employee not in monitor.locked:
                    return jsonify(error="No FTO lock to restore for this account."), 404
            monitor.restore(employee)
        return jsonify(restored=True)

    @api.post("/api/live/escalate/<alert_id>")
    def escalate(alert_id):
        with monitor.lock:
            alert = monitor.alerts.get(alert_id)
            if not alert:
                return jsonify(error="Live alert not found."), 404
            alert.update(status="escalated" if alert["status"] == "open" else alert["status"])
            monitor.sync_case(alert)
            return jsonify(monitor.journal.open_case(monitor.investigations, alert))

    @api.post("/api/live/transfers/<event_id>/investigate")
    def investigate(event_id):
        with monitor.lock:
            event = monitor.journal.get_event(event_id)
            if not event or not event["outbound"] or event["employee_id"] == "UNKNOWN" or event["session_id"] == "sess_unauthenticated":
                return jsonify(error="Authenticated transfer not found."), 404
            key = event["employee_id"], event["session_id"]
            state = monitor.sessions.get(key, {})
            alert = monitor.alerts.get(state.get("alert"))
            if alert:
                if alert["status"] == "open":
                    alert.update(status="escalated")
                monitor.sync_case(alert)
            else:
                alert = {k: event[k] for k in ("employee_id", "employee_name", "department", "session_id", "severity", "risk")}
                alert.update(id=event_id, context=[], rules=[], status="review", containment="Manual review",
                             terminated_sessions_count=0, created_at=now(), updated_at=now())
            return jsonify(monitor.journal.open_case(monitor.investigations, alert))

    @api.get("/api/live/cases/<uuid:case_id>")
    @api.get("/api/live/cases/<uuid:case_id>/report")
    @api.put("/api/live/cases/<uuid:case_id>/investigation")
    def case_record(case_id):
        with monitor.lock:
            identifier = str(case_id)
            case = next((c for c in monitor.investigations.values() if c["investigation_id"] == identifier), None)
            if not case:
                return jsonify(error="Live investigation not found."), 404
            if request.method == "PUT":
                data = request.get_json(silent=True)
                if not isinstance(data, dict):
                    raise ValueError("Provide a status, notes and conclusion.")
                record = monitor.journal.workflow.save(identifier, data)
                case["workflow_status"] = record["status"]
                if case["employee_id"] == "UNKNOWN":
                    alert = monitor.alerts.get(case["id"])
                    if alert:
                        alert.update(status="dismissed" if record["status"] in {"Resolved", "False alarm"} else "escalated")
                        monitor.sync_case(alert)
                return jsonify(record)
            response = jsonify(monitor.journal.detail(case))
            if request.path.endswith("/report"):
                response.headers["Content-Disposition"] = f'attachment; filename="northstar-{identifier}.json"'
            return response

    @api.post("/api/live/reset")
    def reset():
        monitor.reset()
        return jsonify(reset=True)

    register_branches(api, monitor, secret)
    app.extensions["live_monitor"] = monitor

    @api.get("/api/live/audit/verify")
    def verify_audit():
        with closing(monitor.journal.workflow.connect()) as db:
            return jsonify(verify_chain(db))

    @api.post("/api/live/leak-check")
    def verify_file():
        file = request.files.get("file")
        if file is None:
            raise ValueError("Upload a recovered text or CSV file.")
        with closing(monitor.journal.workflow.connect()) as db:
            return jsonify(match_leak(db, file.read().decode("utf-8-sig", errors="replace")))

    @api.post("/api/live/restrict/<employee>")
    def restrict(employee):
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or type(body.get("enabled")) is not bool:
            raise ValueError("Choose a restriction state.")
        with monitor.control_lock:
            with monitor.lock:
                alert = monitor.alerts.get(body.get("alert_id"))
                release = not body["enabled"] and employee in monitor.restrictions
                if (employee == "UNKNOWN" or (alert and alert["employee_id"] != employee) or
                        (not release and (not alert or alert["severity"] != "High"
                                          or alert["status"] not in {"open", "escalated"}))):
                    raise ValueError("Select a High alert for an employee.")
            result = monitor.portal.call("restrict", dict(employee_id=employee, alert_id=alert["id"] if alert else "",
                                                          enabled=body["enabled"]))
            if result.get("restricted") is not body["enabled"]:
                raise PortalUnavailable("Restriction not confirmed.")
            with monitor.lock:
                if body["enabled"]:
                    monitor.restrictions.add(employee)
                else:
                    monitor.restrictions.discard(employee)
                if alert and employee not in monitor.locked:
                    alert.update(containment="Read-only vault" if body["enabled"] else "Monitoring")
                    monitor.sync_case(alert)
        return jsonify(result)

    @api.post("/api/live/email/<uuid:event_id>/escalate")
    def email_case(event_id):
        with monitor.lock:
            return jsonify(monitor.escalate_email(str(event_id)))

    app.register_blueprint(api)
