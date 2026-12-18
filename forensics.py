"""Integrity chain, download fingerprints and streaming portal evidence."""
from datetime import datetime
from hashlib import sha256
import json
import re

GENESIS = "0" * 64
PRIORS = {"Sales": (4096, 2), "Engineering": (16384, 3), "HR": (4096, 2),
          "Finance": (8192, 3), "IT": (32768, 3)}


def digest(previous, item):
    canonical = json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256((previous + canonical).encode()).hexdigest()


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS watermarked_downloads (
            watermark_id TEXT PRIMARY KEY, event_id TEXT, employee_id TEXT, employee_name TEXT,
            department TEXT, session_id TEXT, doc_id TEXT, doc_title TEXT, timestamp TEXT,
            sha256 TEXT, row_fingerprints TEXT);
        CREATE TABLE IF NOT EXISTS audit_head (id INTEGER PRIMARY KEY, tail TEXT, count INTEGER);
        CREATE TABLE IF NOT EXISTS email_evidence (event_id TEXT PRIMARY KEY, report TEXT);
        CREATE INDEX IF NOT EXISTS event_type_time ON portal_events(json_extract(payload,'$.event_type'),observed);
    """)
    db.execute("BEGIN IMMEDIATE")
    if "event_hash" not in {row[1] for row in db.execute("PRAGMA table_info(portal_events)")}:
        db.execute("ALTER TABLE portal_events ADD COLUMN prev_hash TEXT")
        db.execute("ALTER TABLE portal_events ADD COLUMN event_hash TEXT")
        previous = GENESIS
        count = 0
        for row in db.execute("SELECT rowid,payload FROM portal_events ORDER BY rowid"):
            current = digest(previous, json.loads(row[1]))
            db.execute("UPDATE portal_events SET prev_hash=?,event_hash=? WHERE rowid=?", (previous, current, row[0]))
            previous = current
            count += 1
        db.execute("INSERT INTO audit_head VALUES (1,?,?)", (previous, count))


def append_event(db, item, values):
    db.execute("BEGIN IMMEDIATE")
    previous = db.execute("SELECT tail FROM audit_head WHERE id=1").fetchone()[0]
    current = digest(previous, item)
    db.execute("INSERT INTO portal_events VALUES (?,?,?,?,?,?,?,?,?,?,?)", (*values, previous, current))
    db.execute("UPDATE audit_head SET tail=?,count=count+1 WHERE id=1", (current,))
    metadata = item["metadata"]
    marks = metadata.get("watermarks", []) if item["event_type"] == "bulk_export" else []
    if item["event_type"] == "document_downloaded" and metadata.get("watermark_id"):
        marks = [metadata]
    for mark in marks:
        db.execute("INSERT INTO watermarked_downloads VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                   (mark["watermark_id"], item["event_id"], item["employee_id"], item["employee_name"],
                    item["department"], item["session_id"], mark["doc_id"], mark["doc_title"], item["observed_at"],
                    mark["sha256"], json.dumps(mark["row_fingerprints"])))


def verify_chain(db):
    db.execute("BEGIN")
    previous = GENESIS
    count = 0
    for row in db.execute("SELECT rowid,* FROM portal_events ORDER BY rowid"):
        try:
            item = json.loads(row["payload"])
            flow = item.get("outbound") or {}
            valid = (row["prev_hash"] == previous and row["event_hash"] == digest(previous, item)
                     and row["id"] == item["event_id"] and row["employee"] == item["employee_id"]
                     and row["session"] == item["session_id"] and row["sent"] == flow.get("bytes", 0)
                     and row["kind"] == flow.get("kind") and row["result"] == flow.get("result")
                     and row["sensitive"] == (item["classification"].upper() in {"CONFIDENTIAL", "RESTRICTED"})
                     and row["observed"] == datetime.fromisoformat(item["observed_at"]).timestamp())
        except (ValueError, KeyError, TypeError, AttributeError):
            valid = False
        if not valid:
            return dict(verified=False, count=count, row_id=row["rowid"], event_id=row["id"])
        previous = row["event_hash"]
        count += 1
    head = db.execute("SELECT tail,count FROM audit_head WHERE id=1").fetchone()
    return dict(verified=bool(head and tuple(head) == (previous, count)), count=count, row_id=None)


def match_leak(db, content):
    codes = re.findall(r"\u2063([\u200b\u200c]{96})\u2063", content)
    ids = {format(int(code.replace("\u200b", "0").replace("\u200c", "1"), 2), "024x") for code in codes}
    cleaned = re.sub(r"[\u2063\u200b\u200c]", "", content)
    rows = {sha256(line.strip().encode()).hexdigest() for line in cleaned.splitlines() if line.strip()}
    matches = []
    for record in db.execute("SELECT * FROM watermarked_downloads ORDER BY rowid DESC"):
        entry = dict(record)
        count = len(rows.intersection(json.loads(entry.pop("row_fingerprints"))))
        exact = entry["watermark_id"] in ids
        if (exact and count) or (not ids and count >= 2):
            matches.append(dict(entry, matched_rows=count, method="watermark" if exact else "row fingerprints"))
    return dict(matches=matches[:20], total=len(matches), exact=len(matches) == 1 and bool(ids))


def baseline(db, event, stamp):
    """Compare the trailing day to prior active days, with two prior days of shrinkage."""
    employee, department = event["employee_id"], event["department"]
    now = stamp.timestamp()
    start = now - 86400
    defaults = PRIORS.get(department, (8192, 2))
    history = db.execute("""SELECT employee, cast((?-observed)/86400 AS INTEGER) AS day,
        sum(sent), count(distinct json_extract(payload,'$.metadata.file_id'))
        FROM portal_events WHERE sensitive=1 AND observed>=? AND observed<?
        AND (employee=? OR json_extract(payload,'$.department')=?)
        AND json_extract(payload,'$.event_type') IN ('document_viewed','document_downloaded','bulk_export')
        GROUP BY employee,day""", (start, start-30*86400, start, employee, department)).fetchall()

    def mean(index, own):
        samples = [row[index+2] for row in history if (row[0] == employee) == own]
        return round((2 * defaults[index] + sum(samples)) / (2 + len(samples)))

    own, peers = mean(0, True), mean(0, False)
    typical = max(1, (own + peers) // 2)
    breadth = max(3, 1 + max(mean(1, True), mean(1, False)))
    rows = db.execute("""SELECT payload FROM portal_events WHERE employee=? AND sensitive=1
        AND observed BETWEEN ? AND ? AND json_extract(payload,'$.event_type') IN
        ('document_downloaded','document_viewed','bulk_export') ORDER BY observed,rowid""", (employee, start, now))
    seen, previewed, blind = set(), set(), set()
    evidence = []
    volume = 0
    for row in [*(json.loads(r[0]) for r in rows), event]:
        kind = row["event_type"]
        if (row["status"] != "success" or row["classification"].upper() not in {"CONFIDENTIAL", "RESTRICTED"}
                or kind not in {"document_viewed", "document_downloaded", "bulk_export"}):
            continue
        meta = row["metadata"]
        ids = set(meta.get("file_ids", [])) or {meta.get("file_id")}
        ids.discard(None)
        seen.update(ids)
        evidence.append(row["event_id"])
        if kind != "document_viewed":
            volume += row["bytes_transferred"]
        if row["session_id"] == event["session_id"]:
            if kind == "document_viewed":
                previewed.update(ids)
            else:
                blind.update(ids - previewed)
    return dict(employee_bytes=own, peer_bytes=peers, baseline_bytes=typical, volume_bytes=volume,
                distinct_files=len(seen), breadth_threshold=breadth, blind_files=len(blind)), evidence[-50:]
