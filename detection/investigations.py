from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
import sqlite3


STATUSES = ("Open", "Investigating", "Resolved", "False alarm")


class Investigations:
    def __init__(self, path: Path):
        self.path = path

    def connect(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        database = sqlite3.connect(self.path)
        database.row_factory = sqlite3.Row
        database.execute("""CREATE TABLE IF NOT EXISTS investigations (
            incident_id TEXT PRIMARY KEY, status TEXT NOT NULL, notes TEXT NOT NULL,
            conclusion TEXT NOT NULL, updatedAt TEXT NOT NULL)""")
        return database

    def get(self, incident_id):
        with closing(self.connect()) as database:
            row = database.execute("SELECT status,notes,conclusion,updatedAt FROM investigations WHERE incident_id=?",
                                   (incident_id,)).fetchone()
        return dict(row) if row else {"status": "Open", "notes": "", "conclusion": "", "updatedAt": None}

    def delete(self, incident_id):
        with closing(self.connect()) as database, database:
            database.execute("DELETE FROM investigations WHERE incident_id=?", (incident_id,))

    def save(self, incident_id, payload):
        status, notes, conclusion = (payload.get(field) for field in ("status", "notes", "conclusion"))
        if status not in STATUSES or any(not isinstance(value, str) or len(value) > 12000 for value in (notes, conclusion)):
            raise ValueError("Select a valid status and enter at most 12,000 characters in each text field.")
        updated = datetime.now(UTC).isoformat(timespec="seconds")
        with closing(self.connect()) as database, database:
            database.execute("""INSERT INTO investigations VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET status=excluded.status, notes=excluded.notes,
                conclusion=excluded.conclusion, updatedAt=excluded.updatedAt""",
                             (incident_id, status, notes, conclusion, updated))
        return {"status": status, "notes": notes, "conclusion": conclusion, "updatedAt": updated}
