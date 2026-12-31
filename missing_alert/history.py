"""One connection per operation, with bounded retention."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3


class History:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS runs(
                seq INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL,
                summary TEXT NOT NULL, body TEXT NOT NULL)""")

    def connect(self):
        return sqlite3.connect(self.path, timeout=8)

    def save(self, report):
        header = {k: v for k, v in report.items() if k not in {"results", "rules"}}
        with closing(self.connect()) as db, db:
            db.execute("INSERT INTO runs(id, summary, body) VALUES(?,?,?)",
                       (report["id"], json.dumps(header), json.dumps(report)))
            db.execute("DELETE FROM runs WHERE seq NOT IN (SELECT seq FROM runs ORDER BY seq DESC LIMIT 50)")

    def get(self, run_id):
        with closing(self.connect()) as db:
            row = db.execute("SELECT body FROM runs WHERE id=?", (run_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def latest(self):
        with closing(self.connect()) as db:
            return [json.loads(r[0]) for r in db.execute("SELECT summary FROM runs ORDER BY seq DESC")]
