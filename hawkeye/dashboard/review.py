"""Shared disposition ledger for the local SOC workspace."""
import sqlite3
import json
from datetime import datetime, timezone
from contextlib import closing
from pathlib import Path

STATE_DIR = Path(__file__).resolve().parents[1] / ".review"


def review_connection():
    STATE_DIR.mkdir(exist_ok=True)
    db = sqlite3.connect(STATE_DIR / "triage.sqlite3", timeout=5)
    db.execute("CREATE TABLE IF NOT EXISTS dismissed "
               "(batch TEXT, incident INTEGER, PRIMARY KEY (batch, incident))")
    db.execute("CREATE TABLE IF NOT EXISTS batches (id TEXT PRIMARY KEY, name TEXT, payload TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS events (batch TEXT, incident INTEGER, version INTEGER, "
               "status TEXT, note TEXT, created TEXT, PRIMARY KEY(batch, incident, version))")
    return db


def dismissed_alerts(batch):
    with closing(review_connection()) as db:
        return {row[0] for row in db.execute(
            "SELECT incident FROM dismissed WHERE batch = ?", (batch,)
        )}



def store_batch(key, name, payload):
    with closing(review_connection()) as db, db:
        db.execute("INSERT OR IGNORE INTO batches VALUES (?, ?, ?)",
                   (key, name, json.dumps(payload, allow_nan=False)))


def saved_batch(key):
    with closing(review_connection()) as db:
        row = db.execute("SELECT payload FROM batches WHERE id=?", (key,)).fetchone()
        return json.loads(row[0]) if row else None


def batches():
    with closing(review_connection()) as db:
        return [dict(id=i, name=name) for i, name in db.execute(
            "SELECT id, name FROM batches ORDER BY rowid DESC")]


def history(batch):
    with closing(review_connection()) as db:
        result = {}
        for i, status, note, created in db.execute(
                "SELECT incident,status,note,created FROM events WHERE batch=? ORDER BY version", (batch,)):
            result.setdefault(i, []).append(dict(status=status, note=note, created=created))
        return result


def record(batch, incident, status, note, version=None):
    with closing(review_connection()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        key = (batch, incident)
        latest = db.execute("SELECT version,status,note FROM events WHERE batch=? AND incident=? "
                            "ORDER BY version DESC LIMIT 1", key).fetchone()
        current = latest[0] if latest else 0
        if latest and latest[1:] == (status, note):
            return
        if version is not None and current != version:
            raise ValueError("Another review was saved. Refresh the batch before editing.")
        db.execute("INSERT INTO events VALUES (?,?,?,?,?,?)",
                   (*key, current+1, status, note, datetime.now(timezone.utc).isoformat()))
        if status in ("Dismissed", "Resolved", "False positive"):
            db.execute("INSERT OR IGNORE INTO dismissed VALUES (?, ?)", key)
        else:
            db.execute("DELETE FROM dismissed WHERE batch=? AND incident=?", key)


def set_dismissed(batch, incident, dismissed):
    record(batch, incident, "Dismissed" if dismissed else "Open", "")
