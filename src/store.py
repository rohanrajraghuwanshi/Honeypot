# src/store.py
import sqlite3
import os
from datetime import datetime
from typing import Optional

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE, "honeypot.db")

SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_utc TEXT NOT NULL,
    ip TEXT,
    port INTEGER,
    user TEXT,
    ended_utc TEXT
);

CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    ts_utc TEXT NOT NULL,
    command TEXT,
    FOREIGN KEY(session_id) REFERENCES sessions(id)
);

CREATE INDEX IF NOT EXISTS idx_commands_session ON commands(session_id);
CREATE INDEX IF NOT EXISTS idx_sessions_ip ON sessions(ip);
"""

def ensure_db(path=DB_PATH):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    try:
        cur = conn.cursor()
        cur.executescript(SCHEMA_V1)
        conn.commit()
    finally:
        conn.close()

def create_session(ip: str, port: int, user: Optional[str]=None) -> int:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    cur = conn.cursor()
    ts = datetime.utcnow().isoformat() + "Z"
    cur.execute("INSERT INTO sessions (started_utc, ip, port, user) VALUES (?, ?, ?, ?)",
                (ts, ip, port, user))
    sid = cur.lastrowid
    conn.commit()
    conn.close()
    return sid

def end_session(session_id: int):
    conn = sqlite3.connect(DB_PATH, timeout=30)
    cur = conn.cursor()
    ts = datetime.utcnow().isoformat() + "Z"
    cur.execute("UPDATE sessions SET ended_utc = ? WHERE id = ?", (ts, session_id))
    conn.commit()
    conn.close()

def add_command(session_id: int, command: str):
    conn = sqlite3.connect(DB_PATH, timeout=30)
    cur = conn.cursor()
    ts = datetime.utcnow().isoformat() + "Z"
    cur.execute("INSERT INTO commands (session_id, ts_utc, command) VALUES (?, ?, ?)",
                (session_id, ts, command))
    conn.commit()
    conn.close()
