"""
database.py
Lightweight SQLite data-access layer for the Digital Certificate
Verification and Authentication Platform.

No ORM is used on purpose -- this keeps the project dependency-free
(only Python's built-in sqlite3 module) which makes it easy to run on
any machine for a college demonstration without extra pip installs.
"""

import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "instance", "certificates.db")
SCHEMA_PATH = os.path.join(BASE_DIR, "schema.sql")


def get_db():
    """Return a new sqlite3 connection with Row access (dict-like rows)."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(reset=False):
    """
    Create the instance folder + database file from schema.sql.
    If reset=True, existing tables are dropped and recreated (schema.sql
    already contains DROP TABLE IF EXISTS statements).
    """
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    fresh = not os.path.exists(DB_PATH)

    if fresh or reset:
        conn = get_db()
        with open(SCHEMA_PATH, "r") as f:
            conn.executescript(f.read())
        conn.commit()
        conn.close()
        return True
    return False


def query_all(sql, params=()):
    conn = get_db()
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return rows


def query_one(sql, params=()):
    conn = get_db()
    row = conn.execute(sql, params).fetchone()
    conn.close()
    return row


def execute(sql, params=()):
    """Run an INSERT/UPDATE/DELETE and return (lastrowid, rowcount)."""
    conn = get_db()
    cur = conn.execute(sql, params)
    conn.commit()
    last_id, row_count = cur.lastrowid, cur.rowcount
    conn.close()
    return last_id, row_count
