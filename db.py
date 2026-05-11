"""
db.py — SQLite storage layer for the TI Aggregator.

Tables:
  iocs        → Indicators of Compromise (IPs, domains, URLs, hashes)
  feed_items  → RSS / blog entries
  paste_hits  → Keyword matches on paste sites
  alert_log   → Record of every Telegram alert sent
"""

import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "ti_aggregator.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create tables if they don't exist."""
    conn = get_conn()
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS iocs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ioc_type    TEXT NOT NULL,          -- ip | domain | url | hash
            value       TEXT NOT NULL,
            source      TEXT NOT NULL,          -- urlhaus | feodo | malwarebazaar | otx | manual
            tags        TEXT,                   -- comma-separated
            threat_type TEXT,                   -- malware | c2 | phishing | botnet etc
            first_seen  TEXT NOT NULL,
            last_seen   TEXT NOT NULL,
            alerted     INTEGER DEFAULT 0,      -- 1 = Telegram alert sent
            UNIQUE(ioc_type, value)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS feed_items (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            source      TEXT NOT NULL,
            title       TEXT NOT NULL,
            url         TEXT NOT NULL,
            published   TEXT,
            summary     TEXT,
            relevant    INTEGER DEFAULT 0,      -- 1 = matched a keyword
            alerted     INTEGER DEFAULT 0,
            found_at    TEXT NOT NULL,
            UNIQUE(url)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS paste_hits (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            platform    TEXT NOT NULL,          -- pastebin | psbdmp | other
            paste_id    TEXT NOT NULL,
            paste_url   TEXT,
            keyword     TEXT NOT NULL,
            snippet     TEXT,
            found_at    TEXT NOT NULL,
            alerted     INTEGER DEFAULT 0,
            UNIQUE(paste_id, keyword)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS alert_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_type  TEXT NOT NULL,          -- ioc | feed | paste | digest
            content     TEXT NOT NULL,
            sent_at     TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()
    print("[DB] Initialised.")


# ── IOC helpers ───────────────────────────────────────────────────────────────

def upsert_ioc(ioc_type, value, source, tags="", threat_type=""):
    """Insert new IOC or update last_seen if already exists. Returns True if new."""
    conn = get_conn()
    c = conn.cursor()
    now = datetime.utcnow().isoformat()
    c.execute("SELECT id FROM iocs WHERE ioc_type=? AND value=?", (ioc_type, value))
    row = c.fetchone()
    if row:
        c.execute("UPDATE iocs SET last_seen=? WHERE id=?", (now, row["id"]))
        conn.commit()
        conn.close()
        return False  # existing
    else:
        c.execute("""
            INSERT INTO iocs (ioc_type, value, source, tags, threat_type, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (ioc_type, value, source, tags, threat_type, now, now))
        conn.commit()
        conn.close()
        return True  # new


def get_unalerted_iocs(limit=20):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT * FROM iocs WHERE alerted=0 ORDER BY first_seen DESC LIMIT ?", (limit,))
    rows = c.fetchall()
    conn.close()
    return rows


def mark_ioc_alerted(ioc_id):
    conn = get_conn()
    conn.execute("UPDATE iocs SET alerted=1 WHERE id=?", (ioc_id,))
    conn.commit()
    conn.close()


# ── Feed helpers ──────────────────────────────────────────────────────────────

def insert_feed_item(source, title, url, published, summary, relevant):
    """Returns True if inserted (new), False if already exists."""
    conn = get_conn()
    c = conn.cursor()
    now = datetime.utcnow().isoformat()
    try:
        c.execute("""
            INSERT INTO feed_items (source, title, url, published, summary, relevant, found_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (source, title, url, published, summary, relevant, now))
        conn.commit()
        conn.close()
        return True
    except sqlite3.IntegrityError:
        conn.close()
        return False


def get_unalerted_feed_items(relevant_only=True, limit=10):
    conn = get_conn()
    c = conn.cursor()
    if relevant_only:
        c.execute("SELECT * FROM feed_items WHERE alerted=0 AND relevant=1 ORDER BY found_at DESC LIMIT ?", (limit,))
    else:
        c.execute("SELECT * FROM feed_items WHERE alerted=0 ORDER BY found_at DESC LIMIT ?", (limit,))
    rows = c.fetchall()
    conn.close()
    return rows


def mark_feed_alerted(item_id):
    conn = get_conn()
    conn.execute("UPDATE feed_items SET alerted=1 WHERE id=?", (item_id,))
    conn.commit()
    conn.close()


# ── Paste helpers ─────────────────────────────────────────────────────────────

def insert_paste_hit(platform, paste_id, paste_url, keyword, snippet):
    conn = get_conn()
    c = conn.cursor()
    now = datetime.utcnow().isoformat()
    try:
        c.execute("""
            INSERT INTO paste_hits (platform, paste_id, paste_url, keyword, snippet, found_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (platform, paste_id, paste_url, keyword, snippet, now))
        conn.commit()
        conn.close()
        return True
    except sqlite3.IntegrityError:
        conn.close()
        return False


def get_unalerted_paste_hits(limit=10):
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT * FROM paste_hits WHERE alerted=0 ORDER BY found_at DESC LIMIT ?", (limit,))
    rows = c.fetchall()
    conn.close()
    return rows


def mark_paste_alerted(hit_id):
    conn = get_conn()
    conn.execute("UPDATE paste_hits SET alerted=1 WHERE id=?", (hit_id,))
    conn.commit()
    conn.close()


# ── Alert log ─────────────────────────────────────────────────────────────────

def log_alert(alert_type, content):
    conn = get_conn()
    now = datetime.utcnow().isoformat()
    conn.execute("INSERT INTO alert_log (alert_type, content, sent_at) VALUES (?,?,?)",
                 (alert_type, content, now))
    conn.commit()
    conn.close()


# ── Stats ─────────────────────────────────────────────────────────────────────

def get_stats():
    conn = get_conn()
    c = conn.cursor()
    stats = {}
    for table in ("iocs", "feed_items", "paste_hits", "alert_log"):
        c.execute(f"SELECT COUNT(*) FROM {table}")
        stats[table] = c.fetchone()[0]
    conn.close()
    return stats
