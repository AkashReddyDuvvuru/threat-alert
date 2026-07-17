import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterable

from utils.helpers import generate_password_hash

from config import DATABASE

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst'
);
CREATE TABLE IF NOT EXISTS threat_keywords (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    keyword TEXT UNIQUE NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS uploaded_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    upload_time TEXT NOT NULL,
    processed_status TEXT NOT NULL DEFAULT 'pending',
    total_lines INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    threat_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    matched_pattern TEXT NOT NULL,
    source_ip TEXT,
    log_line TEXT NOT NULL,
    category TEXT NOT NULL,
    file_id INTEGER NOT NULL,
    FOREIGN KEY(file_id) REFERENCES uploaded_files(id)
);
"""

DEFAULT_KEYWORDS = [
    ("failed login", "Low", "Authentication Threat"),
    ("authentication failure", "Low", "Authentication Threat"),
    ("unauthorized", "Medium", "Authentication Threat"),
    ("access denied", "Low", "Authentication Threat"),
    ("sql injection", "Critical", "Web Attack"),
    ("union select", "Critical", "Web Attack"),
    ("drop table", "Critical", "Web Attack"),
    ("xss", "High", "Web Attack"),
    ("cross-site scripting", "High", "Web Attack"),
    ("brute force", "High", "Authentication Threat"),
    ("privilege escalation", "Critical", "Suspicious Command Execution"),
    ("malware", "Critical", "Malware Activity"),
    ("ransomware", "Critical", "Malware Activity"),
    ("backdoor", "Critical", "Malware Activity"),
    ("reverse shell", "Critical", "Suspicious Command Execution"),
    ("powershell", "High", "Suspicious Command Execution"),
    ("cmd.exe", "High", "Suspicious Command Execution"),
    ("nmap", "Medium", "Reconnaissance"),
    ("metasploit", "Critical", "Web Attack"),
    ("mimikatz", "Critical", "Malware Activity"),
    ("port scan", "Medium", "Reconnaissance"),
    ("wget", "Medium", "Suspicious Command Execution"),
    ("curl", "Medium", "Suspicious Command Execution"),
    ("base64", "Medium", "Suspicious Command Execution"),
    ("encodedcommand", "High", "Suspicious Command Execution"),
    ("exploit", "High", "Web Attack"),
    ("suspicious", "Medium", "Normal Activity"),
    ("critical", "High", "Normal Activity"),
]

@contextmanager
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

def init_db():
    Path(DATABASE).parent.mkdir(parents=True, exist_ok=True)
    with get_db() as db:
        db.executescript(SCHEMA)
        db.execute(
            "INSERT OR IGNORE INTO users(username, password_hash, role) VALUES (?, ?, ?)",
            ("admin", generate_password_hash("admin123"), "admin"),
        )
        db.executemany(
            "INSERT OR IGNORE INTO threat_keywords(keyword, severity, category) VALUES (?, ?, ?)",
            DEFAULT_KEYWORDS,
        )

def query_all(sql: str, params: Iterable = ()): 
    with get_db() as db:
        return db.execute(sql, params).fetchall()

def query_one(sql: str, params: Iterable = ()): 
    with get_db() as db:
        return db.execute(sql, params).fetchone()

def execute(sql: str, params: Iterable = ()): 
    with get_db() as db:
        cur = db.execute(sql, params)
        return cur.lastrowid

def utc_now():
    return datetime.utcnow().isoformat(timespec="seconds") + "Z"
