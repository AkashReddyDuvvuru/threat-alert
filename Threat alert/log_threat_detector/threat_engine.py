import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

from models import execute, query_all
from nlp_engine import classify
from regex_patterns import REGEX_PATTERNS, SEVERITY_WEIGHTS
from utils.parser import parse_line

BRUTE_FORCE_WINDOW = timedelta(minutes=10)
BRUTE_FORCE_THRESHOLD = 5
PORT_SCAN_THRESHOLD = 8

def _parse_time(value):
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%b %d %H:%M:%S"):
        try:
            parsed = datetime.strptime(value.replace("Z", ""), fmt)
            return parsed.replace(year=datetime.utcnow().year) if fmt.startswith("%b") else parsed
        except ValueError:
            continue
    return None

def _alert(file_id, entity, threat_type, severity, matched, line, category=None):
    execute(
        """INSERT INTO alerts(timestamp, threat_type, severity, matched_pattern, source_ip, log_line, category, file_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (entity.get("timestamp"), threat_type, severity, matched, entity.get("ip"), line.strip(), category or classify(line), file_id),
    )

def process_file(path, file_id):
    keywords = query_all("SELECT keyword, severity, category FROM threat_keywords")
    total_lines = 0
    risk = 0
    failed_by_ip = defaultdict(deque)
    ports_by_ip = defaultdict(set)

    with open(path, "r", encoding="utf-8", errors="ignore", newline="") as handle:
        for line in handle:
            total_lines += 1
            entity = parse_line(line)
            lowered = line.lower()

            for row in keywords:
                if row["keyword"].lower() in lowered:
                    _alert(file_id, entity, "Keyword Match", row["severity"], row["keyword"], line, row["category"])
                    risk += SEVERITY_WEIGHTS.get(row["severity"], 1)

            for name, severity, category, pattern in REGEX_PATTERNS:
                match = re.search(pattern, line)
                if match:
                    _alert(file_id, entity, name, severity, match.group(0), line, category)
                    risk += SEVERITY_WEIGHTS.get(severity, 1)

            ip = entity.get("ip")
            event_time = _parse_time(entity.get("timestamp")) or datetime.utcnow()
            if ip and any(term in lowered for term in ("failed login", "authentication failure", "invalid password")):
                window = failed_by_ip[ip]
                window.append(event_time)
                while window and event_time - window[0] > BRUTE_FORCE_WINDOW:
                    window.popleft()
                if len(window) == BRUTE_FORCE_THRESHOLD:
                    _alert(file_id, entity, "Brute Force", "High", f"{len(window)} failed logins/10m", line, "Authentication Threat")
                    risk += SEVERITY_WEIGHTS["High"]

            port_match = re.search(r"(?i)\b(?:dpt|dst_port|port)[=: ]+(\d{1,5})\b", line)
            if ip and port_match:
                ports_by_ip[ip].add(port_match.group(1))
                if len(ports_by_ip[ip]) == PORT_SCAN_THRESHOLD:
                    _alert(file_id, entity, "Port Scanning", "Medium", f"{len(ports_by_ip[ip])} destination ports", line, "Reconnaissance")
                    risk += SEVERITY_WEIGHTS["Medium"]

    execute("UPDATE uploaded_files SET processed_status='processed', total_lines=?, risk_score=? WHERE id=?", (total_lines, min(risk, 100), file_id))
    return {"total_lines": total_lines, "risk_score": min(risk, 100)}
