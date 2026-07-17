import re

ENTITY_PATTERNS = {
    "timestamp": re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:Z)?\b|\b\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"),
    "ip": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "username": re.compile(r"(?i)\b(?:user(?:name)?|account)=?[:\s]+([\w.\\-]+)"),
    "event_id": re.compile(r"(?i)\b(?:event(?:_id)?|eid)=?[:\s]+(\d+)"),
    "url": re.compile(r"https?://[^\s\"']+|(?:GET|POST|PUT|DELETE)\s+([^\s]+)"),
    "status_code": re.compile(r"\b[1-5]\d{2}\b"),
    "command": re.compile(r"(?i)\b(cmd\.exe|powershell|/bin/bash|wget|curl|nmap|nc|bash\s+-i)\b"),
}

def parse_line(line: str) -> dict:
    data = {"message": line.strip()}
    for key, pattern in ENTITY_PATTERNS.items():
        match = pattern.search(line)
        data[key] = match.group(1) if match and match.groups() else (match.group(0) if match else None)
    return data
