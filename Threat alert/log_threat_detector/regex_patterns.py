REGEX_PATTERNS = [
    ("SQL Injection", "Critical", "Web Attack", r"(?i)(union\s+select|drop\s+table|\bor\s+1\s*=\s*1\b|insert\s+into)"),
    ("Cross-Site Scripting", "High", "Web Attack", r"(?i)(<script\b|javascript:|onerror\s*=|alert\s*\()"),
    ("Command Injection", "High", "Suspicious Command Execution", r"(?i)(cmd\.exe|/bin/bash|powershell|\s&&\s|;\s*(cat|wget|curl|nc|bash|sh)\b)"),
    ("Encoded Payload", "Medium", "Suspicious Command Execution", r"(?i)(encodedcommand|[A-Za-z0-9+/]{80,}={0,2})"),
    ("Port Scan Tool", "Medium", "Reconnaissance", r"(?i)(nmap|masscan|port\s+scan)"),
    ("Credential Dumping", "Critical", "Malware Activity", r"(?i)(mimikatz|lsass|sekurlsa)"),
    ("Reverse Shell", "Critical", "Suspicious Command Execution", r"(?i)(reverse\s+shell|nc\s+-e|bash\s+-i|/dev/tcp/)"),
]
SEVERITY_WEIGHTS = {"Informational": 1, "Low": 2, "Medium": 4, "High": 7, "Critical": 10}
