# Python Security Log Threat Detector

A modular Flask application for uploading security logs, extracting indicators with regular expressions, applying NLP-style preprocessing and rule-based classification, scoring severity, and visualizing alerts in a Bootstrap/Chart.js dashboard.

## Features

- Secure login/logout with hashed passwords in SQLite.
- Upload `.log`, `.txt`, and `.csv` files.
- Entity extraction for timestamps, IP addresses, usernames, event IDs, URLs, commands, status codes, and messages.
- Customizable threat keyword dictionary stored in SQLite.
- Regex engines for SQL injection, XSS, command injection, brute force, port scanning, encoded payloads, credential dumping, and reverse shells.
- NLTK-backed preprocessing with fallback tokenization when corpora are unavailable.
- Severity scoring and per-file risk scores.
- Dashboard metrics, severity/category charts, top attacker IPs, filtering, and CSV export.

## Setup

```bash
cd log_threat_detector
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000> and log in with:

- Username: `admin`
- Password: `admin123`

Change `SECRET_KEY` and the default administrator password before production use.

## Project Structure

```text
log_threat_detector/
├── app.py
├── config.py
├── models.py
├── threat_engine.py
├── nlp_engine.py
├── regex_patterns.py
├── requirements.txt
├── sample_logs/
├── static/
├── templates/
├── uploads/
└── utils/
```

## Extension Points

The processing pipeline is split into parser, regex, NLP, and persistence modules so future SIEM exports, syslog listeners, real-time queues, REST APIs, Docker packaging, and ML classifiers can be added without replacing the Flask UI.
