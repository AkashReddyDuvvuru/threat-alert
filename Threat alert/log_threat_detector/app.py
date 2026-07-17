from pathlib import Path

from flask import Flask, flash, redirect, render_template, request, send_file, url_for
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from utils.helpers import check_password_hash
try:
    from werkzeug.utils import secure_filename
except ImportError:
    import re
    def secure_filename(filename):
        return re.sub(r"[^A-Za-z0-9_.-]", "_", filename)

from config import ALLOWED_EXTENSIONS, MAX_CONTENT_LENGTH, SECRET_KEY, UPLOAD_FOLDER
from models import execute, init_db, query_all, query_one, utc_now
from threat_engine import process_file

app = Flask(__name__)
app.config.update(SECRET_KEY=SECRET_KEY, UPLOAD_FOLDER=UPLOAD_FOLDER, MAX_CONTENT_LENGTH=MAX_CONTENT_LENGTH)
UPLOAD_FOLDER.mkdir(exist_ok=True)
login_manager = LoginManager(app)
login_manager.login_view = "login"

class User(UserMixin):
    def __init__(self, row):
        self.id = str(row["id"])
        self.username = row["username"]
        self.role = row["role"]

@login_manager.user_loader
def load_user(user_id):
    row = query_one("SELECT * FROM users WHERE id=?", (user_id,))
    return User(row) if row else None

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

@app.before_request
def bootstrap():
    init_db()

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = query_one("SELECT * FROM users WHERE username=?", (request.form["username"],))
        if row and check_password_hash(row["password_hash"], request.form["password"]):
            login_user(User(row))
            return redirect(url_for("dashboard"))
        flash("Invalid username or password", "danger")
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

@app.route("/")
@login_required
def dashboard():
    stats = {
        "logs": query_one("SELECT COALESCE(SUM(total_lines), 0) AS n FROM uploaded_files")["n"],
        "threats": query_one("SELECT COUNT(*) AS n FROM alerts")["n"],
        "files": query_one("SELECT COUNT(*) AS n FROM uploaded_files")["n"],
        "risk": query_one("SELECT COALESCE(MAX(risk_score), 0) AS n FROM uploaded_files")["n"],
    }
    return render_template(
        "dashboard.html",
        stats=stats,
        severity=query_all("SELECT severity, COUNT(*) count FROM alerts GROUP BY severity"),
        categories=query_all("SELECT category, COUNT(*) count FROM alerts GROUP BY category"),
        ips=query_all("SELECT source_ip, COUNT(*) count FROM alerts WHERE source_ip IS NOT NULL GROUP BY source_ip ORDER BY count DESC LIMIT 10"),
        timeline=query_all("SELECT COALESCE(timestamp, 'unknown') timestamp, COUNT(*) count FROM alerts GROUP BY timestamp ORDER BY timestamp LIMIT 50"),
        alerts=query_all("SELECT * FROM alerts ORDER BY id DESC LIMIT 10"),
    )

@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        file = request.files.get("file")
        if not file or file.filename == "" or not allowed_file(file.filename):
            flash("Upload a .log, .txt, or .csv file.", "warning")
            return redirect(request.url)
        filename = secure_filename(file.filename)
        path = Path(app.config["UPLOAD_FOLDER"]) / filename
        file.save(path)
        file_id = execute("INSERT INTO uploaded_files(filename, upload_time) VALUES (?, ?)", (filename, utc_now()))
        result = process_file(path, file_id)
        flash(f"Processed {result['total_lines']} lines with risk score {result['risk_score']}.", "success")
        return redirect(url_for("alerts"))
    return render_template("upload.html", files=query_all("SELECT * FROM uploaded_files ORDER BY id DESC"))

@app.route("/alerts")
@login_required
def alerts():
    filters, params = [], []
    for field, column in (("severity", "severity"), ("threat_type", "threat_type"), ("source_ip", "source_ip")):
        value = request.args.get(field)
        if value:
            filters.append(f"{column} LIKE ?")
            params.append(f"%{value}%")
    search = request.args.get("q")
    if search:
        filters.append("log_line LIKE ?")
        params.append(f"%{search}%")
    where = "WHERE " + " AND ".join(filters) if filters else ""
    return render_template("alerts.html", alerts=query_all(f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT 500", params))

@app.route("/keywords", methods=["GET", "POST"])
@login_required
def keywords():
    if request.method == "POST":
        execute("INSERT INTO threat_keywords(keyword, severity, category) VALUES (?, ?, ?)", (request.form["keyword"].lower(), request.form["severity"], request.form["category"]))
        return redirect(url_for("keywords"))
    return render_template("keywords.html", keywords=query_all("SELECT * FROM threat_keywords ORDER BY keyword"))

@app.route("/keywords/<int:keyword_id>/delete", methods=["POST"])
@login_required
def delete_keyword(keyword_id):
    execute("DELETE FROM threat_keywords WHERE id=?", (keyword_id,))
    return redirect(url_for("keywords"))

@app.route("/keywords/<int:keyword_id>/edit", methods=["POST"])
@login_required
def edit_keyword(keyword_id):
    execute("UPDATE threat_keywords SET keyword=?, severity=?, category=? WHERE id=?", (request.form["keyword"].lower(), request.form["severity"], request.form["category"], keyword_id))
    return redirect(url_for("keywords"))

@app.route("/alerts/export.csv")
@login_required
def export_alerts():
    import csv, io
    rows = query_all("SELECT timestamp, threat_type, severity, matched_pattern, source_ip, category, log_line FROM alerts ORDER BY id DESC")
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["timestamp", "threat_type", "severity", "matched_pattern", "source_ip", "category", "log_line"])
    writer.writerows([tuple(row) for row in rows])
    path = UPLOAD_FOLDER / "alerts_export.csv"
    path.write_text(output.getvalue(), encoding="utf-8")
    return send_file(path, as_attachment=True, download_name="alerts_export.csv")

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
