from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "database.db"
UPLOAD_FOLDER = BASE_DIR / "uploads"
ALLOWED_EXTENSIONS = {"log", "txt", "csv","evtx"}
SECRET_KEY = "change-this-secret-key-in-production"
MAX_CONTENT_LENGTH = 100 * 1024 * 1024
