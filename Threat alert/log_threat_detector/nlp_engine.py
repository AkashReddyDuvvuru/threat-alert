import re
from functools import lru_cache

try:
    import nltk
    from nltk.corpus import stopwords
    from nltk.stem import WordNetLemmatizer
except ImportError:  # app still works with lightweight fallback
    nltk = None
    stopwords = None
    WordNetLemmatizer = None

CATEGORY_RULES = {
    "Authentication Threat": {"login", "auth", "password", "unauthorized", "denied", "credential"},
    "Web Attack": {"select", "script", "xss", "sql", "injection", "http", "url", "drop"},
    "Malware Activity": {"malware", "ransomware", "mimikatz", "backdoor", "trojan"},
    "Reconnaissance": {"scan", "port", "nmap", "probe", "recon"},
    "Suspicious Command Execution": {"powershell", "cmd", "bash", "wget", "curl", "shell", "command"},
}

@lru_cache(maxsize=1)
def _nlp_tools():
    if not nltk:
        return set(), None
    for pkg in ("stopwords", "wordnet"):
        try:
            nltk.data.find(f"corpora/{pkg}")
        except LookupError:
            try:
                nltk.download(pkg, quiet=True)
            except Exception:
                pass
    try:
        return set(stopwords.words("english")), WordNetLemmatizer()
    except Exception:
        return set(), None

def preprocess(text: str) -> list[str]:
    stops, lemmatizer = _nlp_tools()
    tokens = re.findall(r"[a-zA-Z0-9_.-]+", text.lower())
    filtered = [t for t in tokens if t not in stops and len(t) > 1]
    return [lemmatizer.lemmatize(t) if lemmatizer else t for t in filtered]

def classify(text: str) -> str:
    tokens = set(preprocess(text))
    best_category, best_score = "Normal Activity", 0
    for category, terms in CATEGORY_RULES.items():
        score = len(tokens & terms)
        if score > best_score:
            best_category, best_score = category, score
    return best_category
