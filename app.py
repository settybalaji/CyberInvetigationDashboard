from flask import Flask, render_template, request, redirect, url_for, flash, make_response
from datetime import datetime
from urllib.parse import urlparse
import ipaddress, sqlite3, csv, io, os

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "local-dev-key-change-me")
DB = os.path.join(os.path.dirname(__file__), "investigations.db")
DEMO_IPS = {"198.51.100.23", "203.0.113.77"}
DEMO_DOMAINS = {"phishing-example.invalid", "malware-example.invalid"}
DEMO_PATHS = ("/verify-account", "/password-reset-now", "/free-gift")

def connect():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def init_db():
    with connect() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS investigations (
        id INTEGER PRIMARY KEY, indicator TEXT, kind TEXT, risk TEXT,
        score INTEGER, summary TEXT, created_at TEXT)""")

def analyze(value, kind):
    value = value.strip()
    if not value:
        return dict(risk="Invalid", score=0, summary="Enter an indicator.", findings=[])
    score, findings = 0, []
    if kind == "IP address":
        try: ip = ipaddress.ip_address(value)
        except ValueError:
            return dict(risk="Invalid", score=0, summary="Invalid IPv4 or IPv6 address.", findings=["Input validation failed."])
        if not ip.is_global:
            score += 20; findings.append("Address is not globally routable.")
        else: findings.append("Valid globally routable IP address format.")
        if value in DEMO_IPS:
            score += 80; findings.append("Matches a demonstration-only test indicator.")
        else: findings.append("No match in the small built-in demonstration list.")
    elif kind in ("URL", "Domain"):
        candidate = value if "://" in value else ("https://" + value if kind == "Domain" else value)
        p = urlparse(candidate); host = (p.hostname or "").lower().rstrip(".")
        if not host or "." not in host:
            return dict(risk="Invalid", score=0, summary="Enter a valid URL or domain.", findings=["Input validation failed."])
        if kind == "URL":
            if p.scheme != "https": score += 20; findings.append("URL does not use HTTPS.")
            else: findings.append("URL uses HTTPS.")
            if "@" in p.netloc: score += 25; findings.append("URL authority contains an @ symbol.")
            if p.port not in (None, 80, 443): score += 10; findings.append("URL uses a non-standard port.")
            if any(x in p.path.lower() for x in DEMO_PATHS):
                score += 35; findings.append("Path matches a demonstration suspicious-pattern rule.")
        if host in DEMO_DOMAINS:
            score += 80; findings.append("Domain matches a demonstration-only test indicator.")
        else: findings.append("No match in the small built-in demonstration domain list.")
        findings.append("Text-only analysis: the app does not visit the URL or contact the domain.")
    else:
        return dict(risk="Invalid", score=0, summary="Unsupported indicator type.", findings=[])
    score = min(score, 100)
    risk = "High" if score >= 60 else "Medium" if score >= 25 else "Low"
    summary = {"High":"Multiple indicators found; review using trusted sources.",
               "Medium":"Some suspicious characteristics found; verify independently.",
               "Low":"Few indicators found by these basic checks; this does not prove safety."}[risk]
    return dict(risk=risk, score=score, summary=summary, findings=findings)

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        value = request.form.get("indicator", "").strip()
        kind = request.form.get("indicator_type", "URL")
        result = analyze(value, kind)
        if value and result["risk"] != "Invalid":
            with connect() as c:
                c.execute("INSERT INTO investigations(indicator,kind,risk,score,summary,created_at) VALUES(?,?,?,?,?,?)",
                    (value,kind,result["risk"],result["score"],result["summary"],datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    with connect() as c:
        total = c.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
        high = c.execute("SELECT COUNT(*) FROM investigations WHERE risk='High'").fetchone()[0]
        medium = c.execute("SELECT COUNT(*) FROM investigations WHERE risk='Medium'").fetchone()[0]
        low = c.execute("SELECT COUNT(*) FROM investigations WHERE risk='Low'").fetchone()[0]
        recent = c.execute("SELECT * FROM investigations ORDER BY id DESC LIMIT 8").fetchall()
    return render_template("index.html", result=result, total=total, high=high, medium=medium, low=low, recent=recent)

@app.route("/history")
def history():
    with connect() as c: rows = c.execute("SELECT * FROM investigations ORDER BY id DESC").fetchall()
    return render_template("history.html", rows=rows)

@app.route("/export")
def export():
    with connect() as c: rows = c.execute("SELECT indicator,kind,risk,score,summary,created_at FROM investigations ORDER BY id DESC").fetchall()
    out = io.StringIO(); w = csv.writer(out)
    w.writerow(["Indicator","Type","Risk","Score","Summary","Created at"])
    w.writerows([tuple(r) for r in rows])
    response = make_response(out.getvalue())
    response.headers["Content-Disposition"] = "attachment; filename=investigation-history.csv"
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    return response

@app.post("/clear-history")
def clear_history():
    with connect() as c: c.execute("DELETE FROM investigations")
    flash("Investigation history cleared.")
    return redirect(url_for("history"))

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
