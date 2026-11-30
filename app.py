"""
app.py - Flask server for QRShield.
Run with:  python app.py
"""
import base64
import os
import sqlite3
from datetime import datetime

import requests
from flask import Flask, jsonify, render_template, request

from analyzer import analyze_url, get_status

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "history.db")

# OPTIONAL: VirusTotal. Leave empty to use local analysis only.
# The key stays on the server and is never sent to the browser.
VT_API_KEY = os.environ.get("VT_API_KEY", "")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        """CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            status TEXT NOT NULL,
            level TEXT NOT NULL,
            score INTEGER NOT NULL,
            source TEXT NOT NULL,
            scanned_at TEXT NOT NULL
        )"""
    )
    conn.commit()
    conn.close()


def virustotal_check(url):
    """Optional extra check. Returns None if no key or on any error."""
    if not VT_API_KEY:
        return None
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        r = requests.get(
            "https://www.virustotal.com/api/v3/urls/" + url_id,
            headers={"x-apikey": VT_API_KEY},
            timeout=10,
        )
        if r.status_code != 200:
            return None
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0)}
    except Exception:
        return None


# ---------- Pages ----------
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan")
def scan():
    return render_template("scan.html")


@app.route("/history")
def history():
    return render_template("history.html")


# ---------- API ----------
@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json(silent=True) or {}
    raw = data.get("url", "")
    source = data.get("source", "manual")
    if source not in ("camera", "upload", "manual"):
        source = "manual"

    result = analyze_url(raw)
    if result is None:
        return jsonify({"error": "This QR code does not contain a valid web link, so it cannot be analyzed."}), 400

    vt = virustotal_check(result["url"])
    if vt:
        if vt["malicious"] > 0:
            result["score"] = min(100, result["score"] + 50)
            result["reasons"].append({"type": "danger", "text": "VirusTotal: %d security vendors flagged this URL as malicious." % vt["malicious"]})
        elif vt["suspicious"] > 0:
            result["score"] = min(100, result["score"] + 20)
            result["reasons"].append({"type": "warn", "text": "VirusTotal: %d vendors flagged this URL as suspicious." % vt["suspicious"]})
        else:
            result["reasons"].append({"type": "ok", "text": "VirusTotal: no vendors flagged this URL."})
        result["level"], result["status"] = get_status(result["score"])

    conn = get_db()
    conn.execute(
        "INSERT INTO scans (url, status, level, score, source, scanned_at) VALUES (?,?,?,?,?,?)",
        (result["url"], result["status"], result["level"], result["score"], source,
         datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    conn.commit()
    conn.close()
    return jsonify(result)


@app.route("/api/history", methods=["GET"])
def api_history():
    conn = get_db()
    rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 200").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/history/clear", methods=["POST"])
def api_clear_history():
    conn = get_db()
    conn.execute("DELETE FROM scans")
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


if __name__ == "__main__":
    init_db()
    app.run(debug=True)