
import os
import re
import csv
import io
import sqlite3
import ipaddress

from datetime import datetime
from urllib.parse import urlparse, unquote
from zoneinfo import ZoneInfo

from flask import (
    Flask, render_template, request,
    jsonify, Response
)

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

DB_PATH = os.environ.get("DB_PATH", "cybershield.db")
INDIA_TZ = ZoneInfo("Asia/Kolkata")

SUSPICIOUS_WORDS = {
    "login", "verify", "account", "secure", "update",
    "password", "banking", "wallet", "confirm",
    "signin", "free", "bonus", "gift", "prize",
    "crypto", "payment", "recover", "suspended"
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd",
    "buff.ly", "ow.ly", "cutt.ly", "rb.gy"
}

SUSPICIOUS_TLDS = {
    ".zip", ".mov", ".click", ".top", ".work",
    ".country", ".gq", ".tk", ".ml", ".cf"
}


def current_time():
    return datetime.now(INDIA_TZ).strftime("%Y-%m-%d %H:%M:%S")


def connect_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def initialize_db():
    with connect_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                reasons TEXT NOT NULL,
                scanned_at TEXT NOT NULL
            )
        """)


initialize_db()


def add_reason(reasons, points, message):
    reasons.append({
        "points": points,
        "message": message
    })


def analyze_url(raw_url):
    url = raw_url.strip()

    if not url:
        raise ValueError("Please enter a URL")

    if len(url) > 2048:
        raise ValueError("URL is too long (maximum 2048 characters)")

    if any(ord(char) < 32 for char in url):
        raise ValueError("URL contains invalid characters")

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
    except ValueError:
        raise ValueError("Invalid URL format")

    if parsed.scheme not in ("http", "https") or not hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL")

    hostname = hostname.lower().rstrip(".")

    if not hostname or " " in hostname:
        raise ValueError("Invalid domain name")

    reasons = []
    score = 0

    # HTTPS check
    if parsed.scheme != "https":
        add_reason(reasons, 15, "Website does not use HTTPS")
        score += 15

    # URL length
    if len(url) > 100:
        add_reason(reasons, 10, "Unusually long URL")
        score += 10

    # IP address instead of domain
    try:
        ipaddress.ip_address(hostname)
        add_reason(reasons, 25, "URL uses an IP address instead of a domain")
        score += 25
    except ValueError:
        pass

    # @ symbol
    if "@" in url:
        add_reason(reasons, 20, "URL contains an @ symbol")
        score += 20

    # Punycode
    if "xn--" in hostname:
        add_reason(reasons, 20, "Domain contains punycode characters")
        score += 20

    # Multiple subdomains
    labels = hostname.split(".")
    if len(labels) >= 5:
        add_reason(reasons, 15, "Domain contains many subdomains")
        score += 15
    elif len(labels) == 4:
        add_reason(reasons, 7, "Domain contains several subdomains")
        score += 7

    # Suspicious words
    decoded_url = unquote(url).lower()
    found_words = sorted(
        word for word in SUSPICIOUS_WORDS
        if re.search(r"\b" + re.escape(word) + r"\b", decoded_url)
    )

    if found_words:
        add_reason(
            reasons,
            min(20, len(found_words) * 5),
            "Suspicious keywords found: " + ", ".join(found_words)
        )
        score += min(20, len(found_words) * 5)

    # URL shorteners
    if hostname in SHORTENERS:
        add_reason(reasons, 20, "URL uses a known shortening service")
        score += 20

    # Suspicious TLD
    if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
        add_reason(reasons, 15, "Domain uses a commonly abused TLD")
        score += 15

    # Excessive hyphens
    if hostname.count("-") >= 3:
        add_reason(reasons, 10, "Domain contains many hyphens")
        score += 10

    # Non-standard port
    try:
        port = parsed.port
        if port and port not in (80, 443):
            add_reason(reasons, 10, "URL uses a non-standard port")
            score += 10
    except ValueError:
        raise ValueError("Invalid port in URL")

    # Encoded characters
    if re.search(r"%[0-9a-fA-F]{2}", url):
        add_reason(reasons, 5, "URL contains encoded characters")
        score += 5

    score = min(score, 100)

    if score >= 70:
        level = "Critical"
        recommendation = "Avoid opening this URL. Verify it independently."
    elif score >= 45:
        level = "High"
        recommendation = "Be very careful. Do not enter personal information."
    elif score >= 20:
        level = "Medium"
        recommendation = "Check the website and domain carefully."
    else:
        level = "Low"
        recommendation = "Few suspicious indicators were detected."

    if not reasons:
        reasons.append({
            "points": 0,
            "message": "No suspicious indicators detected by these checks"
        })

    return {
        "url": url,
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
        "recommendation": recommendation,
        "scanned_at": current_time()
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")

    if not isinstance(url, str):
        return jsonify({"error": "URL must be text"}), 400

    try:
        result = analyze_url(url)

        with connect_db() as db:
            db.execute("""
                INSERT INTO scans
                (url, risk_score, risk_level, reasons, scanned_at)
                VALUES (?, ?, ?, ?, ?)
            """, (
                result["url"],
                result["risk_score"],
                result["risk_level"],
                " | ".join(
                    item["message"] for item in result["reasons"]
                ),
                result["scanned_at"]
            ))

        return jsonify(result)

    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@app.route("/api/history")
def api_history():
    with connect_db() as db:
        rows = db.execute("""
            SELECT id, url, risk_score, risk_level, scanned_at
            FROM scans
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

    return jsonify([dict(row) for row in rows])


@app.route("/api/export")
def export_csv():
    with connect_db() as db:
        rows = db.execute("""
            SELECT url, risk_score, risk_level, reasons, scanned_at
            FROM scans
            ORDER BY id DESC
        """).fetchall()

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "URL", "Risk Score", "Risk Level",
        "Reasons", "Scanned At (IST)"
    ])

    for row in rows:
        writer.writerow(tuple(row))

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
            "attachment; filename=cybershield-report.csv"
        }
    )


@app.route("/health")
def health():
    return jsonify({
        "status": "healthy",
        "project": "CyberShield AI",
        "timezone": "Asia/Kolkata",
        "current_time": current_time()
    })


@app.errorhandler(413)
def file_too_large(error):
    return jsonify({"error": "Request is too large"}), 413


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000))
  )
                          
