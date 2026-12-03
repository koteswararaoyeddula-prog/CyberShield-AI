CyberShield AI

CyberShield AI is an educational cybersecurity project that analyzes URLs for potentially suspicious indicators.

Live Demo

Website: https://cybershield-ai-f2a7.onrender.com

Health Check: https://cybershield-ai-f2a7.onrender.com/health

Features

- URL risk scoring (0–100)
- Phishing-related indicator checks
- Risk categories
- Scan history using SQLite
- CSV report export
- India Standard Time timestamps
- Responsive web interface
- Flask API and health endpoint

Technology

- Python
- Flask
- SQLite
- HTML
- CSS
- JavaScript

Run locally

Install dependencies:

pip install -r requirements.txt

Start the application:

python app.py

Open:

http://127.0.0.1:5000

Render deployment

Build command:

pip install -r requirements.txt

Start command:

gunicorn app:app

Health endpoint

"/health"

API endpoints

- POST "/api/analyze"
- GET "/api/history"
- GET "/api/export"
- GET "/health"

Important limitations

This is an educational URL risk assessment prototype.

It uses transparent heuristic checks, not a trained malware detection model or a live threat intelligence feed.

It does not visit submitted URLs. A low risk score does not guarantee that a URL is safe.

Do not use it as the only protection for real systems.
