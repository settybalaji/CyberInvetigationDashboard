# Cybersecurity Investigation Dashboard

A beginner-friendly Flask dashboard for reviewing IP addresses, URLs and domains.

## Features
- Basic IP address validation and public/private classification
- Basic URL and domain text checks
- Explainable Low / Medium / High heuristic score
- SQLite investigation history
- CSV export

## Run on macOS
```bash
cd ~/Downloads/Cybersecurity_Investigation_Dashboard
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 app.py
```
Open http://127.0.0.1:5000 and keep Terminal running. Stop with Ctrl+C.

## Example inputs
- IP: `8.8.8.8`
- IP: `192.168.1.10`
- Domain: `example.com`
- URL: `http://example.com/verify-account`

## Important
This is an educational starter project, not a production threat-intelligence platform. Its indicators are demonstration-only test values. It does not query live feeds, visit URLs, scan hosts, or prove an indicator safe. Use only with systems/data you are authorized to assess.
# CyberInvetigationDashboard
