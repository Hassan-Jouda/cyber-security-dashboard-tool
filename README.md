# Cyber Security Dashboard Pro

A defensive and educational graduation project for Information Security Diploma students.

## Tools Included

1. Website Security Scanner
2. Password Strength Analyzer
3. Email Phishing Detector
4. File Hash, Metadata & VirusTotal Analyzer
5. Metadata Cleaner for Images
6. Hash Lookup using VirusTotal
7. IP/Domain Reputation Checker
8. URL Expander & Safety Checker
9. SSL/TLS Certificate Inspector
10. Session History

## Installation

```bash
pip install -r requirements.txt
```

## Run

```bash
python app.py
```

Open:

```text
http://127.0.0.1:5000
```

## Optional: Enable VirusTotal

Create a free VirusTotal API key, then set it as an environment variable.

### Windows PowerShell

```powershell
$env:VIRUSTOTAL_API_KEY="YOUR_API_KEY"
python app.py
```

### Linux/macOS

```bash
export VIRUSTOTAL_API_KEY="YOUR_API_KEY"
python app.py
```

If the API key is not set, the system will still work, but VirusTotal lookup will show a friendly message.

## Safety Note

This project is defensive and educational only.  
It does not exploit websites, steal passwords, send phishing messages, or perform unauthorized attacks.
