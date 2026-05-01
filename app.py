from flask import Flask, render_template, request, jsonify, session, send_from_directory
import re
import os
import ssl
import socket
import hashlib
import requests
import ipaddress
from datetime import datetime
from urllib.parse import urlparse
from io import BytesIO
from PIL import Image, ExifTags
from pypdf import PdfReader

app = Flask(__name__)
app.secret_key = "change-this-secret-key-for-production"
app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024
app.config["CLEANED_FOLDER"] = "cleaned_files"

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS - protects against protocol downgrade attacks",
    "Content-Security-Policy": "CSP - helps reduce XSS attacks",
    "X-Frame-Options": "Clickjacking protection",
    "X-Content-Type-Options": "MIME sniffing protection",
    "Referrer-Policy": "Controls referrer data leakage",
    "Permissions-Policy": "Limits browser feature permissions"
}

PHISHING_KEYWORDS = [
    "urgent", "verify", "verify your account", "account suspended", "suspended",
    "password expired", "login immediately", "click here", "limited time",
    "winner", "prize", "gift card", "bank", "payment failed", "tax", "lottery",
    "confirm your account", "security alert", "update your information",
    "عاجل", "تحقق", "حسابك", "كلمة المرور", "اضغط هنا", "جائزة", "تم تعليق"
]

COMMON_PASSWORDS = [
    "123456", "123456789", "password", "admin", "qwerty", "111111",
    "123123", "abc123", "password123", "admin123"
]

ALLOWED_METADATA_EXTENSIONS = {"pdf", "jpg", "jpeg", "png", "webp", "tiff", "bmp"}
IMAGE_EXTENSIONS = {"jpg", "jpeg", "png", "webp", "tiff", "bmp"}

def add_history(tool_name, summary):
    item = {
        "tool": tool_name,
        "summary": summary,
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    history = session.get("history", [])
    history.insert(0, item)
    session["history"] = history[:25]

def normalize_url(url):
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url

def safe_hostname(hostname):
    if not hostname:
        return False, "Invalid hostname."

    if hostname in ["localhost", "127.0.0.1", "::1"]:
        return False, "Localhost is blocked."

    try:
        ip = ipaddress.ip_address(hostname)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False, "Private/local IP is blocked."
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False, "Domain resolves to private/local IP and is blocked."
    except Exception:
        return False, "Could not resolve domain."

    return True, ""

def get_file_extension(filename):
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""

def generate_hashes(content):
    return {
        "md5": hashlib.md5(content).hexdigest(),
        "sha1": hashlib.sha1(content).hexdigest(),
        "sha256": hashlib.sha256(content).hexdigest()
    }

def password_analysis(password):
    score = 0
    feedback = []

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
        feedback.append("Use 12+ characters for stronger protection.")
    else:
        feedback.append("Password is too short. Use at least 8 characters.")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add uppercase letters.")

    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add lowercase letters.")

    if re.search(r"\d", password):
        score += 1
    else:
        feedback.append("Add numbers.")

    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    else:
        feedback.append("Add symbols.")

    lowered = password.lower()
    if lowered in COMMON_PASSWORDS or any(common in lowered for common in COMMON_PASSWORDS):
        score -= 2
        feedback.append("Avoid common passwords or predictable patterns.")

    if re.search(r"(.)\1{2,}", password):
        score -= 1
        feedback.append("Avoid repeated characters such as aaa or 111.")

    score = max(0, min(score, 6))

    if score >= 5:
        strength = "Strong"
        color = "success"
        crack_time = "Very hard to guess if unique"
    elif score >= 3:
        strength = "Medium"
        color = "warning"
        crack_time = "Could be improved"
    else:
        strength = "Weak"
        color = "danger"
        crack_time = "Easy to guess"

    return {
        "score": score,
        "max_score": 6,
        "percentage": round((score / 6) * 100),
        "strength": strength,
        "color": color,
        "estimated_crack_resistance": crack_time,
        "feedback": feedback or ["Good password structure."]
    }

def analyze_pdf(content):
    result = {
        "file_type": "PDF Document",
        "pages": None,
        "metadata": {},
        "warnings": [],
        "cleanable": False
    }

    try:
        reader = PdfReader(BytesIO(content))
        result["pages"] = len(reader.pages)

        if reader.metadata:
            for key, value in reader.metadata.items():
                clean_key = str(key).replace("/", "")
                result["metadata"][clean_key] = str(value)

        if not result["metadata"]:
            result["metadata"] = {"message": "No PDF metadata found."}

        for sensitive_key in ["Author", "Creator", "Producer", "CreationDate", "ModDate"]:
            if sensitive_key in result["metadata"]:
                result["warnings"].append(f"PDF contains {sensitive_key} metadata.")

    except Exception as e:
        result["warnings"].append(f"Could not read PDF metadata: {str(e)}")

    return result

def analyze_image(content):
    result = {
        "file_type": "Image",
        "width": None,
        "height": None,
        "format": None,
        "mode": None,
        "metadata": {},
        "warnings": [],
        "cleanable": True
    }

    try:
        image = Image.open(BytesIO(content))
        result["width"] = image.width
        result["height"] = image.height
        result["format"] = image.format
        result["mode"] = image.mode

        metadata = {}

        for key, value in image.info.items():
            if isinstance(value, bytes):
                metadata[key] = f"<binary data: {len(value)} bytes>"
            else:
                metadata[key] = str(value)

        exif_data = image.getexif()
        if exif_data:
            for tag_id, value in exif_data.items():
                tag_name = ExifTags.TAGS.get(tag_id, tag_id)
                metadata[str(tag_name)] = str(value)

        result["metadata"] = metadata or {"message": "No image metadata/EXIF found."}

        sensitive_fields = {
            "GPSInfo": "Image may contain GPS/location data.",
            "DateTimeOriginal": "Image contains original capture date.",
            "Make": "Image contains camera manufacturer.",
            "Model": "Image contains camera model.",
            "Software": "Image contains editing/software information."
        }

        for field, warning in sensitive_fields.items():
            if field in metadata:
                result["warnings"].append(warning)

    except Exception as e:
        result["warnings"].append(f"Could not read image metadata: {str(e)}")

    return result

def virustotal_hash_lookup(sha256_hash):
    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {
            "enabled": False,
            "message": "VirusTotal API key is not configured. Set VIRUSTOTAL_API_KEY environment variable."
        }

    url = f"https://www.virustotal.com/api/v3/files/{sha256_hash}"
    headers = {"x-apikey": api_key}

    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 404:
            return {"enabled": True, "found": False, "message": "Hash not found in VirusTotal."}
        if response.status_code != 200:
            return {"enabled": True, "error": f"VirusTotal error: HTTP {response.status_code}"}

        data = response.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        if malicious > 0:
            verdict = "Malicious"
            color = "danger"
        elif suspicious > 0:
            verdict = "Suspicious"
            color = "warning"
        else:
            verdict = "Clean or no detections"
            color = "success"

        return {
            "enabled": True,
            "found": True,
            "verdict": verdict,
            "color": color,
            "stats": stats
        }

    except Exception as e:
        return {"enabled": True, "error": str(e)}

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/password", methods=["POST"])
def password_api():
    data = request.get_json()
    password = data.get("password", "")
    result = password_analysis(password)
    add_history("Password Analyzer", f"Strength: {result['strength']} ({result['score']}/6)")
    return jsonify(result)

@app.route("/api/email-check", methods=["POST"])
def email_check_api():
    data = request.get_json()
    email_text = data.get("email", "")
    lowered = email_text.lower()

    score = 0
    findings = []

    for keyword in PHISHING_KEYWORDS:
        if keyword.lower() in lowered:
            score += 1
            findings.append(f"Suspicious keyword detected: {keyword}")

    links = re.findall(r"https?://[^\s<>'\"]+|www\.[^\s<>'\"]+", email_text)
    suspicious_links = []

    for link in links:
        if "@" in link:
            suspicious_links.append(f"{link} contains @ symbol")
        if link.startswith("http://"):
            suspicious_links.append(f"{link} uses insecure HTTP")
        if len(link) > 80:
            suspicious_links.append(f"{link} is unusually long")
        if link.count("-") >= 3:
            suspicious_links.append(f"{link} contains many hyphens")

    if suspicious_links:
        score += 2
        findings.extend(suspicious_links)

    if re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", email_text):
        score += 2
        findings.append("IP address detected instead of a normal domain.")

    if score >= 5:
        risk = "High"
        color = "danger"
    elif score >= 2:
        risk = "Medium"
        color = "warning"
    else:
        risk = "Low"
        color = "success"

    result = {
        "risk": risk,
        "color": color,
        "score": score,
        "links_found": links,
        "findings": findings or ["No obvious phishing indicators found."]
    }
    add_history("Email Phishing Detector", f"Risk: {risk}, Links: {len(links)}")
    return jsonify(result)

@app.route("/api/analyze-file", methods=["POST"])
def analyze_file_api():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400

    uploaded_file = request.files["file"]
    filename = uploaded_file.filename
    extension = get_file_extension(filename)
    content = uploaded_file.read()

    if not content:
        return jsonify({"error": "Empty file uploaded."}), 400

    hashes = generate_hashes(content)

    result = {
        "filename": filename,
        "extension": extension,
        "size_bytes": len(content),
        "hashes": hashes,
        "analysis": {},
        "general_warnings": [],
        "virustotal": virustotal_hash_lookup(hashes["sha256"])
    }

    if extension not in ALLOWED_METADATA_EXTENSIONS:
        result["general_warnings"].append("Unsupported metadata extraction type. Hashes and VirusTotal lookup were generated only.")
        add_history("File Analyzer", f"{filename} - unsupported metadata type")
        return jsonify(result)

    if extension == "pdf":
        result["analysis"] = analyze_pdf(content)
    else:
        result["analysis"] = analyze_image(content)

    vt_verdict = result["virustotal"].get("verdict") or result["virustotal"].get("message") or "VT unavailable"
    add_history("File Analyzer", f"{filename} - {vt_verdict}")
    return jsonify(result)

@app.route("/api/clean-metadata", methods=["POST"])
def clean_metadata_api():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400

    uploaded_file = request.files["file"]
    filename = uploaded_file.filename
    extension = get_file_extension(filename)
    content = uploaded_file.read()

    if extension not in IMAGE_EXTENSIONS:
        return jsonify({"error": "Metadata cleaner currently supports images only."}), 400

    try:
        image = Image.open(BytesIO(content))
        clean_image = Image.new(image.mode, image.size)
        clean_image.putdata(list(image.getdata()))

        safe_name = f"cleaned_{datetime.now().strftime('%Y%m%d%H%M%S')}_{os.path.basename(filename)}"
        if extension in ["jpg", "jpeg"]:
            save_format = "JPEG"
            if clean_image.mode in ("RGBA", "P"):
                clean_image = clean_image.convert("RGB")
        elif extension == "png":
            save_format = "PNG"
        elif extension == "webp":
            save_format = "WEBP"
        elif extension == "bmp":
            save_format = "BMP"
        else:
            save_format = image.format or "PNG"

        os.makedirs(app.config["CLEANED_FOLDER"], exist_ok=True)
        save_path = os.path.join(app.config["CLEANED_FOLDER"], safe_name)
        clean_image.save(save_path, format=save_format)

        add_history("Metadata Cleaner", f"Cleaned metadata from {filename}")
        return jsonify({
            "message": "Metadata cleaned successfully.",
            "download_url": f"/download-cleaned/{safe_name}",
            "filename": safe_name
        })

    except Exception as e:
        return jsonify({"error": f"Could not clean metadata: {str(e)}"}), 400

@app.route("/download-cleaned/<path:filename>")
def download_cleaned(filename):
    return send_from_directory(app.config["CLEANED_FOLDER"], filename, as_attachment=True)

@app.route("/api/site-scan", methods=["POST"])
def site_scan_api():
    data = request.get_json()
    raw_url = data.get("url", "")
    url = normalize_url(raw_url)

    parsed = urlparse(url)
    if parsed.scheme not in ["http", "https"]:
        return jsonify({"error": "Only HTTP/HTTPS URLs are allowed."}), 400

    ok, reason = safe_hostname(parsed.hostname)
    if not ok:
        return jsonify({"error": reason}), 400

    result = {
        "url": url,
        "https": parsed.scheme == "https",
        "security_headers": {},
        "missing_headers": [],
        "url_warnings": []
    }

    if len(url) > 90:
        result["url_warnings"].append("URL is unusually long.")
    if "@" in url:
        result["url_warnings"].append("URL contains @ symbol.")
    if parsed.hostname and parsed.hostname.count(".") >= 4:
        result["url_warnings"].append("Domain has many subdomains.")

    try:
        response = requests.get(url, timeout=7, allow_redirects=True)
        headers = response.headers

        result["status_code"] = response.status_code
        result["final_url"] = response.url
        result["https"] = response.url.startswith("https://")

        present_count = 0
        for header, description in SECURITY_HEADERS.items():
            present = header in headers
            if present:
                present_count += 1
            else:
                result["missing_headers"].append(header)

            result["security_headers"][header] = {
                "description": description,
                "present": present,
                "value": headers.get(header)
            }

        header_score = round((present_count / len(SECURITY_HEADERS)) * 100)
        https_bonus = 10 if result["https"] else 0
        warning_penalty = min(len(result["url_warnings"]) * 10, 30)
        final_score = max(0, min(100, round((header_score * 0.9) + https_bonus - warning_penalty)))

        if final_score >= 75:
            level = "Good"
            color = "success"
        elif final_score >= 45:
            level = "Medium"
            color = "warning"
        else:
            level = "Weak"
            color = "danger"

        result["security_score"] = final_score
        result["level"] = level
        result["color"] = color

        add_history("Website Scanner", f"{parsed.hostname} - Score {final_score}%")

    except requests.RequestException as e:
        return jsonify({"error": f"Could not scan site: {str(e)}"}), 400

    return jsonify(result)

@app.route("/api/hash-lookup", methods=["POST"])
def hash_lookup_api():
    data = request.get_json()
    sha256_hash = data.get("sha256", "").strip().lower()

    if not re.fullmatch(r"[a-fA-F0-9]{64}", sha256_hash):
        return jsonify({"error": "Please enter a valid SHA256 hash."}), 400

    result = virustotal_hash_lookup(sha256_hash)
    add_history("Hash Lookup", f"SHA256 lookup: {sha256_hash[:12]}...")
    return jsonify(result)

@app.route("/api/ip-domain-reputation", methods=["POST"])
def ip_domain_reputation_api():
    data = request.get_json()
    target = data.get("target", "").strip()

    if not target:
        return jsonify({"error": "Enter IP or domain."}), 400

    parsed = urlparse(normalize_url(target))
    host = parsed.hostname or target

    ok, reason = safe_hostname(host)
    if not ok:
        return jsonify({"error": reason}), 400

    try:
        api_url = f"http://ip-api.com/json/{host}?fields=status,message,query,country,regionName,city,isp,org,as,lat,lon,reverse,hosting,proxy,mobile"
        response = requests.get(api_url, timeout=8)
        data = response.json()

        if data.get("status") != "success":
            return jsonify({"error": data.get("message", "Could not check reputation.")}), 400

        warnings = []
        if data.get("proxy"):
            warnings.append("Target is marked as proxy.")
        if data.get("hosting"):
            warnings.append("Target is marked as hosting/datacenter.")
        if data.get("mobile"):
            warnings.append("Target is marked as mobile network.")

        result = {
            "target": host,
            "ip": data.get("query"),
            "country": data.get("country"),
            "region": data.get("regionName"),
            "city": data.get("city"),
            "isp": data.get("isp"),
            "organization": data.get("org"),
            "asn": data.get("as"),
            "reverse_dns": data.get("reverse"),
            "latitude": data.get("lat"),
            "longitude": data.get("lon"),
            "proxy": data.get("proxy"),
            "hosting": data.get("hosting"),
            "mobile": data.get("mobile"),
            "warnings": warnings or ["No obvious reputation warning from ip-api."]
        }

        add_history("IP/Domain Reputation", f"{host} - {data.get('country')}")
        return jsonify(result)

    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/api/url-expander", methods=["POST"])
def url_expander_api():
    data = request.get_json()
    raw_url = data.get("url", "")
    url = normalize_url(raw_url)

    parsed = urlparse(url)
    ok, reason = safe_hostname(parsed.hostname)
    if not ok:
        return jsonify({"error": reason}), 400

    warnings = []
    try:
        response = requests.head(url, timeout=8, allow_redirects=True)
        if response.status_code >= 400 or len(response.history) == 0:
            response = requests.get(url, timeout=8, allow_redirects=True, stream=True)

        chain = []
        for item in response.history:
            chain.append({
                "status_code": item.status_code,
                "url": item.url
            })

        final_url = response.url
        final_host = urlparse(final_url).hostname

        if parsed.hostname != final_host:
            warnings.append("Final domain is different from the original domain.")
        if final_url.startswith("http://"):
            warnings.append("Final URL uses insecure HTTP.")
        if len(chain) >= 3:
            warnings.append("Many redirects detected.")

        result = {
            "original_url": url,
            "final_url": final_url,
            "redirect_count": len(chain),
            "redirect_chain": chain,
            "warnings": warnings or ["No obvious redirect warning found."]
        }

        add_history("URL Expander", f"{parsed.hostname} redirects: {len(chain)}")
        return jsonify(result)

    except Exception as e:
        return jsonify({"error": f"Could not expand URL: {str(e)}"}), 400

@app.route("/api/ssl-inspector", methods=["POST"])
def ssl_inspector_api():
    data = request.get_json()
    raw = data.get("domain", "").strip()
    parsed = urlparse(normalize_url(raw))
    host = parsed.hostname

    ok, reason = safe_hostname(host)
    if not ok:
        return jsonify({"error": reason}), 400

    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()

        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        not_before = cert.get("notBefore")
        not_after = cert.get("notAfter")

        expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        days_left = (expiry_dt - datetime.utcnow()).days

        if days_left > 30:
            color = "success"
            status = "Valid"
        elif days_left >= 0:
            color = "warning"
            status = "Expiring Soon"
        else:
            color = "danger"
            status = "Expired"

        result = {
            "domain": host,
            "status": status,
            "color": color,
            "subject_common_name": subject.get("commonName"),
            "issuer_common_name": issuer.get("commonName"),
            "not_before": not_before,
            "not_after": not_after,
            "days_left": days_left,
            "serial_number": cert.get("serialNumber"),
            "version": cert.get("version")
        }

        add_history("SSL Inspector", f"{host} - {status}, {days_left} days left")
        return jsonify(result)

    except Exception as e:
        return jsonify({"error": f"Could not inspect SSL certificate: {str(e)}"}), 400

@app.route("/api/history")
def history_api():
    return jsonify(session.get("history", []))

@app.route("/api/history/clear", methods=["POST"])
def clear_history_api():
    session["history"] = []
    return jsonify({"message": "History cleared."})

if __name__ == "__main__":
    app.run(debug=True)
