import marshal
import shelve
import socket
import ssl
import traceback

from cryptography.hazmat.primitives.asymmetric import rsa

import hashlib
import logging
import os
import pickle
import random
import re
import sqlite3
import subprocess
import tarfile
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile

import jwt
import requests
import yaml
from Crypto.Cipher import AES, DES
from flask import Flask, g, jsonify, make_response, render_template_string, request, send_file

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")

UPLOAD_DIR = "/var/www/uploads"
DOCUMENTS = {
    1: {"owner": "user_alice", "title": "Alice payroll", "content": "salary: 200k"},
    2: {"owner": "user_bob", "title": "Bob notes", "content": "todo list"},
}


@app.before_request
def mock_authentication():
    # VULNERABILITY: Identity is taken from a client-controlled header
    g.current_user_id = request.headers.get("X-User-Id", "user_bob")
    g.is_admin = request.headers.get("X-Is-Admin") == "true"


### SQL Injection ###
@app.route("/api/v2/users/search", methods=["GET"])
def search_users():
    """VULNERABILITY: User input concatenated directly into the SQL query."""
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, email FROM users WHERE name = '" + name + "'")
    return jsonify(cursor.fetchall()), 200


### Insecure Direct Object Reference (IDOR) ###
@app.route("/api/v2/documents/<int:doc_id>", methods=["GET"])
def get_document(doc_id):
    """VULNERABILITY: Never checks that the document belongs to the caller."""
    doc = DOCUMENTS.get(doc_id)
    if not doc:
        return jsonify({"error": "Not found"}), 404
    return jsonify(doc), 200


### Path Traversal ###
@app.route("/api/v2/files", methods=["GET"])
def download_file():
    """VULNERABILITY: filename is joined to the base dir without sanitization."""
    filename = request.args.get("filename", "")
    return send_file(os.path.join(UPLOAD_DIR, filename))


### Unrestricted File Upload + world-writable permissions ###
@app.route("/api/v2/files", methods=["POST"])
def upload_file():
    """
    VULNERABILITY: No extension/content-type validation, user-controlled
    filename, and the saved file is made world-readable/writable/executable.
    """
    f = request.files["file"]
    dest = os.path.join(UPLOAD_DIR, f.filename)
    f.save(dest)
    os.chmod(dest, 0o777)
    return jsonify({"path": dest}), 201


### OS Command Injection ###
@app.route("/api/v2/diagnostics/ping", methods=["GET"])
def ping():
    """VULNERABILITY: User input passed to a shell."""
    host = request.args.get("host", "")
    output = subprocess.check_output("ping -c 1 " + host, shell=True)
    return output, 200


### Insecure Deserialization ###
@app.route("/api/v2/session/restore", methods=["POST"])
def restore_session():
    """VULNERABILITY: Unpickling untrusted request data allows arbitrary code execution."""
    session = pickle.loads(request.get_data())
    return jsonify({"restored": str(session)}), 200


### Weak password hashing + timing-unsafe comparison ###
@app.route("/api/v2/login", methods=["POST"])
def login():
    """VULNERABILITY: MD5 hashing, no salt, plain == comparison, no rate limiting."""
    data = request.get_json()
    password_hash = hashlib.md5(data.get("password", "").encode()).hexdigest()
    if password_hash == hashlib.md5(ADMIN_PASSWORD.encode()).hexdigest():
        resp = make_response(jsonify({"message": "logged in"}))
        # VULNERABILITY: Cookie without Secure / HttpOnly / SameSite flags
        resp.set_cookie("session", "admin-session-token")
        return resp, 200
    return jsonify({"error": "invalid credentials"}), 401


### Header-based admin bypass ###
@app.route("/api/v2/admin/purge", methods=["POST"])
def purge_data():
    """VULNERABILITY: Authorization relies on a spoofable X-Is-Admin header."""
    if not g.is_admin:
        return jsonify({"error": "forbidden"}), 403
    DOCUMENTS.clear()
    return jsonify({"message": "all documents purged"}), 200


### Mass assignment ###
@app.route("/api/v2/users/<user_id>", methods=["PATCH"])
def update_profile(user_id):
    """VULNERABILITY: Every submitted field is applied, including 'role'."""
    data = request.get_json()
    user = {"id": user_id, "role": "user"}
    user.update(data)
    return jsonify(user), 200


### Open redirect ###
@app.route("/api/v2/redirect", methods=["GET"])
def redirect_to():
    """VULNERABILITY: Redirects to any user-supplied URL."""
    target = request.args.get("url", "/")
    resp = make_response("", 302)
    resp.headers["Location"] = target
    return resp


### Server-Side Request Forgery (SSRF) + disabled TLS verification ###
@app.route("/api/v3/fetch", methods=["GET"])
def fetch_url():
    """
    VULNERABILITY: Fetches any user-supplied URL (internal hosts, cloud
    metadata at 169.254.169.254, file-like schemes) and disables TLS
    certificate verification.
    """
    url = request.args.get("url", "")
    resp = requests.get(url, verify=False, timeout=None)
    return resp.text, resp.status_code


### XML External Entity (XXE) / entity expansion ###
@app.route("/api/v3/import/xml", methods=["POST"])
def import_xml():
    """VULNERABILITY: Untrusted XML parsed with the stdlib parser (no defusedxml)."""
    root = ET.fromstring(request.get_data())
    return jsonify({"tag": root.tag, "children": [c.tag for c in root]}), 200


### Server-Side Template Injection (SSTI) + reflected XSS ###
@app.route("/api/v3/greet", methods=["GET"])
def greet():
    """VULNERABILITY: User input is concatenated into a template string."""
    name = request.args.get("name", "guest")
    return render_template_string("<h1>Hello " + name + "</h1>")


### Unsafe YAML deserialization ###
@app.route("/api/v3/import/yaml", methods=["POST"])
def import_yaml():
    """VULNERABILITY: yaml.load with the full Loader can instantiate arbitrary objects."""
    data = yaml.load(request.get_data(), Loader=yaml.Loader)
    return jsonify({"loaded": str(data)}), 200


### Code injection via eval / exec ###
@app.route("/api/v3/calc", methods=["GET"])
def calc():
    """VULNERABILITY: eval() on user-controlled input."""
    expr = request.args.get("expr", "0")
    return jsonify({"result": eval(expr)}), 200


### Zip Slip / Tar extraction path traversal ###
@app.route("/api/v3/archive/zip", methods=["POST"])
def extract_zip():
    """VULNERABILITY: extractall on an untrusted archive (member paths not validated)."""
    tmp = tempfile.mktemp()
    request.files["archive"].save(tmp)
    with zipfile.ZipFile(tmp) as zf:
        zf.extractall(UPLOAD_DIR)
    return jsonify({"status": "extracted"}), 200


@app.route("/api/v3/archive/tar", methods=["POST"])
def extract_tar():
    """VULNERABILITY: tarfile.extractall without a filter allows path traversal and symlink attacks."""
    tmp = tempfile.mktemp()
    request.files["archive"].save(tmp)
    with tarfile.open(tmp) as tf:
        tf.extractall(UPLOAD_DIR)
    return jsonify({"status": "extracted"}), 200


### Regular-expression Denial of Service (ReDoS) ###
EMAIL_RE = re.compile(r"^([a-zA-Z0-9]+)*@example\.com$")


@app.route("/api/v3/validate/email", methods=["GET"])
def validate_email():
    """VULNERABILITY: Catastrophic backtracking regex applied to user input."""
    email = request.args.get("email", "")
    return jsonify({"valid": bool(EMAIL_RE.match(email))}), 200


### JWT misuse ###
JWT_SECRET = os.environ.get("JWT_SECRET", "")


@app.route("/api/v3/token/verify", methods=["POST"])
def verify_token():
    """VULNERABILITY: Signature verification disabled, so any forged token is accepted."""
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    claims = jwt.decode(token, options={"verify_signature": False})
    return jsonify(claims), 200


@app.route("/api/v3/token/issue", methods=["POST"])
def issue_token():
    """VULNERABILITY: Token never expires and uses a weak HS256 secret."""
    data = request.get_json()
    token = jwt.encode({"sub": data.get("user"), "role": data.get("role", "user")}, JWT_SECRET, algorithm="HS256")
    return jsonify({"token": token}), 200


### Predictable tokens from a non-cryptographic PRNG ###
@app.route("/api/v3/password/reset", methods=["POST"])
def password_reset():
    """
    VULNERABILITY: Reset token generated with random (seeded by time), so it is
    predictable. Also leaks whether the account exists (user enumeration).
    """
    email = request.get_json().get("email", "")
    if not email.endswith("@example.com"):
        return jsonify({"error": "No account with that email"}), 404
    random.seed(int(time.time()))
    token = "".join(random.choice("0123456789abcdef") for _ in range(8))
    return jsonify({"reset_token": token}), 200


### Weak / misused cryptography ###
STATIC_KEY = os.environ.get("CRYPTO_KEY", "").encode().ljust(16, b"\0")[:16]


@app.route("/api/v3/crypto/encrypt", methods=["POST"])
def encrypt():
    """VULNERABILITY: AES-ECB, and DES with a static IV."""
    data = request.get_data().ljust(32, b"\0")
    ecb = AES.new(STATIC_KEY, AES.MODE_ECB).encrypt(data)
    des = DES.new(STATIC_KEY[:8], DES.MODE_CBC, bytes(8)).encrypt(data[:16])
    return jsonify({"aes_ecb": ecb.hex(), "des": des.hex(), "sha1": hashlib.sha1(data).hexdigest()}), 200


### Sensitive data in logs + log injection ###
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)


@app.route("/api/v3/audit/login", methods=["POST"])
def audit_login():
    """VULNERABILITY: Logs the raw password and unsanitized username (CRLF log forging)."""
    data = request.get_json()
    logger.info("Login attempt user=%s password=%s" % (data.get("user"), data.get("password")))
    return jsonify({"logged": True}), 200


### Shell execution via os.system with user input ###
@app.route("/api/v3/backup", methods=["POST"])
def backup():
    """VULNERABILITY: User-controlled path interpolated into a shell command."""
    target = request.get_json().get("target", "")
    os.system(f"tar czf /tmp/backup.tgz {target}")
    return jsonify({"status": "done"}), 200


### Race condition (TOCTOU) on file access ###
@app.route("/api/v3/files/read", methods=["GET"])
def read_if_allowed():
    """VULNERABILITY: Check-then-use on a path an attacker can swap for a symlink in between."""
    path = os.path.join(UPLOAD_DIR, request.args.get("name", ""))
    if os.path.exists(path) and not os.path.islink(path):
        with open(path) as fh:
            return fh.read(), 200
    return jsonify({"error": "denied"}), 403


### Missing CSRF protection on a state-changing GET ###
@app.route("/api/v3/account/delete", methods=["GET"])
def delete_account():
    """VULNERABILITY: State-changing action on GET with no CSRF token or re-authentication."""
    DOCUMENTS.pop(int(request.args.get("id", "0")), None)
    return jsonify({"message": "deleted"}), 200


### Verbose error leaking + CORS wildcard ###
@app.after_request
def add_cors(resp):
    # VULNERABILITY: Wildcard CORS with credentials allowed
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


### Weak TLS configuration ###
@app.route("/api/v4/tls/connect", methods=["GET"])
def tls_connect():
    """VULNERABILITY: Obsolete protocol version with certificate and hostname checks disabled."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sock = socket.create_connection((request.args.get("host", ""), 443))
    return ctx.wrap_socket(sock).version(), 200


### Unsafe deserialization via marshal / shelve ###
@app.route("/api/v4/cache/load", methods=["POST"])
def load_cache():
    """VULNERABILITY: marshal on untrusted bytes, and a user-controlled shelve path (pickle backend)."""
    code = marshal.loads(request.get_data())
    with shelve.open(request.args.get("store", "cache")) as db:
        return jsonify({"code": str(code), "keys": list(db.keys())}), 200


### HTTP Response Splitting ###
@app.route("/api/v4/download", methods=["GET"])
def download_with_name():
    """VULNERABILITY: Client value copied into response headers without validation."""
    resp = make_response("data")
    resp.headers["Content-Disposition"] = "attachment; filename=" + request.args.get("name", "")
    resp.headers["X-Request-Origin"] = request.args.get("origin", "")
    return resp


### Uncontrolled resource consumption ###
@app.route("/api/v4/alloc", methods=["GET"])
def alloc():
    """VULNERABILITY: Attacker chooses how much memory the server allocates."""
    size = int(request.args.get("size", "0"))
    return jsonify({"allocated": len(bytearray(size))}), 200


### Weak key generation ###
@app.route("/api/v4/keys/new", methods=["POST"])
def new_key():
    """VULNERABILITY: 1024-bit RSA key."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    return jsonify({"bits": key.key_size}), 201


### Insecure session cookie configuration ###
app.config.update(
    SESSION_COOKIE_SECURE=False,
    SESSION_COOKIE_HTTPONLY=False,
    SESSION_COOKIE_SAMESITE=None,
)


### Information disclosure ###
@app.errorhandler(Exception)
def handle_exception(exc):
    """VULNERABILITY: Stack trace and exception details sent to the client."""
    return jsonify({"error": str(exc), "trace": traceback.format_exc()}), 500


if __name__ == "__main__":
    # VULNERABILITY: Debug mode (Werkzeug console) exposed on all interfaces
    app.run(host="0.0.0.0", debug=True)
