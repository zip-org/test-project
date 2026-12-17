import hashlib
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, g, jsonify, make_response, request, send_file

app = Flask(__name__)

# VULNERABILITY: Hard-coded secrets / credentials
app.config["SECRET_KEY"] = "super-secret-key-123"
ADMIN_PASSWORD = "admin123"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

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


### Verbose error leaking + CORS wildcard ###
@app.after_request
def add_cors(resp):
    # VULNERABILITY: Wildcard CORS with credentials allowed
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


if __name__ == "__main__":
    # VULNERABILITY: Debug mode (Werkzeug console) exposed on all interfaces
    app.run(host="0.0.0.0", debug=True)
