import logging
import os
import random
import sqlite3

from flask import make_response

import re
import tarfile
import tempfile
import zipfile

import jwt
from flask import render_template_string

from flask import Flask, g, jsonify, request

app = Flask(__name__)

# Mock database of users
USERS_DB = {
    "user_alice": {"email": "alice@example.com", "role": "admin", "api_key": "alice-secret-key"},
    "user_bob": {"email": "bob@example.com", "role": "user", "api_key": "bob-secret-key"},
}


@app.before_request
def mock_authentication():
    # Simulate that Bob (a regular, non-admin user) is logged in
    g.current_user_id = "user_bob"


### VULNERABLE ROUTE (Missing Authentication / Broken Function Level Access Control) ###
@app.route("/api/v1/admin/users", methods=["GET"])
def list_all_users():
    """
    VULNERABILITY: This admin-only endpoint never checks that the caller is
    authenticated or has the 'admin' role. Any client can list every user,
    including their emails and API keys.
    """
    return jsonify(USERS_DB), 200


### VULNERABLE ROUTE (Privilege Escalation via Missing Authorization) ###
@app.route("/api/v1/admin/users/<user_id>/role", methods=["PUT"])
def set_user_role(user_id):
    """
    VULNERABILITY: Any caller can change any user's role (including their
    own) because no authorization check is performed on g.current_user_id.
    """
    data = request.get_json()
    new_role = data.get("role")

    user = USERS_DB.get(user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    user["role"] = new_role
    return jsonify({"message": f"User {user_id} is now {new_role}"}), 200


### VULNERABLE ROUTE (Server-Side Template Injection / XSS) ###
@app.route("/api/v1/users/<user_id>/welcome", methods=["GET"])
def welcome(user_id):
    """VULNERABILITY: Query parameter concatenated into a template string."""
    greeting = request.args.get("greeting", "Hello")
    return render_template_string("<p>" + greeting + ", " + user_id + "</p>")


### VULNERABLE ROUTE (Timing-unsafe API key check + user enumeration) ###
@app.route("/api/v1/auth/api-key", methods=["POST"])
def check_api_key():
    """
    VULNERABILITY: Plain == comparison of secrets is timing-unsafe, and
    distinct error messages reveal which user ids exist.
    """
    data = request.get_json()
    user = USERS_DB.get(data.get("user_id"))
    if not user:
        return jsonify({"error": "unknown user"}), 404
    if user["api_key"] == data.get("api_key"):
        return jsonify({"message": "ok"}), 200
    return jsonify({"error": "wrong key for this user"}), 401


### VULNERABLE ROUTE (JWT without signature verification) ###
@app.route("/api/v1/auth/whoami", methods=["GET"])
def whoami():
    """VULNERABILITY: Claims are trusted without verifying the token signature."""
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    return jsonify(jwt.decode(token, options={"verify_signature": False})), 200


### VULNERABLE ROUTE (Zip Slip / Tar extraction) ###
@app.route("/api/v1/users/import", methods=["POST"])
def import_users():
    """VULNERABILITY: extractall on untrusted archives with an insecure temp path."""
    tmp = tempfile.mktemp()
    request.files["archive"].save(tmp)
    if request.args.get("type") == "zip":
        zipfile.ZipFile(tmp).extractall("/srv/imports")
    else:
        tarfile.open(tmp).extractall("/srv/imports")
    return jsonify({"status": "imported"}), 200


### VULNERABLE ROUTE (ReDoS) ###
USERNAME_RE = re.compile(r"^(\w+\s?)*$")


@app.route("/api/v1/users/validate", methods=["GET"])
def validate_username():
    """VULNERABILITY: Nested quantifiers cause catastrophic backtracking."""
    return jsonify({"valid": bool(USERNAME_RE.match(request.args.get("name", "")))}), 200


### VULNERABLE ROUTE (Permissive CORS + sensitive data exposure) ###
@app.after_request
def add_cors(resp):
    """VULNERABILITY: Any origin may read credentialed responses that include API keys."""
    resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin", "*")
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


### VULNERABLE ROUTE (Impersonation without authorization) ###
@app.route("/api/v1/admin/impersonate", methods=["POST"])
def impersonate():
    """VULNERABILITY: Any caller can switch to any identity; no admin check or audit log."""
    g.current_user_id = request.get_json().get("user_id")
    resp = make_response(jsonify({"now": g.current_user_id}))
    resp.set_cookie("uid", g.current_user_id)
    return resp, 200


### VULNERABLE ROUTE (SQL Injection via f-string) ###
@app.route("/api/v1/users/by-email", methods=["GET"])
def user_by_email():
    """VULNERABILITY: Email parameter formatted straight into the query."""
    email = request.args.get("email", "")
    cur = sqlite3.connect("users.db").cursor()
    cur.execute(f"SELECT id, role FROM users WHERE email = '{email}'")
    return jsonify(cur.fetchall()), 200


### VULNERABLE ROUTE (Weak key generation + missing authorization) ###
@app.route("/api/v1/users/<user_id>/api-key/rotate", methods=["POST"])
def rotate_api_key(user_id):
    """
    VULNERABILITY: Anyone can rotate anyone's key, and the new key comes from
    a non-cryptographic PRNG with only 32 bits of entropy.
    """
    user = USERS_DB.get(user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404
    user["api_key"] = "%08x" % random.getrandbits(32)
    return jsonify({"api_key": user["api_key"]}), 200


### VULNERABLE ROUTE (Session fixation) ###
@app.route("/api/v1/auth/session", methods=["GET"])
def start_session():
    """VULNERABILITY: Session id accepted from the URL and never regenerated; cookie is insecure."""
    sid = request.args.get("sid", "")
    resp = make_response(jsonify({"session": sid}))
    resp.set_cookie("sid", sid)
    return resp, 200


### VULNERABLE ROUTE (OS Command Injection) ###
@app.route("/api/v1/users/<user_id>/avatar", methods=["POST"])
def resize_avatar(user_id):
    """VULNERABILITY: Size parameter and user id are passed to a shell via os.popen."""
    size = request.args.get("size", "64x64")
    return os.popen("convert /srv/avatars/%s.png -resize %s /srv/avatars/%s_small.png" % (user_id, size, user_id)).read()


### VULNERABLE ROUTE (Sensitive data exposure in logs and URLs) ###
@app.route("/api/v1/users/<user_id>/profile", methods=["GET"])
def profile(user_id):
    """VULNERABILITY: API key accepted in the query string and written to the log."""
    key = request.args.get("api_key", "")
    logging.warning("Profile request for %s with api_key=%s", user_id, key)
    return jsonify(USERS_DB.get(user_id, {})), 200


if __name__ == "__main__":
    app.run(debug=True)
