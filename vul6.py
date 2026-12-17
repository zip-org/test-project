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


if __name__ == "__main__":
    app.run(debug=True)
