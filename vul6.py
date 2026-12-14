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


if __name__ == "__main__":
    app.run(debug=True)
