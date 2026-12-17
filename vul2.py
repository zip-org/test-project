import os
import sqlite3
import xml.etree.ElementTree as ET

import requests

from flask import Flask, g, jsonify, request

app = Flask(__name__)

# Mock database of invoices
INVOICES_DB = {
    "101": {"owner_id": "user_alice2", "amount": 1500.00, "status": "Pending"},
    "102": {"owner_id": "user_bob", "amount": 45.00, "status": "Paid"},
}


@app.before_request
def mock_authentication():
    # Simulate that Bob is logged in
    g.current_user_id = "user_bob"


### VULNERABLE ROUTE (IDOR on Update) ###
@app.route("/api/v1/invoice/update", methods=["POST"])
def update_invoice():
    """
    VULNERABILITY: The app trusts the 'invoice_id' provided by the client
    and updates the database without verifying if the logged-in user
    actually owns that invoice.
    """
    data = request.get_json()
    invoice_id = data.get("invoice_id")
    new_amount = data.get("amount")

    invoice = INVOICES_DB.get(invoice_id)
    if not invoice:
        return jsonify({"error": "Invoice not found"}), 404

    # IDOR: Modifying the resource blindly based on the ID provided
    invoice["amount"] = new_amount
    return jsonify({"message": f"Invoice {invoice_id} updated successfully!"}), 200


### VULNERABLE ROUTE (SQL Injection) ###
@app.route("/api/v1/invoice/search", methods=["GET"])
def search_invoices():
    """VULNERABILITY: Search term is concatenated straight into the SQL query."""
    term = request.args.get("q", "")
    cur = sqlite3.connect("invoices.db").cursor()
    cur.execute("SELECT * FROM invoices WHERE customer = '" + term + "'")
    return jsonify(cur.fetchall()), 200


### VULNERABLE ROUTE (SSRF) ###
@app.route("/api/v1/invoice/webhook", methods=["POST"])
def register_webhook():
    """VULNERABILITY: Server calls any caller-supplied URL (internal hosts, metadata service)."""
    callback = request.get_json().get("callback_url", "")
    resp = requests.post(callback, json={"event": "invoice.created"}, verify=False)
    return jsonify({"status": resp.status_code}), 200


### VULNERABLE ROUTE (XXE) ###
@app.route("/api/v1/invoice/import", methods=["POST"])
def import_invoices():
    """VULNERABILITY: Untrusted XML is parsed with the stdlib parser."""
    root = ET.fromstring(request.get_data())
    return jsonify({"count": len(list(root))}), 200


### VULNERABLE ROUTE (Path Traversal) ###
@app.route("/api/v1/invoice/pdf", methods=["GET"])
def download_pdf():
    """VULNERABILITY: Filename from the query string is opened without sanitization."""
    name = request.args.get("name", "")
    with open(os.path.join("/srv/invoices", name), "rb") as fh:
        return fh.read(), 200


### VULNERABLE ROUTE (Business Logic / Mass Assignment) ###
@app.route("/api/v1/invoice/create", methods=["POST"])
def create_invoice():
    """
    VULNERABILITY: Accepts negative amounts and lets the client set any field,
    including owner_id and status.
    """
    data = request.get_json()
    new_id = str(len(INVOICES_DB) + 101)
    INVOICES_DB[new_id] = dict(data)
    return jsonify({"id": new_id}), 201


if __name__ == "__main__":
    app.run(debug=True)
