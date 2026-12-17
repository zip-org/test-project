import ldap
import pymongo
from flask import make_response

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


### VULNERABLE ROUTE (LDAP Injection) ###
@app.route("/api/v1/customer/lookup", methods=["GET"])
def customer_lookup():
    """VULNERABILITY: User input concatenated into an LDAP filter."""
    uid = request.args.get("uid", "")
    conn = ldap.initialize("ldap://localhost")
    results = conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, "(uid=" + uid + ")")
    return jsonify([str(r) for r in results]), 200


### VULNERABLE ROUTE (NoSQL Injection) ###
@app.route("/api/v1/invoice/by-customer", methods=["GET"])
def invoices_by_customer():
    """VULNERABILITY: User input is embedded in a MongoDB $where JavaScript expression."""
    name = request.args.get("name", "")
    coll = pymongo.MongoClient("mongodb://localhost")["billing"]["invoices"]
    docs = coll.find({"$where": "this.customer == '" + name + "'"})
    return jsonify([str(d) for d in docs]), 200


### VULNERABLE ROUTE (Reflected XSS) ###
@app.route("/api/v1/invoice/receipt", methods=["GET"])
def receipt():
    """VULNERABILITY: Unescaped user input returned in an HTML response."""
    customer = request.args.get("customer", "")
    return "<html><body><h1>Receipt for " + customer + "</h1></body></html>"


### VULNERABLE ROUTE (HTTP Header Injection / CRLF) ###
@app.route("/api/v1/invoice/export-name", methods=["GET"])
def export_name():
    """VULNERABILITY: User-controlled value copied into a response header."""
    resp = make_response("invoice data")
    resp.headers["Content-Disposition"] = "attachment; filename=" + request.args.get("name", "")
    return resp


### VULNERABLE ROUTE (Resource Exhaustion) ###
@app.route("/api/v1/invoice/bulk", methods=["POST"])
def bulk_create():
    """
    VULNERABILITY: No limit on the number of items or the repeat count, and
    outbound calls have no timeout.
    """
    count = int(request.args.get("count", "1"))
    items = request.get_json()
    for _ in range(count):
        for item in items:
            requests.post("http://billing.internal/api", json=item)
    return jsonify({"created": count * len(items)}), 201


### VULNERABLE ROUTE (Predictable temp file) ###
@app.route("/api/v1/invoice/<invoice_id>/draft", methods=["POST"])
def save_draft(invoice_id):
    """VULNERABILITY: Predictable path in a shared directory, written world-readable."""
    path = "/tmp/invoice_%s.txt" % invoice_id
    with open(path, "w") as fh:
        fh.write(request.get_data(as_text=True))
    os.chmod(path, 0o666)
    return jsonify({"path": path}), 201


if __name__ == "__main__":
    app.run(debug=True)
