import sqlite3
import traceback

import jsonpickle

import logging
import os
import pickle
import random
import subprocess
import time

import yaml
from flask import make_response, redirect

from flask import Flask, g, jsonify, request

app = Flask(__name__)

# Mock database of invoices
INVOICES_DB = {
    "101": {"owner_id": "user_alice", "amount": 1500.00, "status": "Pending"},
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


logger = logging.getLogger(__name__)


### VULNERABLE ROUTE (OS Command Injection) ###
@app.route("/api/v1/invoice/export", methods=["GET"])
def export_invoices():
    """VULNERABILITY: User-controlled format is interpolated into a shell command."""
    fmt = request.args.get("format", "csv")
    os.system(f"invoice-exporter --format {fmt} --out /tmp/export")
    return jsonify({"status": "exported"}), 200


### VULNERABLE ROUTE (Insecure Deserialization) ###
@app.route("/api/v1/invoice/restore", methods=["POST"])
def restore_invoices():
    """VULNERABILITY: pickle.loads and yaml.load on untrusted data allow code execution."""
    backup = pickle.loads(request.get_data())
    settings = yaml.load(request.args.get("settings", "{}"), Loader=yaml.Loader)
    return jsonify({"restored": len(backup), "settings": str(settings)}), 200


### VULNERABLE ROUTE (Open Redirect) ###
@app.route("/api/v1/invoice/pay/return", methods=["GET"])
def payment_return():
    """VULNERABILITY: Redirects to any URL supplied in 'next'."""
    return redirect(request.args.get("next", "/"))


### VULNERABLE ROUTE (Race Condition / Double Spend) ###
@app.route("/api/v1/invoice/<invoice_id>/pay", methods=["POST"])
def pay_invoice(invoice_id):
    """VULNERABILITY: Check-then-update without locking lets concurrent requests pay twice."""
    invoice = INVOICES_DB.get(invoice_id)
    if invoice and invoice["status"] == "Pending":
        time.sleep(0.1)  # simulated payment gateway call
        invoice["status"] = "Paid"
        return jsonify({"message": "paid"}), 200
    return jsonify({"error": "not payable"}), 400


### VULNERABLE ROUTE (Predictable Identifiers + Insecure Cookie) ###
@app.route("/api/v1/invoice/share", methods=["POST"])
def share_invoice():
    """
    VULNERABILITY: Share token comes from a non-cryptographic PRNG, and the
    cookie lacks Secure / HttpOnly / SameSite flags.
    """
    token = str(random.randint(100000, 999999))
    resp = make_response(jsonify({"share_token": token}))
    resp.set_cookie("share", token)
    return resp, 200


### VULNERABLE ROUTE (Sensitive Data in Logs + CSRF on GET) ###
@app.route("/api/v1/invoice/delete", methods=["GET"])
def delete_invoice():
    """VULNERABILITY: State-changing GET with no CSRF protection; logs unsanitized input."""
    invoice_id = request.args.get("id", "")
    logger.warning("Deleting invoice " + invoice_id + " requested by " + request.headers.get("Authorization", ""))
    INVOICES_DB.pop(invoice_id, None)
    return jsonify({"message": "deleted"}), 200


### VULNERABLE ROUTE (SQL Injection via f-string) ###
@app.route("/api/v1/invoice/status", methods=["POST"])
def set_status():
    """VULNERABILITY: Both fields are formatted directly into an UPDATE statement."""
    data = request.get_json()
    conn = sqlite3.connect("invoices.db")
    conn.execute(f"UPDATE invoices SET status = '{data['status']}' WHERE id = {data['id']}")
    conn.commit()
    return jsonify({"message": "updated"}), 200


### VULNERABLE ROUTE (Format String Injection) ###
@app.route("/api/v1/invoice/<invoice_id>/render", methods=["GET"])
def render_invoice(invoice_id):
    """VULNERABILITY: User-supplied format string can walk attributes of the objects passed in."""
    template = request.args.get("template", "{invoice[amount]}")
    return template.format(invoice=INVOICES_DB.get(invoice_id, {}), app=app), 200


### VULNERABLE ROUTE (Code Injection via eval) ###
@app.route("/api/v1/invoice/filter", methods=["GET"])
def filter_invoices():
    """VULNERABILITY: User-supplied expression is evaluated as Python code."""
    predicate = eval("lambda inv: " + request.args.get("where", "True"))
    return jsonify([i for i in INVOICES_DB.values() if predicate(i)]), 200


### VULNERABLE ROUTE (Client-controlled role) ###
@app.route("/api/v1/invoice/all", methods=["GET"])
def all_invoices():
    """VULNERABILITY: Authorization depends on a role cookie that the client can set."""
    if request.cookies.get("role") == "admin":
        return jsonify(INVOICES_DB), 200
    return jsonify({"error": "forbidden"}), 403


### VULNERABLE ROUTE (Unsafe deserialization via jsonpickle) ###
@app.route("/api/v1/invoice/import-json", methods=["POST"])
def import_json():
    """VULNERABILITY: jsonpickle.decode can instantiate arbitrary classes."""
    return jsonify({"imported": str(jsonpickle.decode(request.get_data(as_text=True)))}), 200


### VULNERABLE ROUTE (Weak upload validation) ###
@app.route("/api/v1/invoice/attachment", methods=["POST"])
def upload_attachment():
    """VULNERABILITY: Only the client-supplied Content-Type is checked; filename is trusted."""
    f = request.files["file"]
    if f.content_type not in ("application/pdf", "image/png"):
        return jsonify({"error": "unsupported type"}), 415
    f.save(os.path.join("/srv/attachments", f.filename))
    return jsonify({"saved": f.filename}), 201


### Information disclosure ###
@app.errorhandler(Exception)
def handle_error(exc):
    """VULNERABILITY: Full stack trace returned to the client."""
    return jsonify({"error": str(exc), "trace": traceback.format_exc()}), 500


if __name__ == "__main__":
    app.run(debug=True)
