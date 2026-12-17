import hashlib
import os
import pickle
import sqlite3
import subprocess

import jwt
import requests
import yaml
from flask import Flask, redirect, request, send_from_directory

app = Flask("example")


@app.route("/hunter-agent")
def example():
    my_file = request.args["my_file"]
    i = 3
    i = 4
    i = 5
    i = 6
    i = 7
    return send_file("static/%s" % my_file, as_attachment=True)  # Noncompliant


def add_to_list(item, my_list=[]):
    my_list.append(item)
    return my_list


print(add_to_list(1))  # Output: [1]
print(add_to_list(2))


@app.route("/hunter-agent/user")
def get_user():
    name = request.args["name"]
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)  # SQL injection
    return str(cur.fetchall())


@app.route("/hunter-agent/run")
def run_command():
    cmd = request.args["cmd"]
    return subprocess.check_output(cmd, shell=True)  # OS command injection


@app.route("/hunter-agent/eval")
def run_eval():
    return str(eval(request.args["expr"]))  # Code injection


@app.route("/hunter-agent/load", methods=["POST"])
def load_data():
    obj = pickle.loads(request.get_data())  # Insecure deserialization
    cfg = yaml.load(request.get_data(), Loader=yaml.Loader)  # Unsafe YAML load
    return str((obj, cfg))


@app.route("/hunter-agent/fetch")
def fetch():
    return requests.get(request.args["url"], verify=False).text  # SSRF + TLS verification disabled


@app.route("/hunter-agent/redirect")
def go():
    return redirect(request.args["next"])  # Open redirect


@app.route("/hunter-agent/token")
def decode_token():
    token = request.args["token"]
    return jwt.decode(token, options={"verify_signature": False})  # Signature not verified


@app.route("/hunter-agent/hash")
def hash_password():
    pwd = request.args["pwd"]
    return hashlib.md5(pwd.encode()).hexdigest()  # Weak hash


@app.route("/hunter-agent/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    dest = os.path.join("/tmp/uploads", f.filename)  # Path traversal via filename
    f.save(dest)
    os.chmod(dest, 0o777)  # World-writable permissions
    return "ok"


@app.route("/hunter-agent/admin")
def admin():
    # Missing authentication / authorization check
    return str(os.environ)  # Leaks environment variables, including secrets


def unused_function(a, b, c):
    x = 1
    if a == a:  # Identical operands
        return b
    return b


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)  # Debug mode exposed on all interfaces
