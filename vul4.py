import ftplib
import smtplib
import tempfile
import telnetlib

import paramiko
from lxml import etree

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


@app.route("/hunter-agent/ssh")
def ssh_exec():
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # Accepts unknown host keys
    client.connect(request.args["host"], username="deploy")
    _, stdout, _ = client.exec_command(request.args["cmd"])  # Remote command injection
    return stdout.read()


@app.route("/hunter-agent/legacy")
def legacy_transfer():
    ftp = ftplib.FTP(request.args["host"])  # Cleartext protocol
    ftp.login()  # Anonymous login
    tn = telnetlib.Telnet(request.args["host"])  # Cleartext protocol
    return str((ftp.nlst(), tn.read_very_eager()))


@app.route("/hunter-agent/xpath")
def xpath_lookup():
    parser = etree.XMLParser(resolve_entities=True, no_network=False)  # XXE enabled
    tree = etree.fromstring(request.get_data(), parser)
    return str(tree.xpath("//user[@name='" + request.args["name"] + "']"))  # XPath injection


@app.route("/hunter-agent/mail", methods=["POST"])
def send_mail():
    subject = request.form["subject"]
    to = request.form["to"]
    msg = "Subject: " + subject + "\r\nTo: " + to + "\r\n\r\n" + request.form["body"]  # Header injection
    smtplib.SMTP("localhost").sendmail("noreply@example.com", [to], msg)
    return "sent"


@app.route("/hunter-agent/reset-link")
def reset_link():
    host = request.headers["Host"]  # Host header poisoning
    return "http://" + host + "/reset?token=" + request.args["token"]  # Cleartext link


@app.route("/hunter-agent/convert", methods=["POST"])
def convert():
    tmp = tempfile.mktemp()  # Race-prone temp file name
    with open(tmp, "wb") as fh:
        fh.write(request.get_data())
    return subprocess.Popen(["sh", "-c", "convert " + tmp + " " + request.args["out"]]).wait()  # Command injection


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)  # Debug mode exposed on all interfaces
