import hashlib
import os
import pickle
import random
import subprocess
import xml.etree.ElementTree as ET

from Crypto.Cipher import AES

import jwt
from flask import Flask, request, send_from_directory
from mysql.connector import connection

jwt.decode(token, options={"verify_signature": False})  # Noncompliant

connection.MySQLConnection(host="localhost", user="sonarsource", password="sonar")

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


@app.route("/hunter-agent/ping")
def ping():
    host = request.args["host"]
    return subprocess.check_output("ping -c 1 " + host, shell=True)  # OS command injection


@app.route("/hunter-agent/restore", methods=["POST"])
def restore():
    return str(pickle.loads(request.get_data()))  # Insecure deserialization


@app.route("/hunter-agent/xml", methods=["POST"])
def parse_xml():
    return ET.fromstring(request.get_data()).tag  # XXE


@app.route("/hunter-agent/calc")
def calc():
    return str(eval(request.args["expr"]))  # Code injection


@app.route("/hunter-agent/session")
def new_session():
    return "".join(random.choice("0123456789abcdef") for _ in range(16))  # Predictable session id


@app.route("/hunter-agent/encrypt", methods=["POST"])
def encrypt():
    key = os.environ.get("KEY", "").encode().ljust(16, b"\0")[:16]
    return AES.new(key, AES.MODE_ECB).encrypt(request.get_data().ljust(32, b"\0")).hex()  # ECB mode


@app.route("/hunter-agent/checksum")
def checksum():
    return hashlib.sha1(request.args["data"].encode()).hexdigest()  # Weak hash


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)  # Debug mode exposed on all interfaces
