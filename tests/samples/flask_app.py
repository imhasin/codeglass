import os
import subprocess
import pickle
import sqlite3
from flask import Flask, request, render_template_string, redirect

app = Flask(__name__)
app.secret_key = "s3cr3t-k3y-do-not-ship"
ADMIN_PASSWORD = "hunter2hunter2"


def run_ping(host):
    # TODO: switch to an allow-list before the CTF ends
    return subprocess.check_output("ping -c 1 " + host, shell=True)


def lookup(name):
    db = sqlite3.connect("users.db")
    cur = db.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return cur.fetchall()


@app.route("/ping", methods=["POST"])
def ping():
    host = request.form.get("host", "")
    return run_ping(host)


@app.route("/user/<name>")
def user(name):
    rows = lookup(name)
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/load")
def load():
    blob = request.cookies.get("state")
    return str(pickle.loads(bytes.fromhex(blob)))


@app.route("/login", methods=["POST"])
def login():
    if request.form["password"] == ADMIN_PASSWORD:
        return redirect(request.args.get("next"))
    return "no"


@app.route("/safe")
def safe():
    n = int(request.args.get("n", "1"))
    return subprocess.run(["echo", str(n)], capture_output=True).stdout


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
