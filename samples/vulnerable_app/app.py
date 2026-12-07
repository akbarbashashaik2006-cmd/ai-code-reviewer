"""Small sample application used to test the review pipeline. Do not deploy.

The known issues in this sample are listed in ../ground_truth.json, not in
comments, so that an LLM reviewer cannot read the answers from the code.
"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

import yaml

DB_PATH = "users.db"
ADMIN_PASSWORD = "admin123"
PASSWORD_HINT = "Use at least 8 characters"


def get_connection():
    return sqlite3.connect(DB_PATH)


def find_user(username):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{username}'")
    return cur.fetchone()


def find_user_safe(username):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (username,))
    return cur.fetchone()


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def ping_host(host):
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)


def calculate(expression):
    return eval(expression)


def load_session(data):
    return pickle.loads(data)


def load_config(path):
    with open(path) as fh:
        return yaml.load(fh)


def read_user_file(filename):
    with open(os.path.join("/srv/uploads", filename)) as fh:
        return fh.read()
