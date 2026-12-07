"""Second sample file, added in week 1 to make the test set harder.

It includes patterns seen in a real vulnerable project and some safe code that
only looks risky. Known issues are listed in ../ground_truth.json.
"""
import hashlib
import sqlite3

import requests
from jinja2 import Environment, FileSystemLoader

TOKEN_HEADER = "X-Auth-Token"


def add_student(name):
    query = "INSERT INTO students (name) VALUES ('%s')" % name
    conn = sqlite3.connect("school.db")
    with conn:
        cur = conn.cursor()
        cur.execute(query)


def list_marks(student_id):
    query = "SELECT course, points FROM marks WHERE student_id = ?"
    conn = sqlite3.connect("school.db")
    cur = conn.cursor()
    cur.execute(query, (student_id,))
    return cur.fetchall()


def make_template_env():
    return Environment(loader=FileSystemLoader("templates"), autoescape=False)


def fetch_profile(url):
    return requests.get(url, verify=False, timeout=5).json()


def file_checksum(path):
    with open(path, "rb") as fh:
        return hashlib.md5(fh.read(), usedforsecurity=False).hexdigest()
