"""Deliberately vulnerable Python fixture for sast-lens tests. Do not use."""

import hashlib
import os
import pickle

import requests
import subprocess
import yaml
from flask import Flask

DB_PASSWORD = "s3cr3t-prod-password-2026"
app = Flask(__name__)


def run_code(user_input):
    return eval(user_input)


def run_command(cmd):
    os.system("ping -c 1 " + cmd)
    return subprocess.run(cmd, shell=True)


def load_data(blob):
    return pickle.loads(blob)


def load_config(raw):
    return yaml.load(raw)


def find_user(cursor, name):
    return cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")


def fetch(url):
    return requests.get(url, verify=False)


def digest(value):
    return hashlib.md5(value.encode()).hexdigest()


def make_public(path):
    os.chmod(path, 0o777)


if __name__ == "__main__":
    app.run(debug=True)
