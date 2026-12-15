"""Hardened Python fixture: should produce no sast-lens findings."""

import hashlib
import json
import os
import secrets
import subprocess

import requests
import yaml

# Secrets come from the environment, never literals.
DB_PASSWORD = os.environ["DB_PASSWORD"]
API_TOKEN = os.environ.get("API_TOKEN", "")


def dispatch_action(action, left, right):
    handlers = {"add": lambda a, b: a + b}
    return handlers[action](left, right)


def run_ping(host):
    subprocess.run(["ping", "-c", "1", host], shell=False, check=True)


def load_data(blob):
    return json.loads(blob)


def load_config(raw):
    return yaml.safe_load(raw)


def load_config_explicit(raw):
    return yaml.load(raw, Loader=yaml.SafeLoader)


def find_user(cursor, name):
    return cursor.execute("SELECT * FROM users WHERE name = %s", (name,))


def fetch(url):
    return requests.get(url, timeout=5)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def save_private(path):
    os.chmod(path, 0o600)


def make_token():
    return secrets.token_urlsafe(32)
