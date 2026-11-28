"""The hardened counterpart of vulnerable_server.py.

Each tool does the same job as its vulnerable twin but validates its input.
"""

import ast
import re
import sqlite3
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("safe-demo")
db = sqlite3.connect(":memory:")
NOTES_DIR = Path("/srv/notes").resolve()
ALLOWED_HOSTS = {"example.com"}
HOSTNAME = re.compile(r"[A-Za-z0-9.-]{1,253}")


@mcp.tool()
def ping(host: str) -> str:
    """Pings a host and returns the output."""
    if not HOSTNAME.fullmatch(host):
        raise ValueError("invalid host name")
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, timeout=10)
    return result.stdout


@mcp.tool()
def find_user(name: str) -> list:
    """Looks up a user by name."""
    return db.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()


@mcp.tool()
def read_note(filename: str) -> str:
    """Reads a note from the notes folder."""
    target = (NOTES_DIR / filename).resolve()
    if not target.is_relative_to(NOTES_DIR):
        raise ValueError("path escapes the notes folder")
    return target.read_text()


@mcp.tool()
def fetch(url: str) -> str:
    """Downloads a web page from an approved host."""
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        raise ValueError("host is not allowed")
    return requests.get(url, timeout=5, allow_redirects=False).text


@mcp.tool()
def calculate(expression: str) -> str:
    """Evaluates a literal value such as a number or a list."""
    return str(ast.literal_eval(expression))


@mcp.tool()
def add(a: int, b: int) -> int:
    """Adds two numbers."""
    return a + b


if __name__ == "__main__":
    mcp.run()
