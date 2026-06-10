"""
vuln-lab — deliberately vulnerable Flask app.
For local testing only. Contains intentional security flaws.
"""

import sqlite3
import os
import urllib.request
import urllib.error

import jwt
from flask import Flask, request, jsonify, render_template_string, g

app = Flask(__name__)
app.config["SECRET_KEY"] = "secret"  # intentionally weak
DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")

JWT_WEAK_SECRET = "secret"
JWT_NONE_SECRET = ""


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
    return db


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT,
                password TEXT,
                role TEXT
            )
        """)
        conn.execute("DELETE FROM users")
        conn.executemany("INSERT INTO users VALUES (?,?,?,?)", [
            (1, "admin", "admin123", "admin"),
            (2, "alice", "password1", "user"),
            (3, "bob", "letmein", "user"),
        ])
        conn.commit()


@app.teardown_appcontext
def close_db(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


# --- Vulnerable endpoints ---

@app.route("/search")
def search():
    """SQL injection — error-based and time-based blind."""
    q = request.args.get("q", "")
    db = get_db()
    try:
        # Intentionally unsafe: string formatting in SQL query
        rows = db.execute(f"SELECT username, role FROM users WHERE username LIKE '%{q}%'").fetchall()
        return jsonify([dict(r) for r in rows])
    except sqlite3.Error as e:
        return jsonify({"error": str(e)}), 500


@app.route("/render")
def render():
    """Server-Side Template Injection — Jinja2 template from user input."""
    template = request.args.get("template", "Hello, world!")
    # Intentionally unsafe: user input rendered as template
    return render_template_string(template)


@app.route("/fetch")
def fetch():
    """SSRF — fetches arbitrary URLs with no allowlist."""
    url = request.args.get("url", "")
    if not url:
        return jsonify({"error": "url parameter required"}), 400
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "vuln-lab/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read(4096).decode("utf-8", errors="replace")
        return jsonify({"status": resp.status, "body": body})
    except urllib.error.URLError as e:
        return jsonify({"error": str(e)}), 500


@app.route("/login", methods=["POST"])
def login():
    """SQL injection in login — and issues a weak-secret JWT."""
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    db = get_db()
    try:
        # Intentionally unsafe
        row = db.execute(
            f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
        ).fetchone()
    except sqlite3.Error as e:
        return jsonify({"error": str(e)}), 500

    if row:
        token = jwt.encode(
            {"user_id": row["id"], "username": row["username"], "role": row["role"]},
            JWT_WEAK_SECRET,
            algorithm="HS256",
        )
        return jsonify({"token": token, "role": row["role"]})
    return jsonify({"error": "invalid credentials"}), 401


@app.route("/profile")
def profile():
    """JWT accepted with 'none' algorithm."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"error": "missing token"}), 401
    token = auth[7:]
    try:
        # Intentionally unsafe: algorithms=["none"] accepted
        data = jwt.decode(token, options={"verify_signature": False})
        return jsonify(data)
    except jwt.DecodeError as e:
        return jsonify({"error": str(e)}), 401


@app.route("/api/user")
def api_user():
    """JWT with weak secret."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"error": "missing token"}), 401
    token = auth[7:]
    try:
        data = jwt.decode(token, JWT_WEAK_SECRET, algorithms=["HS256"])
        return jsonify({"user": data, "message": "authenticated"})
    except jwt.InvalidTokenError as e:
        return jsonify({"error": str(e)}), 401


@app.route("/")
def index():
    return jsonify({
        "app": "vuln-lab",
        "endpoints": ["/search", "/render", "/fetch", "/login", "/profile", "/api/user"],
    })


if __name__ == "__main__":
    init_db()
    print("[*] vuln-lab running on http://localhost:5000")
    print("[*] For local testing only — deliberately insecure")
    app.run(host="127.0.0.1", port=5000, debug=False)
