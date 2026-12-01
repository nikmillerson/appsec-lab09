import os
import secrets
import sqlite3
from contextlib import closing

import click
from flask import Flask, abort, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler

app = Flask(__name__)
app.config.update(
    # A restart signs out users unless a stable key is supplied by the deployment.
    SECRET_KEY=os.environ.get("APP_SECRET_KEY") or secrets.token_bytes(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("APP_HTTPS_ONLY") == "1",
    MAX_CONTENT_LENGTH=16 * 1024,
)
DB_PATH = os.environ.get("APP_DB_PATH", "app.db")


def init_db():
    with closing(sqlite3.connect(DB_PATH)) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL, role TEXT NOT NULL
            )
        """)
        columns = {row[1] for row in db.execute("PRAGMA table_info(users)")}
        if "password" in columns or "password_hash" not in columns:
            raise RuntimeError("Legacy users table: use a new APP_DB_PATH or migrate the database.")


@app.cli.command("set-password")
@click.argument("username", type=click.Choice(["admin", "user"]))
def set_password(username):
    """Create a lab account or change its password without printing it."""
    password = click.prompt("New password", hide_input=True, confirmation_prompt=True)
    if len(password) < 12:
        raise click.ClickException("Use at least 12 characters.")
    init_db()
    with closing(sqlite3.connect(DB_PATH)) as db, db:
        db.execute(
            "INSERT INTO users(username, password_hash, role) VALUES (?, ?, ?) "
            "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash",
            (username, generate_password_hash(password, method="pbkdf2:sha256:600000"), username),
        )
    click.echo("Password saved.")


@app.after_request
def security_headers(response):
    response.headers.update({
        "Content-Security-Policy": "default-src 'self'; object-src 'none'; "
                                   "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cache-Control": "no-store",
    })
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


@app.get("/")
def index():
    return """
    <h1>DAST — лабораторная 08</h1>
    <ul>
      <li><a href="/echo?msg=Hello">Эхо</a></li>
      <li><a href="/search">Поиск пользователя</a></li>
      <li><a href="/login">Вход</a></li>
      <li><a href="/profile">Профиль</a></li>
      <li><a href="/admin">Администрирование</a></li>
    </ul>
    """


@app.get("/echo")
def echo():
    return render_template_string(
        "<h2>Эхо</h2><p>Сообщение: {{ msg }}</p>", msg=request.args.get("msg", "")
    )


@app.get("/search")
def search():
    username = request.args.get("username", "")
    with closing(sqlite3.connect(DB_PATH)) as db:
        row = db.execute("SELECT username FROM users WHERE username = ?", (username,)).fetchone()
    return render_template_string("""
        <h2>Поиск пользователя</h2>
        <form><label>Имя: <input name="username"></label><button>Найти</button></form>
        {% if row %}<p>{{ row[0] }}</p>{% elif username %}<p>Ничего не найдено</p>{% endif %}
    """, row=row, username=username)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return render_template_string("""
            <h2>Вход</h2>
            <form method="post">
              <input type="hidden" name="csrf" value="{{ token }}">
              <label>Имя: <input name="username" autocomplete="username"></label>
              <label>Пароль: <input type="password" name="password" autocomplete="current-password"></label>
              <button>Войти</button>
            </form>
        """, token=session["csrf"])

    token = session.get("csrf")
    if not token or not secrets.compare_digest(token.encode(), request.form.get("csrf", "").encode()):
        abort(400)
    with closing(sqlite3.connect(DB_PATH)) as db:
        row = db.execute(
            "SELECT id, password_hash FROM users WHERE username = ?",
            (request.form.get("username", ""),),
        ).fetchone()
    if not row or not check_password_hash(row[1], request.form.get("password", "")):
        return "Неверное имя пользователя или пароль", 401
    session.clear()
    session["uid"] = row[0]
    return redirect(url_for("profile"))


def current_user():
    uid = session.get("uid")
    if uid is None:
        return None
    with closing(sqlite3.connect(DB_PATH)) as db:
        return db.execute("SELECT username, role FROM users WHERE id = ?", (uid,)).fetchone()


@app.get("/profile")
def profile():
    username, role = current_user() or ("guest", "guest")
    return render_template_string(
        "<h2>Профиль</h2><p>Имя: {{ username }}</p><p>Роль: {{ role }}</p>",
        username=username, role=role,
    )


@app.get("/admin")
def admin():
    user = current_user()
    if user is None or user[1] != "admin":
        abort(403)
    return "<h2>Администрирование</h2>"


# The lab has no public files. The former /files/ routes intentionally return 404.
class LabRequestHandler(WSGIRequestHandler):
    def version_string(self):
        return "lab08"


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=8080, debug=False, request_handler=LabRequestHandler)
