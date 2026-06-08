import os
import re
import sqlite3
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

from security_utils import generate_otp, hash_password, verify_otp, verify_password


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "users.db"
PHONE_RE = re.compile(r"^1[3-9]\d{9}$")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-change-this-secret-key")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"

if os.environ.get("TRUST_PROXY", "false").lower() == "true":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)


def env_enabled(name):
    return os.environ.get(name, "false").lower() in {"1", "true", "yes", "on"}


def get_ssl_context():
    cert_file = os.environ.get("SSL_CERT_FILE")
    key_file = os.environ.get("SSL_KEY_FILE")
    if cert_file and key_file:
        return cert_file, key_file
    return None


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                phone TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )


@app.before_request
def enforce_https():
    if env_enabled("FORCE_HTTPS") and not request.is_secure:
        https_url = request.url.replace("http://", "https://", 1)
        return redirect(https_url, code=301)


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.is_secure or env_enabled("FORCE_HTTPS"):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.route("/")
def home():
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if session.get("user_phone"):
            return redirect(url_for("index"))
        return render_template("login.html")

    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")

    if not PHONE_RE.fullmatch(phone) or not password:
        return render_template("login.html", mode="login", message="请输入正确的手机号和密码。")

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE phone = ?", (phone,)).fetchone()

    if not user or not verify_password(user["password_hash"], password):
        return render_template("login.html", mode="login", message="手机号或密码错误。")

    session.clear()
    session["user_id"] = user["id"]
    session["user_phone"] = user["phone"]
    return redirect(url_for("index"))


@app.route("/send_code", methods=["POST"])
def send_code():
    data = request.get_json(silent=True) or request.form
    phone = data.get("phone", "").strip()

    if not PHONE_RE.fullmatch(phone):
        return jsonify({"ok": False, "message": "请输入有效手机号。"}), 400

    code = generate_otp()
    session["verify_phone"] = phone
    session["verify_code"] = code

    # Replace this with a real SMS provider before public production use.
    return jsonify({"ok": True, "message": f"验证码已生成：{code}"})


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")

    data = request.get_json(silent=True) or request.form
    phone = data.get("phone", "").strip()
    code = data.get("code", "").strip()
    password = data.get("password", "")
    confirm = data.get("confirm", "")

    if not PHONE_RE.fullmatch(phone):
        return jsonify({"ok": False, "message": "请输入有效手机号。"}), 400
    if not verify_otp(session.get("verify_code"), code, session.get("verify_phone"), phone):
        return jsonify({"ok": False, "message": "验证码错误或已失效。"}), 400
    if len(password) < 8 or not any(ch.isdigit() for ch in password):
        return jsonify({"ok": False, "message": "密码至少 8 位且包含数字。"}), 400
    if password != confirm:
        return jsonify({"ok": False, "message": "两次密码不一致。"}), 400

    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (phone, password_hash) VALUES (?, ?)",
                (phone, hash_password(password)),
            )
    except sqlite3.IntegrityError:
        return jsonify({"ok": False, "message": "该手机号已注册。"}), 409

    session.pop("verify_phone", None)
    session.pop("verify_code", None)
    return jsonify({"ok": True, "message": "注册成功，请登录。"})


@app.route("/index")
def index():
    if not session.get("user_phone"):
        return redirect(url_for("login"))
    return render_template("index.html", phone=session["user_phone"])


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


init_db()


if __name__ == "__main__":
    app.run(debug=True, ssl_context=get_ssl_context())
