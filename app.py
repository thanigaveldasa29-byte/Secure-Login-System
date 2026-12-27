import os
import re
import sqlite3

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash, g
)

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from flask_wtf.csrf import CSRFProtect


# Initialize Flask
app = Flask(__name__)

# Secret key from environment variable
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("Set the SECRET_KEY environment variable.")

# Session security settings
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Enable this when deploying behind HTTPS
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("HTTPS_ENABLED") == "1"
)

app.config["PERMANENT_SESSION_LIFETIME"] = 1800

# Enable CSRF protection
csrf = CSRFProtect(app)

# Argon2 password hasher
password_hasher = PasswordHasher()

DATABASE = "users.db"


# Database connection
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row

    return g.db


# Close database connection
@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)

    if db is not None:
        db.close()


# Create database table
def init_db():
    with sqlite3.connect(DATABASE) as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)


# Validate username
def validate_username(username):
    return bool(
        re.fullmatch(r"[A-Za-z0-9_]{3,20}", username)
    )


# Home page
@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# Registration
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not validate_username(username):
            flash(
                "Username must contain 3-20 letters, numbers or underscores.",
                "error"
            )
            return redirect(url_for("register"))

        if len(password) < 12 or len(password) > 128:
            flash(
                "Password must contain between 12 and 128 characters.",
                "error"
            )
            return redirect(url_for("register"))

        # Hash password using Argon2
        hashed_password = password_hasher.hash(password)

        try:

            db = get_db()

            db.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hashed_password)
            )

            db.commit()

            flash("Registration successful! Please login.", "success")

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            flash("Unable to create account with these details.", "error")

    return render_template("register.html")


# Login
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()

        user = db.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if user:

            try:
                password_hasher.verify(
                    user["password"],
                    password
                )

                # Rehash if Argon2 parameters have changed
                if password_hasher.check_needs_rehash(user["password"]):

                    new_hash = password_hasher.hash(password)

                    db.execute(
                        "UPDATE users SET password = ? WHERE id = ?",
                        (new_hash, user["id"])
                    )

                    db.commit()

                # Clear old session data
                session.clear()

                session["user_id"] = user["id"]
                session.permanent = True

                flash("Login successful!", "success")

                return redirect(url_for("dashboard"))

            except VerifyMismatchError:
                pass

        flash("Invalid username or password.", "error")

    return render_template("login.html")


# Dashboard
@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        flash("Please login first.", "error")
        return redirect(url_for("login"))

    db = get_db()

    user = db.execute(
        "SELECT username FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        username=user["username"]
    )


# Logout
@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    flash("You have logged out successfully.", "success")

    return redirect(url_for("login"))


# Run application
if __name__ == "__main__":

    init_db()

    app.run(debug=False)