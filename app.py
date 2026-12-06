from flask import (
    Flask, request, g, session, redirect, url_for,
    render_template_string, flash, abort
)
import sqlite3
import os
import time
import secrets
from functools import wraps
from datetime import timedelta
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect


# =========================================================
# APPLICATION CONFIGURATION
# =========================================================

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "development-key-change-before-deployment"
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("COOKIE_SECURE", "false").lower() == "true"
)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config["SESSION_REFRESH_EACH_REQUEST"] = True
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # 16 KB request limit

csrf = CSRFProtect(app)
DATABASE = os.path.join(os.path.dirname(__file__), "messaging.db")
SESSION_TIMEOUT = 30 * 60


@app.after_request
def add_security_headers(response):
    """Add browser security headers to every response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "object-src 'none'"
    )
    response.headers["Cache-Control"] = "no-store"
    return response


# =========================================================
# DATABASE CONNECTION AND AUDIT LOGGING
# =========================================================

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def log_security_event(user_id, event_type, details=None):
    """Store security-relevant events. Never pass passwords or tokens here."""
    db = get_db()
    db.execute(
        """INSERT INTO audit_logs (user_id, event_type, details)
           VALUES (?, ?, ?)""",
        (user_id, event_type, details)
    )
    db.commit()


# =========================================================
# DATABASE INITIALIZATION
# =========================================================

def init_db():
    db = get_db()

    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
                CHECK(role IN ('user', 'admin'))
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(sender_id) REFERENCES users(id),
            FOREIGN KEY(receiver_id) REFERENCES users(id)
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS active_sessions (
            session_id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            last_activity REAL NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            event_type TEXT NOT NULL,
            details TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
        )
    """)

    db.execute("CREATE INDEX IF NOT EXISTS idx_messages_receiver ON messages(receiver_id)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at)")
    db.commit()


# =========================================================
# AUTHENTICATION AND SESSION PROTECTION
# =========================================================

def login_required(view_function):
    @wraps(view_function)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session or "session_id" not in session:
            session.clear()
            return redirect(url_for("login"))

        db = get_db()
        active_session = db.execute(
            """SELECT user_id, last_activity FROM active_sessions
               WHERE session_id = ?""",
            (session["session_id"],)
        ).fetchone()

        if (active_session is None or
                active_session["user_id"] != session["user_id"]):
            session.clear()
            return redirect(url_for("login"))

        current_time = time.time()
        if current_time - active_session["last_activity"] > SESSION_TIMEOUT:
            db.execute(
                "DELETE FROM active_sessions WHERE session_id = ?",
                (session["session_id"],)
            )
            db.commit()
            session.clear()
            flash("Your session expired. Please log in again.", "error")
            return redirect(url_for("login"))

        db.execute(
            "UPDATE active_sessions SET last_activity = ? WHERE session_id = ?",
            (current_time, session["session_id"])
        )
        db.commit()
        return view_function(*args, **kwargs)
    return decorated_function


def admin_required(view_function):
    @wraps(view_function)
    @login_required
    def decorated_function(*args, **kwargs):
        db = get_db()
        user = db.execute(
            "SELECT role FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()
        if user is None or user["role"] != "admin":
            log_security_event(session.get("user_id"), "ADMIN_ACCESS_DENIED",
                               f"Denied access to {request.path}")
            abort(403)
        return view_function(*args, **kwargs)
    return decorated_function


# =========================================================
# SHARED PAGE HELPERS
# =========================================================

FLASH_TEMPLATE = """
{% with messages = get_flashed_messages(with_categories=true) %}
  {% if messages %}
    {% for category, message in messages %}
      <p role="alert" class="{{ category }}">{{ message }}</p>
    {% endfor %}
  {% endif %}
{% endwith %}
"""


# =========================================================
# ADMIN DASHBOARD AND ROLE MANAGEMENT
# =========================================================

@app.route("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    total_users = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    total_admins = db.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'admin'"
    ).fetchone()[0]
    total_messages = db.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
    users = db.execute(
        "SELECT id, username, role FROM users ORDER BY id"
    ).fetchall()

    return render_template_string("""
        <h1>Administrator Dashboard</h1>
        """ + FLASH_TEMPLATE + """
        <p>Welcome, {{ username }}!</p>
        <h2>System Statistics</h2>
        <p><strong>Total Users:</strong> {{ total_users }}</p>
        <p><strong>Administrators:</strong> {{ total_admins }}</p>
        <p><strong>Total Messages:</strong> {{ total_messages }}</p>
        <hr><h2>User Management</h2>
        {% for user in users %}
          <h3>{{ user['username'] }}</h3>
          <p><strong>User ID:</strong> {{ user['id'] }}</p>
          <p><strong>Current Role:</strong> {{ user['role'] }}</p>
          {% if user['id'] != current_user_id %}
            <form method="POST" action="{{ url_for('update_user_role', user_id=user['id']) }}">
              <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
              <label>Change Role:</label>
              <select name="role">
                <option value="user" {% if user['role'] == 'user' %}selected{% endif %}>Normal User</option>
                <option value="admin" {% if user['role'] == 'admin' %}selected{% endif %}>Administrator</option>
              </select>
              <button type="submit">Update Role</button>
            </form>
          {% else %}
            <p>You cannot change your own administrator role here.</p>
          {% endif %}
          <hr>
        {% endfor %}
        <p><a href="{{ url_for('view_audit_logs') }}">View Security Audit Logs</a></p>
        <p><a href="{{ url_for('dashboard') }}">Back to Main Dashboard</a></p>
    """, username=session["username"], total_users=total_users,
       total_admins=total_admins, total_messages=total_messages,
       users=users, current_user_id=session["user_id"])


@app.route("/admin/users/<int:user_id>/role", methods=["POST"])
@admin_required
def update_user_role(user_id):
    db = get_db()
    if user_id == session["user_id"]:
        flash("You cannot change your own administrator role.", "error")
        return redirect(url_for("admin_dashboard"))

    new_role = request.form.get("role", "")
    if new_role not in ("user", "admin"):
        flash("Invalid role selected.", "error")
        return redirect(url_for("admin_dashboard"))

    target_user = db.execute(
        "SELECT id, username, role FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if target_user is None:
        flash("User not found.", "error")
        return redirect(url_for("admin_dashboard"))

    if target_user["role"] == "admin" and new_role == "user":
        admin_count = db.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin'"
        ).fetchone()[0]
        if admin_count <= 1:
            flash("You cannot remove the last administrator.", "error")
            return redirect(url_for("admin_dashboard"))

    db.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
    db.commit()
    log_security_event(
        session["user_id"], "ROLE_UPDATED",
        f"Changed {target_user['username']}'s role to {new_role}"
    )
    flash("User role updated successfully.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/audit-logs")
@admin_required
def view_audit_logs():
    logs = get_db().execute("""
        SELECT audit_logs.id, users.username, audit_logs.event_type,
               audit_logs.details, audit_logs.created_at
        FROM audit_logs
        LEFT JOIN users ON audit_logs.user_id = users.id
        ORDER BY audit_logs.created_at DESC, audit_logs.id DESC
        LIMIT 100
    """).fetchall()
    return render_template_string("""
        <h1>Security Audit Logs</h1>
        {% for log in logs %}
          <hr>
          <p><strong>Event:</strong> {{ log['event_type'] }}</p>
          <p><strong>User:</strong> {{ log['username'] or 'Unknown / Deleted User' }}</p>
          <p><strong>Details:</strong> {{ log['details'] or '' }}</p>
          <p><strong>Date:</strong> {{ log['created_at'] }}</p>
        {% else %}
          <p>No audit records available.</p>
        {% endfor %}
        <p><a href="{{ url_for('admin_dashboard') }}">Back to Admin Dashboard</a></p>
    """, logs=logs)


# =========================================================
# HOME PAGE
# =========================================================

@app.route("/")
def index():
    return render_template_string("""
        <h1>SecureDev Capstone</h1>
        <p>Secure Messaging Application</p>
        """ + FLASH_TEMPLATE + """
        <a href="{{ url_for('register') }}">Register</a> |
        <a href="{{ url_for('login') }}">Login</a>
    """)


# =========================================================
# USER REGISTRATION
# =========================================================

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not 3 <= len(username) <= 30:
            return "Username must be between 3 and 30 characters.", 400
        if not username.isalnum():
            return "Username must contain only letters and numbers.", 400
        if not 8 <= len(password) <= 128:
            return "Password must be between 8 and 128 characters.", 400

        db = get_db()
        existing_user = db.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing_user:
            log_security_event(None, "REGISTRATION_REJECTED",
                               "Duplicate username registration attempted")
            return "Username already exists.", 409

        password_hash = generate_password_hash(password)
        cursor = db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash)
        )
        db.commit()
        log_security_event(cursor.lastrowid, "USER_REGISTERED",
                           "New user account created")
        flash("Account created successfully. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template_string("""
        <h2>Create an Account</h2>
        """ + FLASH_TEMPLATE + """
        <form method="POST">
          <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
          <label>Username:</label><input type="text" name="username" minlength="3" maxlength="30" required>
          <br><br>
          <label>Password:</label><input type="password" name="password" minlength="8" maxlength="128" required>
          <br><br><button type="submit">Register</button>
        </form>
        <p>Already registered? <a href="{{ url_for('login') }}">Login</a></p>
    """)


# =========================================================
# USER LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            # Invalidate an old server-side session before issuing a new one.
            old_session_id = session.get("session_id")
            if old_session_id:
                db.execute("DELETE FROM active_sessions WHERE session_id = ?",
                           (old_session_id,))
                db.commit()
            session.clear()
            session_id = secrets.token_urlsafe(32)
            current_time = time.time()
            db.execute(
                """INSERT INTO active_sessions (session_id, user_id, last_activity)
                   VALUES (?, ?, ?)""",
                (session_id, user["id"], current_time)
            )
            db.commit()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["session_id"] = session_id
            log_security_event(user["id"], "LOGIN_SUCCESS",
                               "User logged in successfully")
            flash("Welcome back.", "success")
            return redirect(url_for("dashboard"))

        log_security_event(user["id"] if user else None, "LOGIN_FAILED",
                           "Invalid login credentials")
        return "Invalid username or password.", 401

    return render_template_string("""
        <h2>Login</h2>
        """ + FLASH_TEMPLATE + """
        <form method="POST">
          <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
          <label>Username:</label><input type="text" name="username" required>
          <br><br>
          <label>Password:</label><input type="password" name="password" required>
          <br><br><button type="submit">Login</button>
        </form>
        <p>Don't have an account? <a href="{{ url_for('register') }}">Register</a></p>
    """)


# =========================================================
# USER DASHBOARD
# =========================================================

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template_string("""
        <h1>Welcome, {{ username }}!</h1>
        """ + FLASH_TEMPLATE + """
        <p>Your role: {{ role }}</p>
        {% if role == 'admin' %}
          <hr><h2>Administrator Controls</h2>
          <p><a href="{{ url_for('admin_dashboard') }}">Open Administrator Dashboard</a></p>
        {% endif %}
        <p>You have successfully logged in.</p>
        <hr><h2>Messaging System</h2>
        <p><a href="{{ url_for('send_message') }}">Send a Message</a></p>
        <p><a href="{{ url_for('view_messages') }}">View Inbox</a></p>
        <form method="POST" action="{{ url_for('logout') }}">
          <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
          <button type="submit">Logout</button>
        </form>
    """, username=session["username"], role=session["role"])


# =========================================================
# SEND MESSAGE
# =========================================================

@app.route("/send", methods=["GET", "POST"])
@login_required
def send_message():
    if request.method == "POST":
        receiver_username = request.form.get("receiver", "").strip()
        content = request.form.get("content", "").strip()
        if not receiver_username or len(receiver_username) > 30:
            return "Invalid receiver username.", 400
        if not content or len(content) > 1000:
            return "Message must be between 1 and 1000 characters.", 400

        db = get_db()
        receiver = db.execute(
            "SELECT id FROM users WHERE username = ?", (receiver_username,)
        ).fetchone()
        if receiver is None:
            return "Receiver does not exist.", 404
        if receiver["id"] == session["user_id"]:
            return "You cannot send a message to yourself.", 400

        db.execute(
            """INSERT INTO messages (sender_id, receiver_id, content)
               VALUES (?, ?, ?)""",
            (session["user_id"], receiver["id"], content)
        )
        db.commit()
        log_security_event(session["user_id"], "MESSAGE_SENT",
                           f"Message sent to user ID {receiver['id']}")
        flash("Message sent successfully.", "success")
        return redirect(url_for("view_messages"))

    return render_template_string("""
        <h2>Send a Message</h2>
        """ + FLASH_TEMPLATE + """
        <form method="POST">
          <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
          <label>Receiver Username:</label><input type="text" name="receiver" maxlength="30" required>
          <br><br><label>Message:</label><br>
          <textarea name="content" rows="5" cols="40" maxlength="1000" required></textarea>
          <br><br><button type="submit">Send Message</button>
        </form>
        <p><a href="{{ url_for('dashboard') }}">Back to Dashboard</a></p>
    """)


# =========================================================
# VIEW INBOX AND INDIVIDUAL MESSAGE (IDOR PROTECTION)
# =========================================================

@app.route("/view")
@login_required
def view_messages():
    messages = get_db().execute(
        """SELECT messages.id, messages.content, messages.created_at,
                  users.username AS sender
           FROM messages JOIN users ON messages.sender_id = users.id
           WHERE messages.receiver_id = ?
           ORDER BY messages.created_at DESC""",
        (session["user_id"],)
    ).fetchall()
    return render_template_string("""
        <h2>Your Inbox</h2>
        """ + FLASH_TEMPLATE + """
        {% if messages %}
          {% for message in messages %}
            <hr>
            <p><strong>From:</strong> {{ message['sender'] }}</p>
            <p><strong>Message:</strong> {{ message['content'] }}</p>
            <p><strong>Date:</strong> {{ message['created_at'] }}</p>
            <a href="{{ url_for('message_detail', message_id=message['id']) }}">View Message</a>
          {% endfor %}
        {% else %}<p>Your inbox is empty.</p>{% endif %}
        <br><br><a href="{{ url_for('send_message') }}">Send a Message</a>
        <br><br><a href="{{ url_for('dashboard') }}">Back to Dashboard</a>
    """, messages=messages)


@app.route("/view/<int:message_id>")
@login_required
def message_detail(message_id):
    message = get_db().execute(
        """SELECT messages.id, messages.content, messages.created_at,
                  users.username AS sender
           FROM messages JOIN users ON messages.sender_id = users.id
           WHERE messages.id = ? AND messages.receiver_id = ?""",
        (message_id, session["user_id"])
    ).fetchone()
    if message is None:
        log_security_event(session["user_id"], "MESSAGE_ACCESS_DENIED",
                           f"Attempted access to message ID {message_id}")
        return "Message not found.", 404

    return render_template_string("""
        <h2>Message Details</h2>
        <p><strong>From:</strong> {{ message['sender'] }}</p>
        <p><strong>Date:</strong> {{ message['created_at'] }}</p>
        <hr><p><strong>Message:</strong></p>
        <p>{{ message['content'] }}</p>
        <br><a href="{{ url_for('view_messages') }}">Back to Inbox</a>
        <br><br><a href="{{ url_for('dashboard') }}">Dashboard</a>
    """, message=message)


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    db = get_db()
    user_id = session["user_id"]
    db.execute("DELETE FROM active_sessions WHERE session_id = ?",
               (session["session_id"],))
    db.commit()
    log_security_event(user_id, "LOGOUT", "User logged out successfully")
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


# =========================================================
# ERROR HANDLERS
# =========================================================

@app.errorhandler(403)
def forbidden(error):
    return "Access denied. You do not have permission to access this resource.", 403


@app.errorhandler(413)
def request_too_large(error):
    return "Request is too large.", 413


# =========================================================
# RUN APPLICATION
# =========================================================

if __name__ == "__main__":
    with app.app_context():
        init_db()
    # Debug must be disabled for a production deployment.
    app.run(host="127.0.0.1", port=5000, debug=False)
