from flask import (
    Flask, request, g,
    session, redirect, url_for,
    render_template_string
)

import sqlite3
import os
import time
import secrets

from functools import wraps
from datetime import timedelta

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from flask_wtf.csrf import CSRFProtect


# =========================================================
# FLASK CONFIGURATION
# =========================================================

app = Flask(__name__)

# Development key. Set a strong SECRET_KEY environment variable
# before deploying the application.
app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "development-key-change-before-deployment"
)

# Session cookie security
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Keep false for local HTTP development.
# Set COOKIE_SECURE=true when using HTTPS.
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("COOKIE_SECURE", "false").lower() == "true"
)

# Maximum lifetime of the permanent browser session cookie
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)

# Refresh the permanent cookie when the session is modified
app.config["SESSION_REFRESH_EACH_REQUEST"] = True

# Enable CSRF protection for POST requests
csrf = CSRFProtect(app)

# Database location
DATABASE = os.path.join(os.path.dirname(__file__), "messaging.db")

# Inactivity timeout: 30 minutes, measured in seconds
SESSION_TIMEOUT = 30 * 60


# =========================================================
# DATABASE CONNECTION
# =========================================================

def get_db():

    if "db" not in g:

        g.db = sqlite3.connect(DATABASE)

        g.db.row_factory = sqlite3.Row

        g.db.execute("PRAGMA foreign_keys = ON")

    return g.db


# Close database connection after each request
@app.teardown_appcontext
def close_db(error=None):

    db = g.pop("db", None)

    if db is not None:
        db.close()


# =========================================================
# DATABASE INITIALIZATION
# =========================================================

def init_db():

    db = get_db()

    # Users table
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
                CHECK(role IN ('user', 'admin'))
        )
    """)

    # Messages table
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

    # Server-side session activity table
    db.execute("""
        CREATE TABLE IF NOT EXISTS active_sessions (
            session_id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            last_activity REAL NOT NULL,

            FOREIGN KEY(user_id) REFERENCES users(id)
                ON DELETE CASCADE
        )
    """)

    db.commit()


# =========================================================
# AUTHENTICATION AND SESSION PROTECTION
# =========================================================

def login_required(f):

    @wraps(f)
    def decorated_function(*args, **kwargs):

        # Check whether the user has a login session
        if "user_id" not in session or "session_id" not in session:

            session.clear()

            return redirect(url_for("login"))

        db = get_db()

        # Find the session in the database
        active_session = db.execute(
            """
            SELECT user_id, last_activity
            FROM active_sessions
            WHERE session_id = ?
            """,
            (session["session_id"],)
        ).fetchone()

        # Check whether the session exists and belongs to this user
        if (
            active_session is None
            or active_session["user_id"] != session["user_id"]
        ):

            session.clear()

            return redirect(url_for("login"))

        # Check whether the session has been inactive for 30 minutes
        current_time = time.time()

        inactive_time = current_time - active_session["last_activity"]

        if inactive_time > SESSION_TIMEOUT:

            db.execute(
                "DELETE FROM active_sessions WHERE session_id = ?",
                (session["session_id"],)
            )

            db.commit()

            session.clear()

            return redirect(url_for("login"))

        # Update the last activity time
        db.execute(
            """
            UPDATE active_sessions
            SET last_activity = ?
            WHERE session_id = ?
            """,
            (current_time, session["session_id"])
        )

        db.commit()

        return f(*args, **kwargs)

    return decorated_function


# =========================================================
# ADMIN AUTHORIZATION
# =========================================================

def admin_required(f):

    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):

        db = get_db()

        # Retrieve the user's current role from the database
        user = db.execute(
            "SELECT role FROM users WHERE id = ?",
            (session['user_id'],)
        ).fetchone()

        # Deny access if the user does not exist or is not an admin
        if user is None or user['role'] != 'admin':
            return "Access denied. Administrator privileges required.", 403

        return f(*args, **kwargs)

    return decorated_function



# =========================================================
# ADMIN DASHBOARD
# =========================================================

@app.route('/admin')
@admin_required
def admin_dashboard():

    db = get_db()

    # Get dashboard statistics
    total_users = db.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]

    total_admins = db.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'admin'"
    ).fetchone()[0]

    total_messages = db.execute(
        "SELECT COUNT(*) FROM messages"
    ).fetchone()[0]

    # Retrieve all registered users
    users = db.execute(
        """
        SELECT id, username, role
        FROM users
        ORDER BY id
        """
    ).fetchall()

    return render_template_string("""
        <h1>Administrator Dashboard</h1>

        <p>Welcome, {{ username }}!</p>

        <hr>

        <h2>System Statistics</h2>

        <p><strong>Total Users:</strong> {{ total_users }}</p>
        <p><strong>Administrators:</strong> {{ total_admins }}</p>
        <p><strong>Total Messages:</strong> {{ total_messages }}</p>

        <hr>

        <h2>User Management</h2>

        {% for user in users %}

            <h3>{{ user['username'] }}</h3>

            <p>
                <strong>User ID:</strong> {{ user['id'] }}
            </p>

            <p>
                <strong>Current Role:</strong> {{ user['role'] }}
            </p>

            {% if user['id'] != current_user_id %}

                <form method="POST"
                      action="{{ url_for('update_user_role', user_id=user['id']) }}">

                    <input type="hidden"
                           name="csrf_token"
                           value="{{ csrf_token() }}">

                    <label>Change Role:</label>

                    <select name="role">
                        <option value="user"
                            {% if user['role'] == 'user' %}selected{% endif %}>
                            Normal User
                        </option>

                        <option value="admin"
                            {% if user['role'] == 'admin' %}selected{% endif %}>
                            Administrator
                        </option>
                    </select>

                    <button type="submit">Update Role</button>

                </form>

            {% else %}

                <p>You cannot change your own administrator role here.</p>

            {% endif %}

            <hr>

        {% endfor %}

        <p>
            <a href="{{ url_for('dashboard') }}">
                Back to Main Dashboard
            </a>
        </p>

    """,
    username=session['username'],
    total_users=total_users,
    total_admins=total_admins,
    total_messages=total_messages,
    users=users,
    current_user_id=session['user_id']
    )


# =========================================================
# ADMIN USER ROLE MANAGEMENT
# =========================================================

@app.route('/admin/users/<int:user_id>/role', methods=['POST'])
@admin_required
def update_user_role(user_id):

    db = get_db()

    # Prevent administrators from changing their own role
    if user_id == session['user_id']:
        flash("You cannot change your own administrator role.", "error")
        return redirect(url_for('admin_dashboard'))

    # Get the requested role
    new_role = request.form.get('role')

    # Only allow these two roles
    if new_role not in ('user', 'admin'):
        flash("Invalid role selected.", "error")
        return redirect(url_for('admin_dashboard'))

    # Check whether the target user exists
    target_user = db.execute(
        "SELECT id, username, role FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    if target_user is None:
        flash("User not found.", "error")
        return redirect(url_for('admin_dashboard'))

    # Prevent removal of the last administrator
    if target_user['role'] == 'admin' and new_role == 'user':

        admin_count = db.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin'"
        ).fetchone()[0]

        if admin_count <= 1:
            flash(
                "You cannot remove the last administrator.",
                "error"
            )
            return redirect(url_for('admin_dashboard'))

    # Update the user's role
    db.execute(
        "UPDATE users SET role = ? WHERE id = ?",
        (new_role, user_id)
    )

    db.commit()

    flash(
        "User role updated successfully.",
        "success"
    )

    return redirect(url_for('admin_dashboard'))

# =========================================================
# HOME PAGE
# =========================================================

@app.route('/')
def index():

    return """
        <h1>SecureDev Capstone</h1>

        <p>Secure Messaging Application</p>

        <a href="/register">Register</a> |

        <a href="/login">Login</a>
    """


# =========================================================
# USER REGISTRATION
# =========================================================

@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':

        username = request.form.get('username', '').strip()

        password = request.form.get('password', '')

        # Validate username
        if not username or len(username) < 3 or len(username) > 30:

            return "Username must be between 3 and 30 characters.", 400

        if not username.isalnum():

            return "Username must contain only letters and numbers.", 400

        # Validate password
        if len(password) < 8 or len(password) > 128:

            return "Password must be between 8 and 128 characters.", 400

        db = get_db()

        # Check whether username already exists
        existing_user = db.execute(
            "SELECT id FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if existing_user:

            return "Username already exists.", 409

        # Hash password
        password_hash = generate_password_hash(password)

        # Save user to database
        db.execute(
            """
            INSERT INTO users (username, password_hash)
            VALUES (?, ?)
            """,
            (username, password_hash)
        )

        db.commit()

        return redirect(url_for('login'))

    return render_template_string("""
        <h2>Create an Account</h2>

        <form method="POST">

            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            <label>Username:</label>

            <input type="text" name="username" required>

            <br><br>

            <label>Password:</label>

            <input type="password" name="password" required>

            <br><br>

            <button type="submit">Register</button>

        </form>

        <p>
            Already registered?
            <a href="/login">Login</a>
        </p>
    """)


# =========================================================
# USER LOGIN
# =========================================================

@app.route('/login', methods=['GET', 'POST'])
def login():

    if request.method == 'POST':

        username = request.form.get('username', '').strip()

        password = request.form.get('password', '')

        db = get_db()

        # Find user in database
        user = db.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        # Verify password
        if user and check_password_hash(
            user['password_hash'], password
        ):

            # Clear any previous session information
            session.clear()

            # Generate a new unpredictable session identifier
            session_id = secrets.token_urlsafe(32)

            current_time = time.time()

            # Store the session activity record in the database
            db.execute(
                """
                INSERT INTO active_sessions (
                    session_id,
                    user_id,
                    last_activity
                )
                VALUES (?, ?, ?)
                """,
                (session_id, user['id'], current_time)
            )

            db.commit()

            # Make the browser session permanent
            session.permanent = True

            # Store authenticated user information
            session['user_id'] = user['id']

            session['username'] = user['username']

            session['role'] = user['role']

            session['session_id'] = session_id

            return redirect(url_for('dashboard'))

        return "Invalid username or password.", 401

    return render_template_string("""
        <h2>Login</h2>

        <form method="POST">

            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            <label>Username:</label>

            <input type="text" name="username" required>

            <br><br>

            <label>Password:</label>

            <input type="password" name="password" required>

            <br><br>

            <button type="submit">Login</button>

        </form>

        <p>
            Don't have an account?
            <a href="/register">Register</a>
        </p>
    """)


# =========================================================
# USER DASHBOARD
# =========================================================

@app.route('/dashboard')
@login_required
def dashboard():

    return render_template_string("""
        <h1>Welcome, {{ username }}!</h1>

        <p>Your role: {{ role }}</p>

        <p>You have successfully logged in.</p>

        <hr>

        <h2>Messaging System</h2>

        <p>
            <a href="{{ url_for('send_message') }}">
                Send a Message
            </a>
        </p>

        <p>
            <a href="{{ url_for('view_messages') }}">
                View Inbox
            </a>
        </p>

        <hr>

        <form method="POST" action="{{ url_for('logout') }}">

            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            <button type="submit">Logout</button>

        </form>

    """,
    username=session['username'],
    role=session['role']
    )


# =========================================================
# SEND MESSAGE
# =========================================================

@app.route('/send', methods=['GET', 'POST'])
@login_required
def send_message():

    if request.method == 'POST':

        receiver_username = request.form.get(
            'receiver', ''
        ).strip()

        content = request.form.get(
            'content', ''
        ).strip()

        # Validate receiver username
        if not receiver_username or len(receiver_username) > 30:

            return "Invalid receiver username.", 400

        # Validate message content
        if not content or len(content) > 1000:

            return "Message must be between 1 and 1000 characters.", 400

        db = get_db()

        # Find receiver
        receiver = db.execute(
            """
            SELECT id
            FROM users
            WHERE username = ?
            """,
            (receiver_username,)
        ).fetchone()

        if receiver is None:

            return "Receiver does not exist.", 404

        # Prevent users from sending messages to themselves
        if receiver['id'] == session['user_id']:

            return "You cannot send a message to yourself.", 400

        # Save message
        db.execute(
            """
            INSERT INTO messages (
                sender_id,
                receiver_id,
                content
            )
            VALUES (?, ?, ?)
            """,
            (
                session['user_id'],
                receiver['id'],
                content
            )
        )

        db.commit()

        return redirect(url_for('view_messages'))

    return render_template_string("""
        <h2>Send a Message</h2>

        <form method="POST">

            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            <label>Receiver Username:</label>

            <input type="text" name="receiver" required>

            <br><br>

            <label>Message:</label>

            <br>

            <textarea
                name="content"
                rows="5"
                cols="40"
                maxlength="1000"
                required
            ></textarea>

            <br><br>

            <button type="submit">Send Message</button>

        </form>

        <p>
            <a href="{{ url_for('dashboard') }}">
                Back to Dashboard
            </a>
        </p>
    """)


# =========================================================
# VIEW INBOX
# =========================================================

@app.route('/view')
@login_required
def view_messages():

    db = get_db()

    # Retrieve only messages belonging to the logged-in user
    messages = db.execute(
        """
        SELECT
            messages.id,
            messages.content,
            messages.created_at,
            users.username AS sender

        FROM messages

        JOIN users
        ON messages.sender_id = users.id

        WHERE messages.receiver_id = ?

        ORDER BY messages.created_at DESC
        """,
        (session['user_id'],)
    ).fetchall()

    return render_template_string("""
        <h2>Your Inbox</h2>

        {% if messages %}

            {% for message in messages %}

                <hr>

                <p>
                    <strong>From:</strong>
                    {{ message['sender'] }}
                </p>

                <p>
                    <strong>Message:</strong>
                    {{ message['content'] }}
                </p>

                <p>
                    <strong>Date:</strong>
                    {{ message['created_at'] }}
                </p>

                <a href="{{ url_for(
                    'message_detail',
                    message_id=message['id']
                ) }}">
                    View Message
                </a>

            {% endfor %}

        {% else %}

            <p>Your inbox is empty.</p>

        {% endif %}

        <br><br>

        <a href="{{ url_for('send_message') }}">
            Send a Message
        </a>

        <br><br>

        <a href="{{ url_for('dashboard') }}">
            Back to Dashboard
        </a>

    """, messages=messages)


# =========================================================
# VIEW INDIVIDUAL MESSAGE
# =========================================================

@app.route('/view/<int:message_id>')
@login_required
def message_detail(message_id):

    db = get_db()

    # Retrieve message only if it belongs to the logged-in user
    message = db.execute(
        """
        SELECT
            messages.id,
            messages.content,
            messages.created_at,
            users.username AS sender

        FROM messages

        JOIN users
        ON messages.sender_id = users.id

        WHERE messages.id = ?

        AND messages.receiver_id = ?
        """,
        (
            message_id,
            session['user_id']
        )
    ).fetchone()

    # Prevent unauthorized message access (IDOR protection)
    if message is None:

        return "Message not found.", 404

    return render_template_string("""
        <h2>Message Details</h2>

        <p>
            <strong>From:</strong>
            {{ message['sender'] }}
        </p>

        <p>
            <strong>Date:</strong>
            {{ message['created_at'] }}
        </p>

        <hr>

        <p>
            <strong>Message:</strong>
        </p>

        <p>{{ message['content'] }}</p>

        <br>

        <a href="{{ url_for('view_messages') }}">
            Back to Inbox
        </a>

        <br><br>

        <a href="{{ url_for('dashboard') }}">
            Dashboard
        </a>

    """, message=message)


# =========================================================
# LOGOUT
# =========================================================

@app.route('/logout', methods=['POST'])
@login_required
def logout():

    db = get_db()

    # Remove the server-side session record
    db.execute(
        "DELETE FROM active_sessions WHERE session_id = ?",
        (session['session_id'],)
    )

    db.commit()

    # Clear browser session information
    session.clear()

    return redirect(url_for('index'))


# =========================================================
# RUN APPLICATION
# =========================================================

if __name__ == '__main__':

    with app.app_context():

        init_db()

    app.run(debug=True, port=5000)