
# =====================================================
# AI APPROVAL MANAGEMENT SYSTEM
# PART 1 - PROJECT SETUP AND DATABASE
# =====================================================

import os
import sqlite3
import secrets
import json
import re
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, request, redirect, url_for,
    session, render_template_string, flash,
    jsonify
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


# -------------------------------
# 1. FLASK APPLICATION
# -------------------------------

app = Flask(__name__)

app.secret_key = secrets.token_hex(32)

DB_NAME = "approval_system_new.db"

ROLES = ["Employee", "Manager", "Approver", "HR", "Admin"]

REQUEST_TYPES = [
    "Leave Request",
    "Permission Request",
    "Expense Approval",
    "Purchase Order"
]


# -------------------------------
# 2. DATE AND DATABASE HELPERS
# -------------------------------

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    db = sqlite3.connect(DB_NAME)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


# -------------------------------
# 3. CREATE DATABASE TABLES
# -------------------------------

def init_db():

    db = get_db()

    db.executescript("""

    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'Employee',
        department TEXT DEFAULT '',
        phone TEXT DEFAULT '',
        active INTEGER DEFAULT 1,
        created_at TEXT
    );

    CREATE TABLE IF NOT EXISTS requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        employee_name TEXT,
        request_type TEXT NOT NULL,
        reason TEXT NOT NULL,
        amount REAL DEFAULT 0,
        priority TEXT DEFAULT 'Normal',
        risk_level TEXT DEFAULT 'Low',
        ai_suggestion TEXT DEFAULT '',
        anomaly_flag INTEGER DEFAULT 0,
        compliance_status TEXT DEFAULT 'Pending',
        status TEXT DEFAULT 'Pending',
        current_level INTEGER DEFAULT 1,
        created_at TEXT,
        updated_at TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS approval_steps (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id INTEGER NOT NULL,
        approver_role TEXT,
        approver_id INTEGER,
        level INTEGER DEFAULT 1,
        status TEXT DEFAULT 'Pending',
        comments TEXT DEFAULT '',
        decided_at TEXT,
        FOREIGN KEY(request_id) REFERENCES requests(id),
        FOREIGN KEY(approver_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id INTEGER NOT NULL,
        approver_id INTEGER,
        approver TEXT,
        decision TEXT,
        comments TEXT DEFAULT '',
        decided_at TEXT,
        FOREIGN KEY(request_id) REFERENCES requests(id),
        FOREIGN KEY(approver_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS policies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        policy_name TEXT UNIQUE NOT NULL,
        request_type TEXT,
        max_amount REAL DEFAULT 0,
        auto_approval INTEGER DEFAULT 0,
        description TEXT DEFAULT '',
        active INTEGER DEFAULT 1,
        created_at TEXT
    );

    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        message TEXT NOT NULL,
        is_read INTEGER DEFAULT 0,
        created_at TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT NOT NULL,
        details TEXT DEFAULT '',
        created_at TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    """)

    # Default admin account

    admin = db.execute(
        "SELECT id FROM users WHERE username = ?",
        ("admin",)
    ).fetchone()

    if not admin:

        db.execute("""
            INSERT INTO users
            (name, username, email, password, role,
             department, active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            "System Administrator",
            "admin",
            "admin@example.com",
            generate_password_hash("admin123"),
            "Admin",
            "Administration",
            1,
            now()
        ))

    # Default approval policies

    default_policies = [
        (
            "Leave Policy",
            "Leave Request",
            0,
            0,
            "Leave requests require approval."
        ),
        (
            "Permission Policy",
            "Permission Request",
            0,
            0,
            "Permission requests require approval."
        ),
        (
            "Expense Policy",
            "Expense Approval",
            1000,
            1,
            "Low-value expenses may qualify for auto approval."
        ),
        (
            "Purchase Policy",
            "Purchase Order",
            500,
            0,
            "Purchase orders require approval."
        )
    ]

    for policy in default_policies:

        db.execute("""
            INSERT OR IGNORE INTO policies
            (policy_name, request_type, max_amount,
             auto_approval, description, active, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?)
        """, (
            policy[0],
            policy[1],
            policy[2],
            policy[3],
            policy[4],
            now()
        ))

    db.commit()
    db.close()


# -------------------------------
# 4. USER MANAGEMENT HELPERS
# -------------------------------

def get_user_by_id(user_id):

    db = get_db()

    user = db.execute("""
        SELECT * FROM users
        WHERE id = ? AND active = 1
    """, (user_id,)).fetchone()

    db.close()

    return user


def get_current_user():

    user_id = session.get("user_id")

    if not user_id:
        return None

    return get_user_by_id(user_id)


def create_user(name, username, email, password,
                role="Employee", department=""):

    if role not in ROLES:
        return False, "Invalid user role."

    if not name or not username or not email or not password:
        return False, "All required fields must be filled."

    if len(password) < 6:
        return False, "Password must contain at least 6 characters."

    db = get_db()

    try:

        db.execute("""
            INSERT INTO users
            (name, username, email, password,
             role, department, active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
        """, (
            name.strip(),
            username.strip(),
            email.strip().lower(),
            generate_password_hash(password),
            role,
            department.strip(),
            now()
        ))

        db.commit()

        return True, "User created successfully."

    except sqlite3.IntegrityError:

        return False, "Username or email already exists."

    finally:

        db.close()


# -------------------------------
# 5. LOGIN SECURITY DECORATORS
# -------------------------------

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if not session.get("user_id"):
            return redirect(url_for("login"))

        user = get_current_user()

        if not user:
            session.clear()
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


def role_required(*allowed_roles):

    def decorator(function):

        @wraps(function)
        @login_required
        def wrapper(*args, **kwargs):

            user = get_current_user()

            if not user or user["role"] not in allowed_roles:
                return "Access Denied: You do not have permission.", 403

            return function(*args, **kwargs)

        return wrapper

    return decorator


# -------------------------------
# 6. AUDIT LOGGING
# -------------------------------

def log_action(user_id, action, details=""):

    db = get_db()

    db.execute("""
        INSERT INTO audit_logs
        (user_id, action, details, created_at)
        VALUES (?, ?, ?, ?)
    """, (
        user_id,
        action,
        details,
        now()
    ))

    db.commit()
    db.close()


# -------------------------------
# 7. NOTIFICATION HELPER
# -------------------------------

def notify_user(user_id, message):

    db = get_db()

    db.execute("""
        INSERT INTO notifications
        (user_id, message, is_read, created_at)
        VALUES (?, ?, 0, ?)
    """, (
        user_id,
        message,
        now()
    ))

    db.commit()
    db.close()


# -------------------------------
# 8. GENERAL SECURITY HELPERS
# -------------------------------

def valid_email(email):

    pattern = r"^[\w\.-]+@[\w\.-]+\.\w+$"

    return bool(re.match(pattern, email))


def safe_amount(value):

    try:

        amount = float(value)

        if amount < 0:
            return None

        return amount

    except (ValueError, TypeError):

        return None


# -------------------------------
# PART 1 COMPLETED
# More features will be added below.
# =====================================================

# =====================================================
# PART 2 - REGISTRATION, LOGIN AND USER MANAGEMENT
# =====================================================

# -------------------------------
# 1. HOME PAGE
# -------------------------------

@app.route("/")
def home():

    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>AI Approval System</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                text-align: center;
                padding: 50px 15px;
            }
            .box {
                background: white;
                padding: 30px;
                max-width: 500px;
                margin: auto;
                border-radius: 12px;
                box-shadow: 0 3px 12px #ccc;
            }
            a {
                display: inline-block;
                padding: 12px 20px;
                margin: 10px;
                background: #2563eb;
                color: white;
                text-decoration: none;
                border-radius: 6px;
            }
        </style>
    </head>
    <body>
        <div class="box">
            <h1>AI Approval Management System</h1>
            <p>Smart Request and Approval Management</p>
            <a href="/login">Login</a>
            <a href="/register">Register</a>
        </div>
    </body>
    </html>
    """)


# -------------------------------
# 2. REGISTRATION
# -------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    message = ""

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        department = request.form.get("department", "").strip()

        if not valid_email(email):

            message = "Please enter a valid email address."

        else:

            success, message = create_user(
                name,
                username,
                email,
                password,
                "Employee",
                department
            )

            if success:

                return redirect(url_for("login"))

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Register</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 25px 12px;
            }
            .box {
                background: white;
                padding: 25px;
                max-width: 420px;
                margin: auto;
                border-radius: 12px;
            }
            input {
                width: 95%;
                padding: 11px;
                margin: 8px 0;
                border: 1px solid #ccc;
                border-radius: 5px;
            }
            button {
                background: #2563eb;
                color: white;
                padding: 12px;
                border: none;
                width: 100%;
                border-radius: 5px;
            }
            .error { color: red; }
        </style>
    </head>
    <body>
        <div class="box">
            <h2>Create Employee Account</h2>
            <p class="error">{{ message }}</p>

            <form method="POST">
                <input name="name" placeholder="Full Name" required>
                <input name="username" placeholder="Username" required>
                <input name="email" type="email" placeholder="Email" required>
                <input name="password" type="password"
                       placeholder="Password (minimum 6 characters)" required>
                <input name="department" placeholder="Department">

                <button type="submit">Register</button>
            </form>

            <p>Already have an account?
            <a href="/login">Login</a></p>
        </div>
    </body>
    </html>
    """, message=message)


# -------------------------------
# 3. LOGIN
# -------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    message = ""

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()

        user = db.execute("""
            SELECT * FROM users
            WHERE username = ? AND active = 1
        """, (username,)).fetchone()

        db.close()

        if user and check_password_hash(
            user["password"], password
        ):

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            log_action(
                user["id"],
                "LOGIN",
                "User logged in successfully"
            )

            return redirect(url_for("dashboard"))

        else:

            message = "Invalid username or password."

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Login</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 30px 12px;
            }
            .box {
                background: white;
                padding: 25px;
                max-width: 400px;
                margin: auto;
                border-radius: 12px;
            }
            input {
                width: 95%;
                padding: 12px;
                margin: 10px 0;
                border: 1px solid #ccc;
                border-radius: 5px;
            }
            button {
                background: #2563eb;
                color: white;
                padding: 12px;
                border: none;
                width: 100%;
                border-radius: 5px;
            }
            .error { color: red; }
        </style>
    </head>
    <body>
        <div class="box">
            <h2>User Login</h2>
            <p class="error">{{ message }}</p>

            <form method="POST">
                <input name="username" placeholder="Username" required>
                <input name="password" type="password"
                       placeholder="Password" required>
                <button type="submit">Login</button>
            </form>

            <p>New user? <a href="/register">Register</a></p>
        </div>
    </body>
    </html>
    """, message=message)


# -------------------------------
# 4. ROLE BASED DASHBOARD
# -------------------------------

@app.route("/dashboard")
@login_required
def dashboard():

    user = get_current_user()

    role = user["role"]

    if role == "Admin":
        return redirect(url_for("admin_dashboard"))

    if role in ["Manager", "Approver", "HR"]:
        return redirect(url_for("manager_dashboard"))

    return redirect(url_for("employee_dashboard"))


# -------------------------------
# 5. EMPLOYEE DASHBOARD
# -------------------------------

@app.route("/employee")
@login_required
def employee_dashboard():

    user = get_current_user()

    if user["role"] != "Employee":
        return redirect(url_for("dashboard"))

    db = get_db()

    requests_list = db.execute("""
        SELECT * FROM requests
        WHERE user_id = ?
        ORDER BY id DESC
    """, (user["id"],)).fetchall()

    db.close()

    return render_template_string("""
    <html>
    <head>
        <title>Employee Dashboard</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body { font-family: Arial; background: #f1f5f9; padding: 20px; }
            .card { background: white; padding: 20px; border-radius: 10px; }
            a { color: #2563eb; margin-right: 12px; }
            table { width: 100%; border-collapse: collapse; }
            td, th { padding: 9px; border-bottom: 1px solid #ddd; }
        </style>
    </head>
    <body>
        <div class="card">
            <h2>Welcome, {{ user.name }}</h2>
            <p>Role: {{ user.role }}</p>

            <a href="/request">Submit Request</a>
            <a href="/my_requests">My Requests</a>
            <a href="/notifications">Notifications</a>
            <a href="/profile">My Profile</a>
            <a href="/logout">Logout</a>

            <h3>My Recent Requests</h3>

            <table>
                <tr>
                    <th>ID</th>
                    <th>Type</th>
                    <th>Status</th>
                    <th>Risk</th>
                </tr>

                {% for r in requests_list %}
                <tr>
                    <td>{{ r.id }}</td>
                    <td>{{ r.request_type }}</td>
                    <td>{{ r.status }}</td>
                    <td>{{ r.risk_level }}</td>
                </tr>
                {% endfor %}
            </table>
        </div>
    </body>
    </html>
    """, user=user, requests_list=requests_list)


# -------------------------------
# 6. MANAGER DASHBOARD
# -------------------------------

@app.route("/manager")
@login_required
@role_required("Manager", "Approver", "HR")
def manager_dashboard():

    user = get_current_user()

    db = get_db()

    pending = db.execute("""
        SELECT COUNT(*) AS total FROM requests
        WHERE status = 'Pending'
    """).fetchone()["total"]

    total = db.execute("""
        SELECT COUNT(*) AS total FROM requests
    """).fetchone()["total"]

    db.close()

    return render_template_string("""
    <html>
    <head>
        <title>Manager Dashboard</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body { font-family: Arial; background: #f1f5f9; padding: 20px; }
            .card { background: white; padding: 20px; border-radius: 10px; }
            a { display: inline-block; margin: 10px; color: #2563eb; }
        </style>
    </head>
    <body>
        <div class="card">
            <h2>Manager Dashboard</h2>
            <h3>Welcome {{ user.name }}</h3>

            <p>Pending Requests: {{ pending }}</p>
            <p>Total Requests: {{ total }}</p>

            <a href="/approvals">Review Approvals</a>
            <a href="/notifications">Notifications</a>
            <a href="/profile">My Profile</a>
            <a href="/logout">Logout</a>
        </div>
    </body>
    </html>
    """, user=user, pending=pending, total=total)


# -------------------------------
# 7. PROFILE PAGE
# -------------------------------

@app.route("/profile")
@login_required
def profile():

    user = get_current_user()

    return render_template_string("""
    <html>
    <head>
        <title>My Profile</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
    </head>
    <body style="font-family:Arial;background:#f1f5f9;padding:20px">

        <h2>My Profile</h2>

        <div style="background:white;padding:20px;border-radius:10px">
            <p><b>Name:</b> {{ user.name }}</p>
            <p><b>Username:</b> {{ user.username }}</p>
            <p><b>Email:</b> {{ user.email }}</p>
            <p><b>Role:</b> {{ user.role }}</p>
            <p><b>Department:</b> {{ user.department }}</p>
            <p><b>Account Status:</b>
                {{ "Active" if user.active else "Inactive" }}
            </p>
        </div>

        <p><a href="/dashboard">Back to Dashboard</a></p>

    </body>
    </html>
    """, user=user)


# -------------------------------
# 8. LOGOUT
# -------------------------------

@app.route("/logout")
@login_required
def logout():

    user_id = session.get("user_id")

    log_action(
        user_id,
        "LOGOUT",
        "User logged out"
    )

    session.clear()

    return redirect(url_for("home"))


# =====================================================
# PART 2 COMPLETED
# =====================================================

# =====================================================
# PART 3 - REQUEST SUBMISSION AND TRACKING
# =====================================================


# -------------------------------
# 1. SUBMIT NEW REQUEST
# -------------------------------

@app.route("/request", methods=["GET", "POST"])
@login_required
def submit_request():

    user = get_current_user()
    message = ""

    if request.method == "POST":

        request_type = request.form.get("request_type", "").strip()
        reason = request.form.get("reason", "").strip()
        amount = safe_amount(request.form.get("amount", "0"))

        if request_type not in REQUEST_TYPES:
            message = "Please select a valid request type."

        elif not reason:
            message = "Please enter the request reason."

        elif amount is None:
            message = "Please enter a valid amount."

        else:

            db = get_db()

            db.execute("""
                INSERT INTO requests
                (
                    user_id,
                    employee_name,
                    request_type,
                    reason,
                    amount,
                    priority,
                    risk_level,
                    ai_suggestion,
                    anomaly_flag,
                    compliance_status,
                    status,
                    current_level,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                user["id"],
                user["name"],
                request_type,
                reason,
                amount,
                "Normal",
                "Low",
                "AI analysis pending.",
                0,
                "Pending",
                "Pending",
                1,
                now(),
                now()
            ))

            request_id = db.execute(
                "SELECT last_insert_rowid()"
            ).fetchone()[0]

            db.commit()
            db.close()

            log_action(
                user["id"],
                "REQUEST_SUBMITTED",
                "Request ID: " + str(request_id)
            )

            notify_user(
                user["id"],
                "Your request #" + str(request_id) +
                " has been submitted successfully."
            )

            return redirect(url_for(
                "request_details",
                request_id=request_id
            ))

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Submit Request</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">

        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 20px 12px;
            }

            .box {
                max-width: 500px;
                margin: auto;
                background: white;
                padding: 25px;
                border-radius: 12px;
                box-shadow: 0 3px 12px #ccc;
            }

            input, select, textarea {
                width: 95%;
                padding: 12px;
                margin: 8px 0;
                border: 1px solid #ccc;
                border-radius: 6px;
            }

            textarea {
                height: 100px;
            }

            button {
                width: 100%;
                padding: 13px;
                background: #2563eb;
                color: white;
                border: none;
                border-radius: 6px;
                cursor: pointer;
            }

            .error {
                color: red;
            }

            a {
                color: #2563eb;
            }
        </style>
    </head>

    <body>

        <div class="box">

            <h2>Submit Approval Request</h2>

            <p>Employee Name: <b>{{ user.name }}</b></p>

            <p class="error">{{ message }}</p>

            <form method="POST">

                <label>Request Type</label>

                <select name="request_type" required>
                    <option value="">Select Request Type</option>

                    {% for item in request_types %}
                    <option value="{{ item }}">{{ item }}</option>
                    {% endfor %}

                </select>

                <label>Amount (Enter 0 if not applicable)</label>

                <input
                    type="number"
                    name="amount"
                    min="0"
                    step="0.01"
                    value="0"
                    required
                >

                <label>Reason for Request</label>

                <textarea
                    name="reason"
                    placeholder="Enter your request reason..."
                    required
                ></textarea>

                <button type="submit">
                    Submit Request
                </button>

            </form>

            <p>
                <a href="/dashboard">Back to Dashboard</a>
            </p>

        </div>

    </body>
    </html>
    """,
    user=user,
    message=message,
    request_types=REQUEST_TYPES
    )


# -------------------------------
# 2. MY REQUESTS PAGE
# -------------------------------

@app.route("/my_requests")
@login_required
def my_requests():

    user = get_current_user()

    db = get_db()

    requests_list = db.execute("""
        SELECT * FROM requests
        WHERE user_id = ?
        ORDER BY id DESC
    """, (user["id"],)).fetchall()

    db.close()

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>My Requests</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">

        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 20px;
            }

            .box {
                background: white;
                padding: 20px;
                border-radius: 10px;
                overflow-x: auto;
            }

            table {
                width: 100%;
                border-collapse: collapse;
                min-width: 650px;
            }

            th, td {
                padding: 12px;
                border-bottom: 1px solid #ddd;
                text-align: left;
            }

            th {
                background: #2563eb;
                color: white;
            }

            a {
                color: #2563eb;
            }
        </style>
    </head>

    <body>

        <div class="box">

            <h2>My Submitted Requests</h2>

            <p>Employee: {{ user.name }}</p>

            <a href="/request">Submit New Request</a> |
            <a href="/dashboard">Dashboard</a>

            <br><br>

            <table>

                <tr>
                    <th>ID</th>
                    <th>Request Type</th>
                    <th>Amount</th>
                    <th>Priority</th>
                    <th>Risk</th>
                    <th>Status</th>
                    <th>Details</th>
                </tr>

                {% for r in requests_list %}

                <tr>
                    <td>{{ r.id }}</td>
                    <td>{{ r.request_type }}</td>
                    <td>{{ r.amount }}</td>
                    <td>{{ r.priority }}</td>
                    <td>{{ r.risk_level }}</td>
                    <td>{{ r.status }}</td>

                    <td>
                        <a href="/request/{{ r.id }}">
                            View
                        </a>
                    </td>
                </tr>

                {% else %}

                <tr>
                    <td colspan="7">
                        No requests submitted yet.
                    </td>
                </tr>

                {% endfor %}

            </table>

        </div>

    </body>
    </html>
    """,
    user=user,
    requests_list=requests_list
    )


# -------------------------------
# 3. REQUEST DETAILS PAGE
# -------------------------------

@app.route("/request/<int:request_id>")
@login_required
def request_details(request_id):

    user = get_current_user()

    db = get_db()

    item = db.execute("""
        SELECT * FROM requests
        WHERE id = ?
    """, (request_id,)).fetchone()

    db.close()

    if not item:
        return "Request not found.", 404

    # Employees can only view their own requests.
    if user["role"] == "Employee" and item["user_id"] != user["id"]:
        return "Access Denied.", 403

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Request Details</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">

        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 20px;
            }

            .box {
                max-width: 550px;
                margin: auto;
                background: white;
                padding: 25px;
                border-radius: 12px;
            }

            .item {
                padding: 10px;
                border-bottom: 1px solid #ddd;
            }

            a {
                color: #2563eb;
            }
        </style>
    </head>

    <body>

        <div class="box">

            <h2>Request Details</h2>

            <div class="item">
                <b>Request ID:</b> {{ item.id }}
            </div>

            <div class="item">
                <b>Employee:</b> {{ item.employee_name }}
            </div>

            <div class="item">
                <b>Request Type:</b> {{ item.request_type }}
            </div>

            <div class="item">
                <b>Reason:</b> {{ item.reason }}
            </div>

            <div class="item">
                <b>Amount:</b> {{ item.amount }}
            </div>

            <div class="item">
                <b>Priority:</b> {{ item.priority }}
            </div>

            <div class="item">
                <b>Risk Level:</b> {{ item.risk_level }}
            </div>

            <div class="item">
                <b>AI Suggestion:</b> {{ item.ai_suggestion }}
            </div>

            <div class="item">
                <b>Approval Status:</b> {{ item.status }}
            </div>

            <div class="item">
                <b>Submitted At:</b> {{ item.created_at }}
            </div>

            <br>

            <a href="/my_requests">My Requests</a> |
            <a href="/dashboard">Dashboard</a>

        </div>

    </body>
    </html>
    """, item=item)


# -------------------------------
# 4. REQUEST STATUS SUMMARY
# -------------------------------

@app.route("/request_status")
@login_required
def request_status():

    user = get_current_user()

    db = get_db()

    if user["role"] == "Employee":

        summary = db.execute("""
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status='Pending' THEN 1 ELSE 0 END) AS pending,
                SUM(CASE WHEN status='Approved' THEN 1 ELSE 0 END) AS approved,
                SUM(CASE WHEN status='Rejected' THEN 1 ELSE 0 END) AS rejected
            FROM requests
            WHERE user_id = ?
        """, (user["id"],)).fetchone()

    else:

        summary = db.execute("""
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status='Pending' THEN 1 ELSE 0 END) AS pending,
                SUM(CASE WHEN status='Approved' THEN 1 ELSE 0 END) AS approved,
                SUM(CASE WHEN status='Rejected' THEN 1 ELSE 0 END) AS rejected
            FROM requests
        """).fetchone()

    db.close()

    return render_template_string("""
    <html>
    <head>
        <title>Request Status</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
    </head>

    <body style="font-family:Arial;background:#eef2f7;padding:20px">

        <h2>Request Status Summary</h2>

        <div style="background:white;padding:20px;border-radius:10px">

            <p>Total Requests: {{ summary.total or 0 }}</p>
            <p>Pending: {{ summary.pending or 0 }}</p>
            <p>Approved: {{ summary.approved or 0 }}</p>
            <p>Rejected: {{ summary.rejected or 0 }}</p>

            <a href="/dashboard">Back to Dashboard</a>

        </div>

    </body>
    </html>
    """, summary=summary)


# =====================================================
# PART 3 COMPLETED
# =====================================================

# =====================================================
# PART 4 - AI COMPONENTS
# =====================================================


# -------------------------------
# 1. NLP KEYWORD EXTRACTION
# -------------------------------

def extract_keywords(reason):

    words = re.findall(r"[a-zA-Z]+", reason.lower())

    stop_words = {
        "the", "is", "a", "an", "and", "or",
        "to", "for", "of", "in", "on", "i",
        "my", "me", "please", "need", "want",
        "because", "this", "that", "with"
    }

    keywords = [
        word for word in words
        if word not in stop_words and len(word) > 2
    ]

    return list(dict.fromkeys(keywords))[:10]


# -------------------------------
# 2. AI DECISION SUPPORT
# -------------------------------

def analyze_request(request_type, reason, amount):

    reason_lower = reason.lower()

    keywords = extract_keywords(reason)

    risk_score = 0
    priority = "Normal"
    flags = []

    suggestion = "Manual review recommended."

    # Request type analysis

    if request_type == "Expense Approval":

        if amount > 10000:
            risk_score += 3
            flags.append("High expense amount")

        elif amount > 5000:
            risk_score += 2
            flags.append("Medium expense amount")

    elif request_type == "Purchase Order":

        if amount > 20000:
            risk_score += 3
            flags.append("High purchase amount")

        elif amount > 5000:
            risk_score += 2
            flags.append("Purchase amount requires review")

    # NLP urgency analysis

    urgent_words = [
        "urgent", "emergency", "immediately",
        "critical", "asap"
    ]

    for word in urgent_words:

        if word in reason_lower:

            priority = "High"
            flags.append("Urgent language detected")
            break

    # Suspicious keyword analysis

    suspicious_words = [
        "fake", "fraud", "duplicate",
        "unauthorized", "bypass"
    ]

    for word in suspicious_words:

        if word in reason_lower:

            risk_score += 3
            flags.append("Suspicious keyword detected")
            break

    # Missing explanation

    if len(reason.split()) < 3:

        risk_score += 1
        flags.append("Insufficient request explanation")

    # Historical request analysis

    db = get_db()

    history = db.execute("""
        SELECT COUNT(*) AS total
        FROM requests
        WHERE user_id = (
            SELECT id FROM users
            WHERE id = ?
        )
        AND created_at >= ?
    """, (
        session.get("user_id"),
        (datetime.now() - timedelta(days=1)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    )).fetchone()

    db.close()

    if history and history["total"] >= 5:

        risk_score += 2
        flags.append("High number of recent requests")

    # Risk classification

    if risk_score >= 4:

        risk = "High"
        suggestion = "Manual verification required."

    elif risk_score >= 2:

        risk = "Medium"
        suggestion = "Manager review recommended."

    else:

        risk = "Low"
        suggestion = "Low risk. Eligible for routine approval review."

    if priority == "High":
        suggestion += " Urgent request: review promptly."

    return {
        "priority": priority,
        "risk": risk,
        "risk_score": risk_score,
        "suggestion": suggestion,
        "flags": flags,
        "keywords": keywords
    }


# -------------------------------
# 3. ANOMALY DETECTION
# -------------------------------

def detect_anomaly(user_id, request_type, amount):

    anomalies = []

    db = get_db()

    # Check similar requests submitted recently

    duplicate = db.execute("""
        SELECT COUNT(*) AS total
        FROM requests
        WHERE user_id = ?
        AND request_type = ?
        AND amount = ?
        AND created_at >= ?
    """, (
        user_id,
        request_type,
        amount,
        (datetime.now() - timedelta(days=7)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    )).fetchone()

    # Check recent request volume

    recent = db.execute("""
        SELECT COUNT(*) AS total
        FROM requests
        WHERE user_id = ?
        AND created_at >= ?
    """, (
        user_id,
        (datetime.now() - timedelta(hours=24)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    )).fetchone()

    db.close()

    if duplicate and duplicate["total"] > 0:
        anomalies.append("Possible duplicate request")

    if recent and recent["total"] >= 5:
        anomalies.append("Unusually high request frequency")

    if amount > 50000:
        anomalies.append("Unusually high request amount")

    return anomalies


# -------------------------------
# 4. PREDICTIVE ANALYTICS
# -------------------------------

def predict_approval_delay(request_type, risk):

    db = get_db()

    history = db.execute("""
        SELECT
            AVG(
                julianday(a.decided_at) -
                julianday(r.created_at)
            ) * 24 AS avg_hours
        FROM requests r
        JOIN approvals a
        ON r.id = a.request_id
        WHERE r.request_type = ?
        AND a.decision = 'Approved'
        AND a.decided_at IS NOT NULL
    """, (request_type,)).fetchone()

    db.close()

    average_hours = (
        history["avg_hours"] if history and
        history["avg_hours"] is not None else None
    )

    if average_hours is None:

        prediction = "Insufficient historical data."

    elif average_hours > 48:

        prediction = "Approval may take more than 48 hours."

    elif average_hours > 24:

        prediction = "Approval may take 24 to 48 hours."

    else:

        prediction = "Approval is usually completed within 24 hours."

    if risk == "High":

        prediction += " High-risk requests may take longer."

    return prediction


# -------------------------------
# 5. COMPLETE AI ANALYSIS
# -------------------------------

def complete_ai_analysis(user_id, request_type, reason, amount):

    analysis = analyze_request(
        request_type,
        reason,
        amount
    )

    anomalies = detect_anomaly(
        user_id,
        request_type,
        amount
    )

    if anomalies:

        analysis["risk"] = "High"
        analysis["suggestion"] = (
            "Anomaly detected. Manual verification required."
        )

    analysis["anomalies"] = anomalies

    analysis["prediction"] = predict_approval_delay(
        request_type,
        analysis["risk"]
    )

    return analysis


# -------------------------------
# 6. AI ANALYSIS PAGE
# -------------------------------

@app.route("/ai_analysis/<int:request_id>")
@login_required
def ai_analysis_page(request_id):

    user = get_current_user()

    db = get_db()

    item = db.execute("""
        SELECT * FROM requests
        WHERE id = ?
    """, (request_id,)).fetchone()

    db.close()

    if not item:
        return "Request not found.", 404

    if user["role"] == "Employee" and item["user_id"] != user["id"]:
        return "Access Denied.", 403

    analysis = complete_ai_analysis(
        item["user_id"],
        item["request_type"],
        item["reason"],
        item["amount"]
    )

    return render_template_string("""
    <html>
    <head>
        <title>AI Analysis</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 20px;
            }

            .box {
                background: white;
                max-width: 600px;
                margin: auto;
                padding: 22px;
                border-radius: 12px;
            }

            .item {
                padding: 12px;
                border-bottom: 1px solid #ddd;
            }

            .risk {
                color: #dc2626;
                font-weight: bold;
            }

            a {
                color: #2563eb;
            }
        </style>
    </head>

    <body>

        <div class="box">

            <h2>AI Request Analysis</h2>

            <div class="item">
                <b>Request ID:</b> {{ item.id }}
            </div>

            <div class="item">
                <b>Request Type:</b> {{ item.request_type }}
            </div>

            <div class="item">
                <b>Risk Level:</b>
                <span class="risk">{{ analysis.risk }}</span>
            </div>

            <div class="item">
                <b>Risk Score:</b> {{ analysis.risk_score }}
            </div>

            <div class="item">
                <b>Priority:</b> {{ analysis.priority }}
            </div>

            <div class="item">
                <b>AI Suggestion:</b>
                {{ analysis.suggestion }}
            </div>

            <div class="item">
                <b>NLP Keywords:</b>
                {{ analysis.keywords | join(", ") }}
            </div>

            <div class="item">
                <b>Anomaly Detection:</b>

                {% if analysis.anomalies %}
                    <ul>
                    {% for a in analysis.anomalies %}
                        <li>{{ a }}</li>
                    {% endfor %}
                    </ul>
                {% else %}
                    No anomaly detected.
                {% endif %}
            </div>

            <div class="item">
                <b>Approval Prediction:</b>
                {{ analysis.prediction }}
            </div>

            <p>
                <a href="/request/{{ item.id }}">Request Details</a>
                |
                <a href="/dashboard">Dashboard</a>
            </p>

        </div>

    </body>
    </html>
    """, item=item, analysis=analysis)


# =====================================================
# PART 4 COMPLETED
# =====================================================

# =====================================================
# PART 5 - APPROVAL WORKFLOW & NOTIFICATIONS
# =====================================================


# -------------------------------
# 1. CREATE APPROVAL WORKFLOW
# -------------------------------

def create_approval_workflow(request_id, request_type):

    db = get_db()

    roles = ["Manager", "Approver", "HR"]

    for level, role in enumerate(roles, start=1):

        db.execute("""
            INSERT INTO approval_steps
            (request_id, approver_role, approver_id,
             level, status)
            VALUES (?, ?, NULL, ?, 'Pending')
        """, (request_id, role, level))

    db.commit()
    db.close()


# -------------------------------
# 2. GET NEXT APPROVER
# -------------------------------

def get_next_approval(request_id):

    db = get_db()

    step = db.execute("""
        SELECT * FROM approval_steps
        WHERE request_id = ?
        AND status = 'Pending'
        ORDER BY level ASC
        LIMIT 1
    """, (request_id,)).fetchone()

    db.close()

    return step


# -------------------------------
# 3. AUTOMATIC APPROVAL CHECK
# -------------------------------

def check_auto_approval(request_id):

    db = get_db()

    item = db.execute("""
        SELECT * FROM requests
        WHERE id = ?
    """, (request_id,)).fetchone()

    if not item:
        db.close()
        return False

    policy = db.execute("""
        SELECT * FROM policies
        WHERE request_type = ?
        AND active = 1
        LIMIT 1
    """, (item["request_type"],)).fetchone()

    db.close()

    if not policy:
        return False

    if not policy["auto_approval"]:
        return False

    if item["risk_level"] != "Low":
        return False

    if item["compliance_status"] != "Pending":
        return False

    if item["request_type"] in [
        "Expense Approval", "Purchase Order"
    ]:
        if item["amount"] > policy["max_amount"]:
            return False

    db = get_db()

    db.execute("""
        UPDATE requests
        SET status = 'Approved',
            compliance_status = 'Passed',
            updated_at = ?
        WHERE id = ?
    """, (now(), request_id))

    db.execute("""
        UPDATE approval_steps
        SET status = 'Auto Approved',
            comments = 'Automatically approved by policy.'
        WHERE request_id = ?
        AND status = 'Pending'
    """, (request_id,))

    db.commit()
    db.close()

    return True


# -------------------------------
# 4. APPROVAL PAGE
# -------------------------------

@app.route("/approvals")
@login_required
@role_required("Manager", "Approver", "HR", "Admin")
def approvals_page():

    user = get_current_user()

    db = get_db()

    if user["role"] == "Admin":

        items = db.execute("""
            SELECT r.*, u.name AS requester
            FROM requests r
            JOIN users u ON u.id = r.user_id
            WHERE r.status = 'Pending'
            ORDER BY r.created_at ASC
        """).fetchall()

    else:

        items = db.execute("""
            SELECT r.*, u.name AS requester
            FROM requests r
            JOIN users u ON u.id = r.user_id
            JOIN approval_steps s ON s.request_id = r.id
            WHERE r.status = 'Pending'
            AND s.approver_role = ?
            AND s.status = 'Pending'
            AND s.level = r.current_level
            GROUP BY r.id
            ORDER BY r.created_at ASC
        """, (user["role"],)).fetchall()

    db.close()

    return render_template_string("""
    <html>
    <head>
        <title>Approval Requests</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 20px;
            }

            .box {
                background: white;
                padding: 20px;
                border-radius: 12px;
                max-width: 850px;
                margin: auto;
            }

            table {
                width: 100%;
                border-collapse: collapse;
            }

            td, th {
                padding: 10px;
                border-bottom: 1px solid #ddd;
                text-align: left;
            }

            a {
                color: #2563eb;
            }
        </style>
    </head>

    <body>
        <div class="box">
            <h2>Pending Approval Requests</h2>

            {% if items %}
            <table>
                <tr>
                    <th>ID</th>
                    <th>Employee</th>
                    <th>Type</th>
                    <th>Amount</th>
                    <th>Risk</th>
                    <th>Action</th>
                </tr>

                {% for item in items %}
                <tr>
                    <td>{{ item.id }}</td>
                    <td>{{ item.requester }}</td>
                    <td>{{ item.request_type }}</td>
                    <td>{{ item.amount }}</td>
                    <td>{{ item.risk_level }}</td>
                    <td>
                        <a href="/request/{{ item.id }}">View</a>
                    </td>
                </tr>
                {% endfor %}
            </table>

            {% else %}
                <p>No pending approvals.</p>
            {% endif %}

            <p><a href="/dashboard">Back to Dashboard</a></p>
        </div>
    </body>
    </html>
    """, items=items)


# -------------------------------
# 5. APPROVE OR REJECT REQUEST
# -------------------------------

@app.route("/approval_action/<int:request_id>", methods=["POST"])
@login_required
@role_required("Manager", "Approver", "HR", "Admin")
def approval_action(request_id):

    user = get_current_user()

    decision = request.form.get("decision", "")
    comments = request.form.get("comments", "").strip()

    if decision not in ["Approved", "Rejected"]:
        flash("Invalid approval decision.")
        return redirect(url_for("approvals_page"))

    db = get_db()

    item = db.execute("""
        SELECT * FROM requests WHERE id = ?
    """, (request_id,)).fetchone()

    if not item:
        db.close()
        flash("Request not found.")
        return redirect(url_for("approvals_page"))

    if item["status"] != "Pending":
        db.close()
        flash("This request is no longer pending.")
        return redirect(url_for("approvals_page"))

    step = db.execute("""
        SELECT * FROM approval_steps
        WHERE request_id = ?
        AND level = ?
        AND status = 'Pending'
        LIMIT 1
    """, (request_id, item["current_level"])).fetchone()

    if not step:
        db.close()
        flash("No pending approval step found.")
        return redirect(url_for("approvals_page"))

    if user["role"] != "Admin" and step["approver_role"] != user["role"]:
        db.close()
        return "You are not authorized for this approval.", 403

    db.execute("""
        UPDATE approval_steps
        SET approver_id = ?,
            status = ?,
            comments = ?,
            decided_at = ?
        WHERE id = ?
    """, (
        user["id"],
        decision,
        comments,
        now(),
        step["id"]
    ))

    db.execute("""
        INSERT INTO approvals
        (request_id, approver_id, approver,
         decision, comments, decided_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        request_id,
        user["id"],
        user["name"],
        decision,
        comments,
        now()
    ))

    requester_id = item["user_id"]

    if decision == "Rejected":

        db.execute("""
            UPDATE requests
            SET status = 'Rejected',
                updated_at = ?
            WHERE id = ?
        """, (now(), request_id))

        db.execute("""
            INSERT INTO notifications
            (user_id, message, is_read, created_at)
            VALUES (?, ?, 0, ?)
        """, (
            requester_id,
            "Your request #" + str(request_id) + " was rejected.",
            now()
        ))

    else:

        next_step = db.execute("""
            SELECT * FROM approval_steps
            WHERE request_id = ?
            AND status = 'Pending'
            ORDER BY level ASC
            LIMIT 1
        """, (request_id,)).fetchone()

        if next_step:

            db.execute("""
                UPDATE requests
                SET current_level = ?,
                    updated_at = ?
                WHERE id = ?
            """, (
                next_step["level"],
                now(),
                request_id
            ))

            approvers = db.execute("""
                SELECT id FROM users
                WHERE role = ? AND active = 1
            """, (next_step["approver_role"],)).fetchall()

            for approver in approvers:

                db.execute("""
                    INSERT INTO notifications
                    (user_id, message, is_read, created_at)
                    VALUES (?, ?, 0, ?)
                """, (
                    approver["id"],
                    "Request #" + str(request_id) + " is waiting for your approval.",
                    now()
                ))

        else:

            db.execute("""
                UPDATE requests
                SET status = 'Approved',
                    compliance_status = 'Passed',
                    updated_at = ?
                WHERE id = ?
            """, (now(), request_id))

            db.execute("""
                INSERT INTO notifications
                (user_id, message, is_read, created_at)
                VALUES (?, ?, 0, ?)
            """, (
                requester_id,
                "Your request #" + str(request_id) + " has been approved.",
                now()
            ))

    db.commit()
    db.close()

    log_action(
        user["id"],
        "Approval Decision",
        "Request #" + str(request_id) + ": " + decision
    )

    flash("Approval decision submitted successfully.")

    return redirect(url_for("approvals_page"))


# -------------------------------
# 6. NOTIFICATIONS PAGE
# -------------------------------

@app.route("/notifications")
@login_required
def notifications_page():

    user = get_current_user()

    db = get_db()

    items = db.execute("""
        SELECT * FROM notifications
        WHERE user_id = ?
        ORDER BY created_at DESC
    """, (user["id"],)).fetchall()

    db.close()

    return render_template_string("""
    <html>
    <head>
        <title>Notifications</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 20px;
            }

            .box {
                background: white;
                padding: 20px;
                border-radius: 12px;
                max-width: 650px;
                margin: auto;
            }

            .notice {
                padding: 12px;
                border-bottom: 1px solid #ddd;
            }
        </style>
    </head>

    <body>
        <div class="box">
            <h2>My Notifications</h2>

            {% for item in items %}
                <div class="notice">
                    {{ item.message }}
                    <small>{{ item.created_at }}</small>

                    {% if not item.is_read %}
                        <b> - New</b>
                    {% endif %}
                </div>
            {% else %}
                <p>No notifications available.</p>
            {% endfor %}

            <p><a href="/dashboard">Back to Dashboard</a></p>
        </div>
    </body>
    </html>
    """, items=items)


# -------------------------------
# 7. MARK NOTIFICATIONS AS READ
# -------------------------------

@app.route("/notifications/read", methods=["POST"])
@login_required
def mark_notifications_read():

    user = get_current_user()

    db = get_db()

    db.execute("""
        UPDATE notifications
        SET is_read = 1
        WHERE user_id = ?
    """, (user["id"],))

    db.commit()
    db.close()

    flash("Notifications marked as read.")

    return redirect(url_for("notifications_page"))


# -------------------------------
# 8. PENDING APPROVAL REMINDERS
# -------------------------------

def send_pending_reminders():

    db = get_db()

    pending = db.execute("""
        SELECT r.id, s.approver_role
        FROM requests r
        JOIN approval_steps s ON s.request_id = r.id
        WHERE r.status = 'Pending'
        AND s.status = 'Pending'
        AND s.level = r.current_level
        AND r.created_at <= ?
    """, (
        (datetime.now() - timedelta(hours=24)).strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
    )).fetchall()

    for item in pending:

        approvers = db.execute("""
            SELECT id FROM users
            WHERE role = ? AND active = 1
        """, (item["approver_role"],)).fetchall()

        for approver in approvers:

            already_sent = db.execute("""
                SELECT id FROM notifications
                WHERE user_id = ?
                AND message = ?
                AND created_at >= ?
                LIMIT 1
            """, (
                approver["id"],
                "Reminder: Request #" + str(item["id"]) + " is awaiting approval.",
                (datetime.now() - timedelta(hours=24)).strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
            )).fetchone()

            if not already_sent:

                db.execute("""
                    INSERT INTO notifications
                    (user_id, message, is_read, created_at)
                    VALUES (?, ?, 0, ?)
                """, (
                    approver["id"],
                    "Reminder: Request #" + str(item["id"]) + " is awaiting approval.",
                    now()
                ))

    db.commit()
    db.close()


# =====================================================
# PART 5 COMPLETED
# =====================================================

# =====================================================
# PART 6 - ADMIN DASHBOARD & MANAGEMENT
# =====================================================


# -------------------------------
# 1. ADMIN DASHBOARD
# -------------------------------

@app.route("/admin")
@login_required
@role_required("Admin")
def admin_dashboard():

    db = get_db()

    total_users = db.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]

    total_requests = db.execute(
        "SELECT COUNT(*) FROM requests"
    ).fetchone()[0]

    pending = db.execute(
        "SELECT COUNT(*) FROM requests WHERE status='Pending'"
    ).fetchone()[0]

    approved = db.execute(
        "SELECT COUNT(*) FROM requests WHERE status='Approved'"
    ).fetchone()[0]

    rejected = db.execute(
        "SELECT COUNT(*) FROM requests WHERE status='Rejected'"
    ).fetchone()[0]

    high_risk = db.execute(
        "SELECT COUNT(*) FROM requests WHERE risk_level='High'"
    ).fetchone()[0]

    recent = db.execute("""
        SELECT r.id, r.request_type, r.status,
               r.risk_level, u.name
        FROM requests r
        JOIN users u ON u.id = r.user_id
        ORDER BY r.id DESC
        LIMIT 10
    """).fetchall()

    db.close()

    return render_template_string("""
    <html>
    <head>
        <title>Admin Dashboard</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 20px;
            }

            .container {
                max-width: 900px;
                margin: auto;
            }

            .card {
                display: inline-block;
                background: white;
                padding: 18px;
                margin: 7px;
                border-radius: 10px;
                min-width: 110px;
            }

            .menu {
                background: white;
                padding: 18px;
                border-radius: 10px;
                margin-top: 15px;
            }

            a {
                display: inline-block;
                margin: 8px;
                color: #2563eb;
            }

            table {
                width: 100%;
                background: white;
                border-collapse: collapse;
            }

            td, th {
                padding: 10px;
                border-bottom: 1px solid #ddd;
                text-align: left;
            }
        </style>
    </head>

    <body>
    <div class="container">

        <h2>Admin Dashboard</h2>

        <div class="card">
            <h3>{{ total_users }}</h3>
            Total Users
        </div>

        <div class="card">
            <h3>{{ total_requests }}</h3>
            Total Requests
        </div>

        <div class="card">
            <h3>{{ pending }}</h3>
            Pending
        </div>

        <div class="card">
            <h3>{{ approved }}</h3>
            Approved
        </div>

        <div class="card">
            <h3>{{ rejected }}</h3>
            Rejected
        </div>

        <div class="card">
            <h3>{{ high_risk }}</h3>
            High Risk
        </div>

        <div class="menu">
            <h3>Admin Management</h3>

            <a href="/admin/users">User Management</a>
            <a href="/admin/policies">Policy Management</a>
            <a href="/admin/reports">Reports & Analytics</a>
            <a href="/admin/audit">Audit Logs</a>
            <a href="/approvals">Approval Requests</a>
            <a href="/notifications">Notifications</a>

            <form method="POST" action="/admin/reminders">
                <button type="submit">
                    Send Pending Approval Reminders
                </button>
            </form>

            <p><a href="/dashboard">Back to Dashboard</a></p>
            <p><a href="/logout">Logout</a></p>
        </div>

        <h3>Recent Requests</h3>

        <table>
            <tr>
                <th>ID</th>
                <th>Employee</th>
                <th>Request Type</th>
                <th>Status</th>
                <th>Risk</th>
            </tr>

            {% for r in recent %}
            <tr>
                <td>{{ r.id }}</td>
                <td>{{ r.name }}</td>
                <td>{{ r.request_type }}</td>
                <td>{{ r.status }}</td>
                <td>{{ r.risk_level }}</td>
            </tr>
            {% else %}
            <tr><td colspan="5">No requests available.</td></tr>
            {% endfor %}
        </table>

    </div>
    </body>
    </html>
    """,
    total_users=total_users,
    total_requests=total_requests,
    pending=pending,
    approved=approved,
    rejected=rejected,
    high_risk=high_risk,
    recent=recent)


# -------------------------------
# 2. USER MANAGEMENT
# -------------------------------

@app.route("/admin/users", methods=["GET", "POST"])
@login_required
@role_required("Admin")
def admin_users():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "Employee")
        department = request.form.get("department", "").strip()

        if not all([name, username, email, password]):
            flash("Please fill all required fields.")

        elif role not in ROLES:
            flash("Invalid role.")

        elif not valid_email(email):
            flash("Please enter a valid email.")

        elif len(password) < 6:
            flash("Password must contain at least 6 characters.")

        else:

            db = get_db()

            existing = db.execute("""
                SELECT id FROM users
                WHERE username = ? OR email = ?
            """, (username, email)).fetchone()

            if existing:

                flash("Username or email already exists.")

            else:

                db.execute("""
                    INSERT INTO users
                    (name, username, email, password, role,
                     department, active, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """, (
                    name,
                    username,
                    email,
                    generate_password_hash(password),
                    role,
                    department,
                    now()
                ))

                db.commit()
                flash("New user created successfully.")

            db.close()

    db = get_db()

    users = db.execute("""
        SELECT id, name, username, email,
               role, department, active
        FROM users
        ORDER BY id DESC
    """).fetchall()

    db.close()

    return render_template_string("""
    <html>
    <head>
        <title>User Management</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 15px;
            }

            .box {
                background: white;
                padding: 18px;
                border-radius: 10px;
                max-width: 850px;
                margin: auto;
                margin-bottom: 15px;
            }

            input, select {
                display: block;
                width: 95%;
                padding: 10px;
                margin: 8px 0;
            }

            table {
                width: 100%;
                border-collapse: collapse;
            }

            td, th {
                padding: 8px;
                border-bottom: 1px solid #ddd;
                text-align: left;
            }

            button {
                padding: 9px;
                margin-top: 5px;
            }
        </style>
    </head>

    <body>

    <div class="box">

        <h2>Create New User</h2>

        <form method="POST">

            <input name="name" placeholder="Full Name" required>

            <input name="username" placeholder="Username" required>

            <input name="email" type="email"
                   placeholder="Email" required>

            <input name="password" type="password"
                   placeholder="Password" required>

            <input name="department"
                   placeholder="Department">

            <select name="role">
                <option>Employee</option>
                <option>Manager</option>
                <option>Approver</option>
                <option>HR</option>
                <option>Admin</option>
            </select>

            <button type="submit">Create User</button>

        </form>

    </div>

    <div class="box">

        <h2>All Users</h2>

        <table>
            <tr>
                <th>ID</th>
                <th>Name</th>
                <th>Username</th>
                <th>Role</th>
                <th>Department</th>
                <th>Status</th>
                <th>Action</th>
            </tr>

            {% for u in users %}
            <tr>
                <td>{{ u.id }}</td>
                <td>{{ u.name }}</td>
                <td>{{ u.username }}</td>
                <td>{{ u.role }}</td>
                <td>{{ u.department }}</td>
                <td>{{ "Active" if u.active else "Inactive" }}</td>

                <td>
                    {% if u.username != "admin" %}
                    <form method="POST"
                          action="/admin/user_toggle/{{ u.id }}">
                        <button type="submit">
                            {{ "Deactivate" if u.active else "Activate" }}
                        </button>
                    </form>
                    {% else %}
                    Protected
                    {% endif %}
                </td>
            </tr>
            {% endfor %}

        </table>

        <p><a href="/admin">Back to Admin Dashboard</a></p>

    </div>

    </body>
    </html>
    """, users=users)


# -------------------------------
# 3. ACTIVATE / DEACTIVATE USERS
# -------------------------------

@app.route("/admin/user_toggle/<int:user_id>", methods=["POST"])
@login_required
@role_required("Admin")
def admin_user_toggle(user_id):

    current = get_current_user()

    db = get_db()

    target = db.execute("""
        SELECT * FROM users WHERE id = ?
    """, (user_id,)).fetchone()

    if not target:
        db.close()
        flash("User not found.")
        return redirect(url_for("admin_users"))

    if target["id"] == current["id"]:
        db.close()
        flash("You cannot deactivate your own account.")
        return redirect(url_for("admin_users"))

    new_status = 0 if target["active"] else 1

    db.execute("""
        UPDATE users
        SET active = ?
        WHERE id = ?
    """, (new_status, user_id))

    db.commit()
    db.close()

    log_action(
        current["id"],
        "User Status Updated",
        "User ID " + str(user_id) +
        " status changed to " + str(new_status)
    )

    flash("User status updated.")

    return redirect(url_for("admin_users"))


# -------------------------------
# 4. POLICY MANAGEMENT
# -------------------------------

@app.route("/admin/policies", methods=["GET", "POST"])
@login_required
@role_required("Admin")
def admin_policies():

    if request.method == "POST":

        policy_id = request.form.get("policy_id")
        max_amount = safe_amount(
            request.form.get("max_amount", "0")
        )

        auto_approval = (
            1 if request.form.get("auto_approval") == "yes"
            else 0
        )

        if max_amount is None:

            flash("Enter a valid maximum amount.")

        else:

            db = get_db()

            db.execute("""
                UPDATE policies
                SET max_amount = ?,
                    auto_approval = ?
                WHERE id = ?
            """, (
                max_amount,
                auto_approval,
                policy_id
            ))

            db.commit()
            db.close()

            flash("Policy updated successfully.")

    db = get_db()

    policies = db.execute("""
        SELECT * FROM policies
        ORDER BY id
    """).fetchall()

    db.close()

    return render_template_string("""
    <html>
    <head>
        <title>Policy Management</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 15px;
            }

            .box {
                background: white;
                padding: 18px;
                border-radius: 10px;
                max-width: 750px;
                margin: auto;
                margin-bottom: 12px;
            }

            input {
                padding: 9px;
                width: 90%;
                margin: 8px 0;
            }

            button {
                padding: 9px;
            }
        </style>
    </head>

    <body>

    <div class="box">

        <h2>Approval Policy Management</h2>

        {% for p in policies %}

        <form method="POST">

            <input type="hidden" name="policy_id"
                   value="{{ p.id }}">

            <h3>{{ p.policy_name }}</h3>

            <p>{{ p.description }}</p>

            <p>Request Type: {{ p.request_type }}</p>

            <label>Maximum Amount:</label>

            <input type="number" step="0.01"
                   name="max_amount"
                   value="{{ p.max_amount }}" required>

            <p>
                <label>
                    <input type="checkbox"
                           name="auto_approval"
                           value="yes"
                           {% if p.auto_approval %}checked{% endif %}>
                    Enable Auto Approval
                </label>
            </p>

            <button type="submit">Update Policy</button>

        </form>

        <hr>

        {% endfor %}

        <p><a href="/admin">Back to Admin Dashboard</a></p>

    </div>

    </body>
    </html>
    """, policies=policies)


# -------------------------------
# 5. REPORTS AND ANALYTICS
# -------------------------------

@app.route("/admin/reports")
@login_required
@role_required("Admin", "HR")
def admin_reports():

    db = get_db()

    status_data = db.execute("""
        SELECT status, COUNT(*) AS total
        FROM requests
        GROUP BY status
    """).fetchall()

    type_data = db.execute("""
        SELECT request_type, COUNT(*) AS total
        FROM requests
        GROUP BY request_type
    """).fetchall()

    risk_data = db.execute("""
        SELECT risk_level, COUNT(*) AS total
        FROM requests
        GROUP BY risk_level
    """).fetchall()

    monthly_data = db.execute("""
        SELECT substr(created_at, 1, 7) AS month,
               COUNT(*) AS total
        FROM requests
        GROUP BY month
        ORDER BY month DESC
        LIMIT 12
    """).fetchall()

    db.close()

    return render_template_string("""
    <html>
    <head>
        <title>Reports and Analytics</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 15px;
            }

            .box {
                background: white;
                padding: 18px;
                border-radius: 10px;
                max-width: 750px;
                margin: auto;
                margin-bottom: 15px;
            }

            table {
                width: 100%;
                border-collapse: collapse;
            }

            td, th {
                padding: 10px;
                border-bottom: 1px solid #ddd;
                text-align: left;
            }
        </style>
    </head>

    <body>

    <div class="box">

        <h2>Reports & Analytics</h2>

        <h3>Request Status Report</h3>

        <table>
            <tr><th>Status</th><th>Total</th></tr>
            {% for x in status_data %}
            <tr>
                <td>{{ x.status }}</td>
                <td>{{ x.total }}</td>
            </tr>
            {% endfor %}
        </table>

        <h3>Request Type Analysis</h3>

        <table>
            <tr><th>Request Type</th><th>Total</th></tr>
            {% for x in type_data %}
            <tr>
                <td>{{ x.request_type }}</td>
                <td>{{ x.total }}</td>
            </tr>
            {% endfor %}
        </table>

        <h3>Risk Analysis</h3>

        <table>
            <tr><th>Risk Level</th><th>Total</th></tr>
            {% for x in risk_data %}
            <tr>
                <td>{{ x.risk_level }}</td>
                <td>{{ x.total }}</td>
            </tr>
            {% endfor %}
        </table>

        <h3>Monthly Request Trends</h3>

        <table>
            <tr><th>Month</th><th>Total Requests</th></tr>
            {% for x in monthly_data %}
            <tr>
                <td>{{ x.month }}</td>
                <td>{{ x.total }}</td>
            </tr>
            {% endfor %}
        </table>

        <p><a href="/admin">Back to Admin Dashboard</a></p>

    </div>

    </body>
    </html>
    """,
    status_data=status_data,
    type_data=type_data,
    risk_data=risk_data,
    monthly_data=monthly_data)


# -------------------------------
# 6. AUDIT LOGS
# -------------------------------

@app.route("/admin/audit")
@login_required
@role_required("Admin")
def admin_audit():

    db = get_db()

    logs = db.execute("""
        SELECT a.*, u.name AS user_name
        FROM audit_logs a
        LEFT JOIN users u ON u.id = a.user_id
        ORDER BY a.id DESC
        LIMIT 200
    """).fetchall()

    db.close()

    return render_template_string("""
    <html>
    <head>
        <title>Audit Logs</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial;
                background: #eef2f7;
                padding: 15px;
            }

            .box {
                background: white;
                padding: 18px;
                border-radius: 10px;
                max-width: 850px;
                margin: auto;
                overflow-x: auto;
            }

            table {
                width: 100%;
                border-collapse: collapse;
            }

            td, th {
                padding: 9px;
                border-bottom: 1px solid #ddd;
                text-align: left;
            }
        </style>
    </head>

    <body>

    <div class="box">

        <h2>System Audit Logs</h2>

        <table>
            <tr>
                <th>ID</th>
                <th>User</th>
                <th>Action</th>
                <th>Details</th>
                <th>Date</th>
            </tr>

            {% for x in logs %}
            <tr>
                <td>{{ x.id }}</td>
                <td>{{ x.user_name or "Unknown" }}</td>
                <td>{{ x.action }}</td>
                <td>{{ x.details }}</td>
                <td>{{ x.created_at }}</td>
            </tr>
            {% else %}
            <tr><td colspan="5">No audit logs available.</td></tr>
            {% endfor %}
        </table>

        <p><a href="/admin">Back to Admin Dashboard</a></p>

    </div>

    </body>
    </html>
    """, logs=logs)


# -------------------------------
# 7. SEND PENDING REMINDERS
# -------------------------------

@app.route("/admin/reminders", methods=["POST"])
@login_required
@role_required("Admin")
def admin_send_reminders():

    send_pending_reminders()

    user = get_current_user()

    log_action(
        user["id"],
        "Approval Reminders",
        "Pending approval reminders generated."
    )

    flash("Pending approval reminders generated.")

    return redirect(url_for("admin_dashboard"))


# =====================================================
# APPLICATION STARTUP
# =====================================================

if __name__ == "__main__":

    init_db()

    print("===================================")
    print(" AI APPROVAL MANAGEMENT SYSTEM")
    print("=====================================")


app.run(
    host="0.0.0.0",
    port=int(os.environ.get("PORT", 10000)),
    debug=False
)
