from flask import Flask, request, jsonify, abort
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_bcrypt import Bcrypt
from flask_cors import CORS
from datetime import datetime, timedelta, timezone, date
import jwt
import os
import re
import json
import secrets
import traceback
import base64
import requests
from dotenv import load_dotenv
from slugify import slugify
import unidecode
from sqlalchemy import func
from sqlalchemy.schema import UniqueConstraint
from sqlalchemy.sql import text
from sqlalchemy.ext.mutable import MutableList
from pywebpush import webpush, WebPushException
from werkzeug.exceptions import NotFound, MethodNotAllowed
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


# ───────────────────────────────
# 🔧 Load environment variables
# ───────────────────────────────
load_dotenv()

# ───────────────────────────────
# 🔧 App Configuration
# ───────────────────────────────
app = Flask(__name__)

# CORS
raw_origins = os.getenv("FRONTEND_URLS", "")
allowed_origins = [o.strip() for o in raw_origins.split(",") if o.strip()]

print("🌐 Allowed CORS origins:", allowed_origins)

CORS(
    app,
    origins=allowed_origins,
    supports_credentials=False,   # 🔑 IMPORTANT: you are not using cookies
    methods=["GET", "POST", "PATCH", "DELETE", "PUT", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"]
)


# Database
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
    "DATABASE_URL",
    "sqlite:///app.db"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# Security
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-secret-key")

# Push Notifications (optional but wired)
VAPID_PRIVATE_KEY = os.getenv("VAPID_PRIVATE_KEY")
VAPID_PUBLIC_KEY = os.getenv("VAPID_PUBLIC_KEY")
VAPID_CLAIMS = {
    "sub": os.getenv("VAPID_SUBJECT", "mailto:admin@example.com")
}
EMAILJS_SERVICE = os.getenv("EMAILJS_SERVICE")
EMAILJS_TEMPLATE = os.getenv("EMAILJS_TEMPLATE")
EMAILJS_PUBLIC = os.getenv("EMAILJS_PUBLIC")

# Use FIRST frontend URL from your comma-separated list
FRONTEND_URL = os.getenv("FRONTEND_URLS").split(",")[0]

# ───────────────────────────────
# 🔧 Initialize Extensions
# ───────────────────────────────
db = SQLAlchemy(app)
migrate = Migrate(app, db)
bcrypt = Bcrypt(app)



# @app.before_request
# def log_every_request():
#     print("\n================ NEW REQUEST ================")
#     print("➡️ Method:", request.method)
#     print("➡️ Path:", request.path)
#     print("➡️ Origin:", request.headers.get("Origin"))
#     print("➡️ Host:", request.headers.get("Host"))
#     print("➡️ Headers:", dict(request.headers))
#     print("============================================\n")



class AdminUser(db.Model):
    __tablename__ = "admin_users"

    id = db.Column(db.Integer, primary_key=True)

    email = db.Column(db.String(255), nullable=False, unique=True, index=True)
    username = db.Column(db.String(100), nullable=False, unique=True, index=True)

    password_hash = db.Column(db.String(255), nullable=False)

    is_active = db.Column(db.Boolean, default=True)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    last_login_at = db.Column(db.DateTime, nullable=True)

    def set_password(self, password: str):
        self.password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

    def check_password(self, password: str) -> bool:
        return bcrypt.check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {
            "id": self.id,
            "email": self.email,
            "username": self.username,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_login_at": self.last_login_at.isoformat() if self.last_login_at else None,
                    "profile": self.profile.to_dict() if self.profile else None,   # 👈 ADD THIS

        }
    

# @app.route("/admin/create", methods=["POST"])
# def create_admin():
#     print("\n🟢 [/admin/create] Incoming request")

#     data = request.get_json() or {}
#     print("📥 Raw JSON data:", data)

#     email = data.get("email")
#     username = data.get("username")
#     password = data.get("password")

#     print(f"➡️ Parsed fields | email={email}, username={username}, password_provided={bool(password)}")

#     # Validate required fields
#     if not email or not username or not password:
#         print("❌ Missing required fields")
#         return jsonify({"error": "email, username, and password are required"}), 400

#     # Check duplicate email
#     existing_email = AdminUser.query.filter_by(email=email).first()
#     if existing_email:
#         print("❌ Duplicate email detected:", email)
#         return jsonify({"error": "Email already exists"}), 400

#     # Check duplicate username
#     existing_username = AdminUser.query.filter_by(username=username).first()
#     if existing_username:
#         print("❌ Duplicate username detected:", username)
#         return jsonify({"error": "Username already exists"}), 400

#     print("✅ No duplicates found, creating admin...")

#     try:
#         admin = AdminUser(
#             email=email,
#             username=username,
#             is_active=True
#         )
#         admin.set_password(password)

#         print("🔐 Password hashed successfully")

#         db.session.add(admin)
#         db.session.commit()

#         print("💾 Admin committed to database with id:", admin.id)

#     except Exception as e:
#         print("🔥 Exception while creating admin!")
#         traceback.print_exc()
#         db.session.rollback()
#         return jsonify({"error": "Failed to create admin"}), 500

#     print("🎉 Admin created successfully")

#     return jsonify({
#         "message": "Admin user created",
#         "admin": admin.to_dict()
#     }), 201



def generate_admin_token(admin: AdminUser):
    payload = {
        "admin_id": admin.id,
        "token_type": "admin",   # 👈 ADD THIS
        "exp": datetime.now(timezone.utc) + timedelta(hours=12)
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")


from functools import wraps

def admin_required():
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            auth_header = request.headers.get("Authorization", "")
            token = auth_header.replace("Bearer ", "").strip()

            if not token:
                return jsonify({"error": "Missing admin token"}), 401

            try:
                decoded = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])

                if decoded.get("token_type") != "admin":
                    return jsonify({"error": "Admin token required"}), 403

                admin_id = decoded.get("admin_id")
                admin = AdminUser.query.get(admin_id)

                if not admin or not admin.is_active:
                    return jsonify({"error": "Admin not found or inactive"}), 403

                request.admin = admin
                return f(*args, **kwargs)

            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Admin token expired"}), 401
            except jwt.InvalidTokenError:
                return jsonify({"error": "Invalid admin token"}), 401

        return wrapper
    return decorator



@app.route("/admin/login", methods=["POST"])
def admin_login():
    data = request.get_json() or {}

    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400

    admin = AdminUser.query.filter_by(username=username).first()

    if not admin or not admin.check_password(password):
        return jsonify({"error": "Invalid credentials"}), 401

    if not admin.is_active:
        return jsonify({"error": "Admin account is disabled"}), 403

    admin.last_login_at = datetime.now(timezone.utc)
    db.session.commit()

    token = generate_admin_token(admin)

    return jsonify({
        "token": token,
        "admin": admin.to_dict()
    }), 200



class Staff(db.Model):
    __tablename__ = "staff_users"

    id = db.Column(db.Integer, primary_key=True)

    email = db.Column(db.String(255), nullable=False, unique=True, index=True)
    username = db.Column(db.String(100), nullable=False, unique=True, index=True)

    password_hash = db.Column(db.String(255), nullable=False)

    # 🔑 Role: "manager" or "staff"
    role = db.Column(db.String(50), nullable=False, default="staff")

    is_active = db.Column(db.Boolean, default=True)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    last_login_at = db.Column(db.DateTime, nullable=True)

    # 🔐 Password helpers
    def set_password(self, password: str):
        self.password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

    def check_password(self, password: str) -> bool:
        return bcrypt.check_password_hash(self.password_hash, password)

    def is_manager(self):
        return self.role == "manager"

    def to_dict(self):
        return {
            "id": self.id,
            "email": self.email,
            "username": self.username,
            "role": self.role,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_login_at": self.last_login_at.isoformat() if self.last_login_at else None,
                    "profile": self.profile.to_dict() if self.profile else None,   # 👈 ADD THIS

        }
    

def auth_required():
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            print("\n===== AUTH REQUIRED =====")

            auth_header = request.headers.get("Authorization", "")
            print("Authorization header:", auth_header)

            token = auth_header.replace("Bearer ", "").strip()
            print("Token present:", bool(token))

            if not token:
                print("❌ NO TOKEN")
                return jsonify({"error": "Missing token"}), 401

            try:
                decoded = jwt.decode(
                    token,
                    app.config["SECRET_KEY"],
                    algorithms=["HS256"]
                )

                print("Decoded token:", decoded)

                token_type = decoded.get("token_type")
                print("Token type:", token_type)

                if token_type == "admin":
                    admin_id = decoded.get("admin_id")
                    print("Admin ID from token:", admin_id)

                    admin = AdminUser.query.get(admin_id)
                    print("Admin found:", bool(admin))
                    print("Admin active:", getattr(admin, "is_active", None))

                    if not admin or not admin.is_active:
                        print("❌ ADMIN INVALID OR INACTIVE")
                        return jsonify({"error": "Admin not found or inactive"}), 403

                    request.auth_role = "admin"
                    request.admin = admin
                    print("✅ AUTH AS ADMIN")
                    return f(*args, **kwargs)

                elif token_type == "staff":
                    staff_id = decoded.get("staff_id")
                    print("Staff ID from token:", staff_id)

                    staff = Staff.query.get(staff_id)
                    print("Staff found:", bool(staff))
                    print("Staff active:", getattr(staff, "is_active", None))
                    print("Staff role:", getattr(staff, "role", None))

                    if not staff or not staff.is_active:
                        print("❌ STAFF INVALID OR INACTIVE")
                        return jsonify({"error": "Staff not found or inactive"}), 403

                    request.auth_role = "staff"
                    request.staff = staff
                    print("✅ AUTH AS STAFF")
                    return f(*args, **kwargs)

                else:
                    print("❌ INVALID TOKEN TYPE")
                    return jsonify({"error": "Invalid token type"}), 401

            except jwt.ExpiredSignatureError:
                print("❌ TOKEN EXPIRED")
                return jsonify({"error": "Token expired"}), 401

            except jwt.InvalidTokenError as e:
                print("❌ INVALID TOKEN:", str(e))
                return jsonify({"error": "Invalid token"}), 401

        return wrapper
    return decorator

def admin_or_manager_required():
    def decorator(fn):
        @wraps(fn)
        @auth_required()
        def wrapper(*args, **kwargs):
            print("\n===== ADMIN OR MANAGER CHECK =====")
            print("auth_role:", getattr(request, "auth_role", None))

            if request.auth_role == "admin":
                print("✅ ACCESS GRANTED: ADMIN")
                return fn(*args, **kwargs)

            if request.auth_role == "staff":
                print("Staff role:", request.staff.role)

                if request.staff.role == "manager":
                    print("✅ ACCESS GRANTED: MANAGER")
                    return fn(*args, **kwargs)

            print("❌ ACCESS DENIED — FORBIDDEN")
            return jsonify({"error": "Forbidden"}), 403

        return wrapper
    return decorator




@app.route("/admin/all", methods=["GET"])
@admin_or_manager_required()
def get_all_admins():
    admins = AdminUser.query.order_by(AdminUser.created_at.desc()).all()
    return jsonify([a.to_dict() for a in admins]), 200

@app.route("/staff/all", methods=["GET"])
@admin_or_manager_required()
def get_all_staff():
    staff = Staff.query.order_by(Staff.created_at.desc()).all()
    return jsonify([s.to_dict() for s in staff]), 200


@app.route("/staff/create", methods=["POST"])
def create_staff():
    data = request.get_json() or {}

    email = data.get("email")
    username = data.get("username")
    password = data.get("password")
    role = data.get("role", "staff")  # default = staff

    if role not in ["staff", "manager"]:
        return jsonify({"error": "Role must be 'staff' or 'manager'"}), 400

    if not email or not username or not password:
        return jsonify({"error": "email, username, password required"}), 400

    if Staff.query.filter_by(email=email).first():
        return jsonify({"error": "Email already exists"}), 400

    if Staff.query.filter_by(username=username).first():
        return jsonify({"error": "Username already exists"}), 400

    staff = Staff(
        email=email,
        username=username,
        role=role,
        is_active=False
    )
    staff.set_password(password)

    db.session.add(staff)
    db.session.commit()

    return jsonify({
        "message": "Staff user created",
        "staff": staff.to_dict()
    }), 201



@app.route("/staff/<int:staff_id>/role", methods=["PATCH"])
@admin_required()
def update_staff_role(staff_id):
    staff = Staff.query.get_or_404(staff_id)
    data = request.get_json() or {}

    new_role = data.get("role")

    if new_role not in ["staff", "manager"]:
        return jsonify({"error": "Role must be 'staff' or 'manager'"}), 400

    staff.role = new_role
    db.session.commit()

    return jsonify({
        "message": "Staff role updated",
        "staff": staff.to_dict()
    }), 200



@app.route("/staff/<int:staff_id>/activate", methods=["PATCH"])
@admin_required()
def activate_staff(staff_id):
    staff = Staff.query.get_or_404(staff_id)

    staff.is_active = True
    db.session.commit()

    return jsonify({
        "message": "Staff account activated",
        "staff": staff.to_dict()
    }), 200


@app.route("/staff/<int:staff_id>/deactivate", methods=["PATCH"])
@admin_required()
def deactivate_staff(staff_id):
    staff = Staff.query.get_or_404(staff_id)

    staff.is_active = False
    db.session.commit()

    return jsonify({
        "message": "Staff account deactivated",
        "staff": staff.to_dict()
    }), 200


def generate_staff_token(staff: Staff):
    payload = {
        "staff_id": staff.id,
        "role": staff.role,
        "token_type": "staff",   # 👈 ADD THIS
        "exp": datetime.now(timezone.utc) + timedelta(hours=12)
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")



@app.route("/staff/login", methods=["POST"])
def staff_login():
    data = request.get_json() or {}

    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400

    staff = Staff.query.filter_by(username=username).first()

    if not staff or not staff.check_password(password):
        return jsonify({"error": "Invalid credentials"}), 401

    if not staff.is_active:
        return jsonify({"error": "Staff account is disabled"}), 403

    staff.last_login_at = datetime.now(timezone.utc)
    db.session.commit()

    token = generate_staff_token(staff)

    return jsonify({
        "token": token,
        "staff": staff.to_dict()
    }), 200

def staff_required():
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            auth_header = request.headers.get("Authorization", "")
            token = auth_header.replace("Bearer ", "").strip()

            if not token:
                return jsonify({"error": "Missing staff token"}), 401

            try:
                decoded = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])

                if decoded.get("token_type") != "staff":
                    return jsonify({"error": "Staff token required"}), 403

                staff_id = decoded.get("staff_id")
                staff = Staff.query.get(staff_id)

                if not staff or not staff.is_active:
                    return jsonify({"error": "Staff not found or inactive"}), 403

                request.staff = staff
                return f(*args, **kwargs)

            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Staff token expired"}), 401
            except jwt.InvalidTokenError:
                return jsonify({"error": "Invalid staff token"}), 401

        return wrapper
    return decorator

def manager_required():
    def decorator(f):
        @wraps(f)
        @staff_required()
        def wrapper(*args, **kwargs):
            staff = request.staff
            if staff.role != "manager":
                return jsonify({"error": "Manager role required"}), 403
            return f(*args, **kwargs)
        return wrapper
    return decorator



def generate_password_reset_token(user_id, user_type):
    payload = {
        "user_id": user_id,
        "user_type": user_type,   # "admin" or "staff"
        "token_type": "password_reset",
        "exp": datetime.now(timezone.utc) + timedelta(hours=1)
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")


def send_reset_email(to_email, username, reset_link):
    print("\n========== SMTP DEBUG START ==========")

    smtp_email = os.environ.get("SMTP_EMAIL")
    smtp_password = os.environ.get("SMTP_PASSWORD")

    print("📧 SMTP email loaded:", smtp_email)
    print("🔑 SMTP password exists:", bool(smtp_password))
    print("📤 Sending to:", to_email)

    if not smtp_email or not smtp_password:
        print("❌ SMTP credentials missing!")
        return

    subject = "Reset Your Password – A Breath of Fresh Air Cleaning"

    html_content = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif; background:#eef6ff; padding:40px 12px;">

    <div style="max-width:600px; margin:auto; background:white; border-radius:12px; overflow:hidden; box-shadow:0 10px 25px rgba(0,0,0,0.12);">

        <!-- HEADER -->
        <div style="background:linear-gradient(135deg,#0ea5e9,#2563eb); padding:30px; text-align:center;">
        <h1 style="color:white; margin:0; font-size:26px; letter-spacing:0.5px;">
            🌬️ A Breath of Fresh Air
        </h1>
        <p style="color:#dbeafe; margin-top:6px; font-size:14px;">
            Cleaning Services
        </p>
        </div>

        <!-- CONTENT -->
        <div style="padding:32px; color:#1f2937;">

        <h2 style="margin-top:0; font-size:22px; color:#0f172a;">
            🔐 Password Reset Request
        </h2>

        <p style="font-size:16px; line-height:1.6;">
            Hello <strong>{username}</strong>,
        </p>

        <p style="font-size:16px; line-height:1.6;">
            We received a request to reset the password for your account.
        </p>

        <p style="font-size:16px; line-height:1.6;">
            Click the secure button below to create a new password:
        </p>

        <!-- BUTTON -->
        <div style="text-align:center; margin:35px 0;">
            <a href="{reset_link}" 
            style="
                display:inline-block;
                padding:14px 28px;
                background:linear-gradient(135deg,#0ea5e9,#2563eb);
                color:white;
                text-decoration:none;
                border-radius:8px;
                font-size:16px;
                font-weight:600;
                box-shadow:0 6px 16px rgba(37,99,235,0.4);
            ">
            Reset My Password
            </a>
        </div>

        <p style="font-size:14px; color:#64748b; line-height:1.6;">
            ⏱️ This secure link will expire in <strong>1 hour</strong>.
        </p>

        <p style="font-size:14px; color:#64748b; line-height:1.6;">
            If you didn’t request this change, you can safely ignore this email.
        </p>

        <p style="margin-top:30px; font-size:15px;">
            Warm regards,<br>
            <strong>ABOFACS Support Team</strong>
        </p>

        </div>

    </div>

    <!-- FOOTER -->
    <div style="text-align:center; margin-top:20px; font-size:12px; color:#64748b;">
        © 2026 A Breath of Fresh Air Cleaning Services<br>
        This message was sent to {to_email}
    </div>

    </div>
    """


    msg = MIMEMultipart()
    msg["From"] = smtp_email
    msg["To"] = to_email
    msg["Subject"] = subject

    msg.attach(MIMEText(html_content, "html"))

    try:
        print("🌐 Connecting to Gmail SMTP...")

        server = smtplib.SMTP("smtp.gmail.com", 587, timeout=10)
        server.starttls()

        print("🔐 Logging into Gmail...")
        server.login(smtp_email, smtp_password)

        print("📨 Sending message...")
        server.send_message(msg)

        server.quit()

        print("✅ EMAIL SENT SUCCESSFULLY")
        print("========== SMTP DEBUG END ==========\n")

    except Exception as e:
        print("❌ SMTP ERROR OCCURRED:")
        print(str(e))
        print("========== SMTP DEBUG END ==========\n")


@app.route("/admin/force-logout-all-staff", methods=["POST"])
def force_logout_all_staff():
    try:
        # 🔥 deactivate all staff users
        Staff.query.update({Staff.is_active: False})
        db.session.commit()

        return jsonify({
            "message": "All staff users have been logged out and deactivated."
        }), 200

    except Exception as e:
        db.session.rollback()
        return jsonify({
            "error": "Failed to force logout staff",
            "details": str(e)
        }), 500

@app.route("/auth/request-password-reset", methods=["POST"])
def request_password_reset():
    print("\n========== RESET REQUEST ==========")

    data = request.get_json() or {}
    email = data.get("email")

    print("📥 Email received:", email)

    if not email:
        print("❌ No email provided")
        return jsonify({"error": "Email required"}), 400

    user = AdminUser.query.filter_by(email=email).first()
    user_type = "admin"

    if not user:
        user = Staff.query.filter_by(email=email).first()
        user_type = "staff"

    print("👤 User found:", bool(user))
    print("👤 User type:", user_type)

    if user:
        token = generate_password_reset_token(user.id, user_type)
        print("🔑 Token generated")

        origin = request.headers.get("Origin")
        print("🌐 Origin:", origin)

        if not origin or origin not in allowed_origins:
            origin = allowed_origins[0]

        reset_link = f"{origin}/reset-password/{token}"
        print("🔗 Reset link created")

        send_reset_email(user.email, user.username, reset_link)
    else:
        print("⚠️ No matching user found")

    print("========== RESET REQUEST END ==========\n")

    return jsonify({"message": "If account exists, email sent"}), 200



@app.route("/auth/reset-password", methods=["POST"])
def reset_password():
    print("\n========== PASSWORD RESET ==========")

    data = request.get_json() or {}
    token = data.get("token")
    new_password = data.get("password")

    print("🔑 Token received:", bool(token))
    print("🔒 Password provided:", bool(new_password))

    if not token or not new_password:
        print("❌ Missing token or password")
        return jsonify({"error": "Token and password required"}), 400

    try:
        decoded = jwt.decode(
            token,
            app.config["SECRET_KEY"],
            algorithms=["HS256"]
        )

        print("✅ Token decoded:", decoded)

        if decoded.get("token_type") != "password_reset":
            print("❌ Invalid token type")
            return jsonify({"error": "Invalid token type"}), 400

        user_id = decoded["user_id"]
        user_type = decoded["user_type"]

        print("👤 Resetting for:", user_type, user_id)

        if user_type == "admin":
            user = AdminUser.query.get(user_id)
        else:
            user = Staff.query.get(user_id)

        if not user:
            print("❌ User not found")
            return jsonify({"error": "User not found"}), 404

        user.set_password(new_password)
        db.session.commit()

        print("✅ Password updated successfully")

        return jsonify({"message": "Password reset successful"}), 200

    except jwt.ExpiredSignatureError:
        print("❌ Token expired")
        return jsonify({"error": "Token expired"}), 400

    except jwt.InvalidTokenError as e:
        print("❌ Invalid token:", str(e))
        return jsonify({"error": "Invalid token"}), 400


@app.route("/staff/<int:staff_id>/set-password", methods=["PATCH"])
@admin_required()
def admin_set_staff_password(staff_id):
    data = request.get_json() or {}

    new_password = data.get("password")

    if not new_password:
        return jsonify({"error": "Password is required"}), 400

    if len(new_password) < 6:
        return jsonify({"error": "Password must be at least 6 characters"}), 400

    staff = Staff.query.get_or_404(staff_id)

    staff.set_password(new_password)

    # OPTIONAL: reset login timestamp so you know it was changed
    staff.last_login_at = None

    db.session.commit()

    return jsonify({
        "message": "Staff password updated successfully",
        "staff_id": staff.id
    }), 200





class Task(db.Model):
    __tablename__ = "tasks"

    id = db.Column(db.Integer, primary_key=True)

    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=True)

    created_by_admin_id = db.Column(
        db.Integer, db.ForeignKey("admin_users.id"), nullable=True
    )
    created_by_staff_id = db.Column(
        db.Integer, db.ForeignKey("staff_users.id"), nullable=True
    )

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    due_date = db.Column(db.Date, nullable=True)

    is_archived = db.Column(db.Boolean, default=False)


    repeat_type = db.Column(
        db.String(20),  # none | daily | weekly | monthly
        default="none"
    )

    repeat_interval = db.Column(
        db.Integer,
        default=1
    )

    parent_task_id = db.Column(
        db.Integer,
        db.ForeignKey("tasks.id"),
        nullable=True
    )

    assignments = db.relationship(
        "TaskAssignment",
        back_populates="task",
        cascade="all, delete-orphan"
    )

    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "created_at": self.created_at.isoformat(),
            "due_date": self.due_date.isoformat() if self.due_date else None,
            "repeat_type": self.repeat_type,
            "repeat_interval": self.repeat_interval,
            "parent_task_id": self.parent_task_id,
            "assignments": [a.to_dict() for a in self.assignments]
        }
    
    def to_dict_basic(self):
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "due_date": self.due_date.isoformat() if self.due_date else None,
            "repeat_type": self.repeat_type,
            "repeat_interval": self.repeat_interval,
            "parent_task_id": self.parent_task_id,
            "is_archived": self.is_archived,
        }
from sqlalchemy.orm import foreign
from sqlalchemy import and_


class TaskAssignment(db.Model):
    __tablename__ = "task_assignments"

    id = db.Column(db.Integer, primary_key=True)
    task_id = db.Column(
        db.Integer,
        db.ForeignKey("tasks.id", ondelete="CASCADE"),
        nullable=False
    )

    owner_type = db.Column(db.String(20), nullable=False)  # "admin" or "staff"
    owner_id = db.Column(db.Integer, nullable=False)

    completed = db.Column(db.Boolean, default=False)
    completed_at = db.Column(db.DateTime, nullable=True)

    task = db.relationship("Task", back_populates="assignments")

    admin = db.relationship(
        "AdminUser",
        primaryjoin=lambda: and_(
            foreign(TaskAssignment.owner_id) == AdminUser.id,
            TaskAssignment.owner_type == "admin",
        ),
        viewonly=True,
        uselist=False,
    )

    staff = db.relationship(
        "Staff",
        primaryjoin=lambda: and_(
            foreign(TaskAssignment.owner_id) == Staff.id,
            TaskAssignment.owner_type == "staff",
        ),
        viewonly=True,
        uselist=False,
    )

    __table_args__ = (
        db.Index("idx_task_owner", "owner_type", "owner_id"),
        db.UniqueConstraint("task_id", "owner_type", "owner_id", name="uq_task_owner"),
    )

    def to_dict(self):
        owner = None

        if self.owner_type == "admin" and self.admin:
            owner = self.admin.to_dict()

        elif self.owner_type == "staff" and self.staff:
            owner = self.staff.to_dict()

        return {
            "id": self.id,
            "task_id": self.task_id,
            "owner_type": self.owner_type,
            "task": self.task.to_dict_basic() if self.task else None,

            "owner_id": self.owner_id,
            "owner": owner,
            "completed": self.completed,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }

@app.route("/tasks", methods=["POST"])
@admin_or_manager_required()
def create_task():
    data = request.get_json() or {}

    title = (data.get("title") or "").strip()
    description = data.get("description")
    due_date_raw = data.get("due_date")
    assignments = data.get("assignments", [])

    repeat_type = data.get("repeat_type", "none")
    repeat_interval = data.get("repeat_interval", 1)

    # 🔴 Title required
    if not title:
        return jsonify({"error": "Title required"}), 400

    # 🔴 Must have at least one assignment
    if not isinstance(assignments, list) or len(assignments) == 0:
        return jsonify({"error": "At least one assignment required"}), 400

    # 🔴 Validate repeat_type
    if repeat_type not in ["none", "daily", "weekly", "monthly"]:
        return jsonify({"error": "Invalid repeat_type"}), 400

    # 🔴 Validate repeat_interval
    try:
        repeat_interval = int(repeat_interval)
        if repeat_interval < 1:
            raise ValueError
    except:
        return jsonify({"error": "Invalid repeat_interval"}), 400

    # 🔴 Recurring tasks must have due_date
    if repeat_type != "none" and not due_date_raw:
        return jsonify({"error": "Recurring tasks require a due date"}), 400

    # 🔵 Safe due_date parsing
    due_date = None
    if due_date_raw:
        try:
            due_date = date.fromisoformat(due_date_raw)
        except ValueError:
            return jsonify({"error": "Invalid due_date format (YYYY-MM-DD required)"}), 400

    # 🔵 Create task
    task = Task(
        title=title,
        description=description,
        due_date=due_date,
        repeat_type=repeat_type,
        repeat_interval=repeat_interval,
        created_by_admin_id=request.admin.id
        if request.auth_role == "admin"
        else None,
        created_by_staff_id=request.staff.id
        if request.auth_role == "staff"
        else None,
    )

    db.session.add(task)
    db.session.flush()  # get task.id before commit

    added_assignments = set()

    # 🔵 Process assignments safely
    for a in assignments:
        owner_type = a.get("owner_type")
        owner_id = a.get("owner_id")

        if owner_type not in ["admin", "staff"]:
            continue

        if not owner_id:
            continue

        key = (owner_type, owner_id)
        if key in added_assignments:
            continue

        added_assignments.add(key)

        db.session.add(TaskAssignment(
            task_id=task.id,
            owner_type=owner_type,
            owner_id=owner_id
        ))

    # 🔴 If no valid assignments were added
    if len(added_assignments) == 0:
        db.session.rollback()
        return jsonify({"error": "No valid assignments provided"}), 400

    db.session.commit()

    return jsonify(task.to_dict()), 201

from sqlalchemy.orm import joinedload


@app.route("/tasks/my", methods=["GET"])
@auth_required()
def get_my_tasks():

    if request.auth_role == "admin":
        owner_type = "admin"
        owner_id = request.admin.id
    else:
        owner_type = "staff"
        owner_id = request.staff.id


    assignments = (
        TaskAssignment.query
        .options(joinedload(TaskAssignment.task))
        .filter_by(owner_type=owner_type, owner_id=owner_id)
        .all()
    )

    
    return jsonify([a.to_dict() for a in assignments]), 200

from datetime import date, timedelta
import calendar

def add_months(original_date, months):
    year = original_date.year
    month = original_date.month + months

    # Adjust year + month overflow
    year += (month - 1) // 12
    month = (month - 1) % 12 + 1

    # Handle end-of-month properly
    last_day = calendar.monthrange(year, month)[1]
    day = min(original_date.day, last_day)

    return date(year, month, day)
def create_next_repeating_task(task):

    if not task.due_date:
        return

    if task.repeat_type == "daily":
        next_due = task.due_date + timedelta(days=task.repeat_interval)

    elif task.repeat_type == "weekly":
        next_due = task.due_date + timedelta(weeks=task.repeat_interval)

    elif task.repeat_type == "monthly":
        next_due = add_months(task.due_date, task.repeat_interval)

    else:
        return

    new_task = Task(
        title=task.title,
        description=task.description,
        due_date=next_due,
        repeat_type=task.repeat_type,
        repeat_interval=task.repeat_interval,
        parent_task_id=task.id
    )

    db.session.add(new_task)
    db.session.flush()

    # Copy assignments
    for a in task.assignments:
        db.session.add(TaskAssignment(
            task_id=new_task.id,
            owner_type=a.owner_type,
            owner_id=a.owner_id
        ))


@app.route("/tasks/assignment/<int:assignment_id>/complete", methods=["PATCH"])
@auth_required()
def complete_task_assignment(assignment_id):

    assignment = TaskAssignment.query.get_or_404(assignment_id)

    # 🔐 Permission check
    if request.auth_role == "admin":
        if assignment.owner_type != "admin" or assignment.owner_id != request.admin.id:
            return jsonify({"error": "Forbidden"}), 403
    else:
        if assignment.owner_type != "staff" or assignment.owner_id != request.staff.id:
            return jsonify({"error": "Forbidden"}), 403

    # 🛑 Already completed safeguard
    if assignment.completed:
        return jsonify({"message": "Already completed"}), 200

    # ✅ Mark complete
    assignment.completed = True
    assignment.completed_at = datetime.now(timezone.utc)

    task = assignment.task

    # 🔍 Check if ALL assignments are complete
    all_complete = task.assignments and all(a.completed for a in task.assignments)

    # 🔁 Handle recurrence first
    if task.repeat_type != "none" and all_complete:
        if not Task.query.filter_by(parent_task_id=task.id).first():
            create_next_repeating_task(task)

    # 📦 Archive ANY fully completed task (recurring or not)
    if all_complete:
        task.is_archived = True

    db.session.commit()

    return jsonify(assignment.to_dict()), 200

@app.route("/tasks/assignment/<int:assignment_id>/toggle", methods=["PATCH"])
@auth_required()
def toggle_task_assignment(assignment_id):

    assignment = TaskAssignment.query.get_or_404(assignment_id)

    # 🔐 Permission check
    if request.auth_role == "admin":
        if assignment.owner_type != "admin" or assignment.owner_id != request.admin.id:
            return jsonify({"error": "Forbidden"}), 403
    else:
        if assignment.owner_type != "staff" or assignment.owner_id != request.staff.id:
            return jsonify({"error": "Forbidden"}), 403

    # 🔄 Toggle
    assignment.completed = not assignment.completed
    assignment.completed_at = (
        datetime.now(timezone.utc) if assignment.completed else None
    )

    task = assignment.task

    # 🔍 Evaluate overall completion state
    all_complete = task.assignments and all(a.completed for a in task.assignments)

    # 🔁 If recurring + fully complete → generate next
    if assignment.completed and task.repeat_type != "none" and all_complete:
        if not Task.query.filter_by(parent_task_id=task.id).first():
            create_next_repeating_task(task)

    # 📦 Archive if fully complete
    if all_complete:
        task.is_archived = True
    else:
        # 🔓 If someone unchecks and task was archived, restore it
        task.is_archived = False

    db.session.commit()

    return jsonify(assignment.to_dict()), 200

@app.route("/tasks/assignment/<int:assignment_id>/toggle/override", methods=["PATCH"])
@admin_or_manager_required()
def manager_toggle_assignment(assignment_id):

    assignment = TaskAssignment.query.get_or_404(assignment_id)

    # 🔄 Toggle completion
    assignment.completed = not assignment.completed
    assignment.completed_at = (
        datetime.now(timezone.utc) if assignment.completed else None
    )

    task = assignment.task

    # 🔍 Evaluate overall task completion state
    all_complete = task.assignments and all(a.completed for a in task.assignments)

    # 🔁 If recurring + fully complete → generate next
    if assignment.completed and task.repeat_type != "none" and all_complete:
        if not Task.query.filter_by(parent_task_id=task.id).first():
            create_next_repeating_task(task)

    # 📦 Archive if fully complete
    if all_complete:
        task.is_archived = True
    else:
        # 🔓 If someone unchecks → restore task
        task.is_archived = False

    db.session.commit()

    return jsonify(assignment.to_dict()), 200

@app.route("/tasks/all", methods=["GET"])
@admin_or_manager_required()
def get_all_tasks():

    tasks = (
        Task.query
        .options(
            joinedload(Task.assignments).joinedload(TaskAssignment.admin),
            joinedload(Task.assignments).joinedload(TaskAssignment.staff),
        )
        .filter(Task.is_archived.is_(False))
        .order_by(Task.created_at.desc())
        .all()
    )

    return jsonify([t.to_dict() for t in tasks]), 200

@app.route("/tasks/assignment/<int:assignment_id>/complete/override", methods=["PATCH"])
@admin_or_manager_required()
def manager_complete_assignment(assignment_id):

    assignment = TaskAssignment.query.get_or_404(assignment_id)

    # 🛑 Already completed safeguard
    if assignment.completed:
        return jsonify({"message": "Already completed"}), 200

    # ✅ Mark complete
    assignment.completed = True
    assignment.completed_at = datetime.now(timezone.utc)

    task = assignment.task

    # 🔍 Evaluate overall task completion state
    all_complete = task.assignments and all(a.completed for a in task.assignments)

    # 🔁 If recurring + fully complete → generate next
    if task.repeat_type != "none" and all_complete:
        if not Task.query.filter_by(parent_task_id=task.id).first():
            create_next_repeating_task(task)

    # 📦 Archive if fully complete
    if all_complete:
        task.is_archived = True

    db.session.commit()

    return jsonify(assignment.to_dict()), 200

@app.route("/tasks/<int:task_id>", methods=["PATCH"])
@admin_or_manager_required()
def update_task(task_id):
    task = Task.query.get_or_404(task_id)
    data = request.get_json() or {}

    # 🔴 Prevent editing archived tasks
    if task.is_archived:
        return jsonify({"error": "Archived tasks cannot be edited"}), 400

    # 🔵 Basic fields
    if "title" in data:
        title = (data.get("title") or "").strip()
        if not title:
            return jsonify({"error": "Title required"}), 400
        task.title = title

    if "description" in data:
        task.description = data.get("description")

    # 🔵 Recurrence fields
    repeat_type = data.get("repeat_type", task.repeat_type)
    repeat_interval = data.get("repeat_interval", task.repeat_interval)

    # Validate repeat_type
    if repeat_type not in ["none", "daily", "weekly", "monthly"]:
        return jsonify({"error": "Invalid repeat_type"}), 400

    # Validate interval
    try:
        repeat_interval = int(repeat_interval)
        if repeat_interval < 1:
            raise ValueError
    except:
        return jsonify({"error": "Invalid repeat_interval"}), 400

    # 🔵 Due date handling
    if "due_date" in data:
        due_date_raw = data.get("due_date")
        if due_date_raw:
            try:
                task.due_date = date.fromisoformat(due_date_raw)
            except ValueError:
                return jsonify({"error": "Invalid due_date format (YYYY-MM-DD required)"}), 400
        else:
            task.due_date = None

    # 🔴 Recurring tasks must have due_date
    if repeat_type != "none" and not task.due_date:
        return jsonify({"error": "Recurring tasks require a due date"}), 400

    # Apply recurrence
    task.repeat_type = repeat_type
    task.repeat_interval = repeat_interval

    db.session.commit()

    return jsonify(task.to_dict()), 200


@app.route("/tasks/assignment/<int:assignment_id>", methods=["DELETE"])
@admin_or_manager_required()
def remove_assignment(assignment_id):

    assignment = TaskAssignment.query.get_or_404(assignment_id)
    task = assignment.task

    db.session.delete(assignment)
    db.session.flush()  # Important: update task.assignments in memory

    # 🔥 Check if task now qualifies for recurrence
    if (
        task.repeat_type != "none"
        and task.assignments  # make sure at least one assignment remains
        and all(a.completed for a in task.assignments)
        and not Task.query.filter_by(parent_task_id=task.id).first()
    ):
        create_next_repeating_task(task)
        task.is_archived = True

    db.session.commit()

    return jsonify({"message": "Assignment removed"}), 200

@app.route("/tasks/<int:task_id>/assign", methods=["POST"])
@admin_or_manager_required()
def add_assignment(task_id):
    task = Task.query.get_or_404(task_id)
    data = request.get_json() or {}

    owner_type = data.get("owner_type")
    owner_id = data.get("owner_id")

    if owner_type not in ["admin", "staff"] or not owner_id:
        return jsonify({"error": "Invalid owner"}), 400

    # Prevent duplicates (unique constraint backup)
    existing = TaskAssignment.query.filter_by(
        task_id=task.id,
        owner_type=owner_type,
        owner_id=owner_id
    ).first()

    if existing:
        return jsonify({"error": "Already assigned"}), 400

    assignment = TaskAssignment(
        task_id=task.id,
        owner_type=owner_type,
        owner_id=owner_id
    )

    db.session.add(assignment)
    db.session.commit()

    return jsonify(assignment.to_dict()), 201


@app.route("/tasks/<int:task_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_task(task_id):
    task = Task.query.get_or_404(task_id)

    db.session.delete(task)
    db.session.commit()

    return jsonify({"message": "Task deleted"}), 200



@app.route("/tasks/archived", methods=["GET"])
@admin_or_manager_required()
def get_archived_tasks():

    tasks = (
        Task.query
        .options(
            joinedload(Task.assignments).joinedload(TaskAssignment.admin),
            joinedload(Task.assignments).joinedload(TaskAssignment.staff),
        )
        .filter(Task.is_archived.is_(True))
        .order_by(Task.created_at.desc())
        .all()
    )

    return jsonify([t.to_dict() for t in tasks]), 200













class Consultation(db.Model):
    __tablename__ = "consultations"

    id = db.Column(db.Integer, primary_key=True)

    client_id = db.Column(
        db.Integer,
        db.ForeignKey("clients.id"),
        nullable=False,
        index=True
    )

    created_by_admin_id = db.Column(
        db.Integer,
        db.ForeignKey("admin_users.id"),
        nullable=True
    )

    created_by_staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id"),
        nullable=True
    )

    # 👇 Overall consultation notes (summary, recommendations, disclaimers)
    notes = db.Column(db.Text, nullable=True)

    entries = db.relationship(
        "ConsultationEntry",
        backref="consultation",
        cascade="all, delete-orphan",
        lazy=True
    )

    total_points = db.Column(db.Numeric(10, 2), nullable=True)

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )
    client = db.relationship("Client", lazy="selectin")

    rooms = db.relationship(
        "ConsultationRoom",
        backref="consultation",
        cascade="all, delete-orphan",
        lazy=True
    )

    def to_dict(self):
        return {
            "id": self.id,
            "client_id": self.client_id,
            "notes": self.notes,
            "total_points": self.total_points,
            "created_at": self.created_at.isoformat() if self.created_at else None
        }

@app.route("/consultations", methods=["POST"])
@auth_required()
def create_consultation():
    data = request.get_json() or {}

    client_id = data.get("client_id")
    notes = data.get("notes")

    if not client_id:
        return jsonify({"error": "client_id is required"}), 400

    consultation = Consultation(
        client_id=client_id,
        notes=notes
    )

    # Track who created it
    if request.auth_role == "admin":
        consultation.created_by_admin_id = request.admin.id
    elif request.auth_role == "staff":
        consultation.created_by_staff_id = request.staff.id

    db.session.add(consultation)
    db.session.commit()

    return jsonify(consultation.to_dict()), 201

@app.route("/consultations/<int:consultation_id>", methods=["GET"])
@auth_required()
def get_consultation(consultation_id):
    consultation = Consultation.query.get_or_404(consultation_id)
    client = Client.query.get(consultation.client_id)

    data = consultation.to_dict()
    data["entries"] = [e.to_view_dict() for e in consultation.entries]
    data["rooms"] = [r.to_dict() for r in consultation.rooms]

    # 👇 ADD THIS
    data["client"] = {
        "id": client.id,
        "first_name": client.first_name,
        "last_name": client.last_name,
        "email": client.email,
        "phone": client.phone,
    } if client else None

    return jsonify(data), 200


@app.route("/clients/<int:client_id>/consultations", methods=["GET"])
@auth_required()
def get_client_consultations(client_id):
    consultations = (
        Consultation.query
        .filter_by(client_id=client_id)
        .order_by(Consultation.created_at.desc())
        .all()
    )

    return jsonify([c.to_dict() for c in consultations]), 200

@app.route("/consultations", methods=["GET"])
@admin_or_manager_required()
def get_all_consultations():
    consultations = (
        Consultation.query
        .order_by(Consultation.created_at.desc())
        .all()
    )

    data = []
    for c in consultations:
        c_dict = c.to_dict()
        c_dict["rooms"] = [r.to_dict() for r in c.rooms]
        data.append(c_dict)

    return jsonify(data), 200


@app.route("/consultations/<int:consultation_id>", methods=["PATCH"])
@auth_required()
def update_consultation(consultation_id):
    consultation = Consultation.query.get_or_404(consultation_id)
    data = request.get_json() or {}

    if "notes" in data:
        consultation.notes = data["notes"]

    if "total_points" in data:
        consultation.total_points = data["total_points"]

    db.session.commit()

    return jsonify(consultation.to_dict()), 200

@app.route("/consultations/<int:consultation_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_consultation(consultation_id):
    consultation = Consultation.query.get_or_404(consultation_id)

    db.session.delete(consultation)
    db.session.commit()

    return jsonify({"message": "Consultation deleted"}), 200



class ConsultationRoom(db.Model):
    __tablename__ = "consultation_rooms"

    id = db.Column(db.Integer, primary_key=True)

    consultation_id = db.Column(
        db.Integer,
        db.ForeignKey("consultations.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    label = db.Column(db.String(150), nullable=False)  # "Master Bedroom"

    square_feet = db.Column(db.Integer, nullable=True)

    # optional manual multiplier based on sqft
    sqft_multiplier = db.Column(db.Float, default=1.0)

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    entries = db.relationship(
        "ConsultationEntry",
        backref="room",
        cascade="all, delete-orphan",
        lazy=True
    )

    def to_dict(self):
        return {
            "id": self.id,
            "label": self.label,
            "square_feet": self.square_feet,
            "sqft_multiplier": self.sqft_multiplier,
        }


def get_sqft_multiplier(square_feet):
    if not square_feet:
        return 1

    if square_feet < 150:
        return 1
    elif square_feet < 300:
        return 1.50
    elif square_feet < 500:
        return 2
    else:
        return 3

@app.route("/consultations/<int:consultation_id>/rooms", methods=["POST"])
@auth_required()
def create_consultation_room(consultation_id):
    consultation = Consultation.query.get_or_404(consultation_id)
    data = request.get_json() or {}

    label = data.get("label")
    square_feet = data.get("square_feet")

    if not label:
        return jsonify({"error": "Room label is required"}), 400

    # ✅ SAFE TYPE CONVERSION
    if square_feet in ("", None):
        square_feet = None
    else:
        try:
            square_feet = int(square_feet)
        except ValueError:
            return jsonify({"error": "square_feet must be a number"}), 400

    multiplier = get_sqft_multiplier(square_feet)

    room = ConsultationRoom(
        consultation_id=consultation.id,
        label=label,
        square_feet=square_feet,
        sqft_multiplier=multiplier
    )

    db.session.add(room)
    db.session.commit()

    return jsonify(room.to_dict()), 201


@app.route("/consultations/<int:consultation_id>/rooms", methods=["GET"])
@auth_required()
def get_consultation_rooms(consultation_id):
    consultation = Consultation.query.get_or_404(consultation_id)

    return jsonify([
        r.to_dict() for r in consultation.rooms
    ]), 200

@app.route("/consultation-rooms/<int:room_id>", methods=["PATCH"])
@auth_required()
def update_consultation_room(room_id):
    room = ConsultationRoom.query.get_or_404(room_id)
    data = request.get_json() or {}

    if "label" in data:
        room.label = data["label"]

    if "square_feet" in data:
        sqft = data["square_feet"]

        if sqft in ("", None):
            room.square_feet = None
        else:
            try:
                room.square_feet = int(sqft)
            except ValueError:
                return jsonify({"error": "square_feet must be a number"}), 400

        room.sqft_multiplier = get_sqft_multiplier(room.square_feet)


    db.session.commit()

    return jsonify(room.to_dict()), 200

@app.route("/consultation-rooms/<int:room_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_consultation_room(room_id):
    room = ConsultationRoom.query.get_or_404(room_id)
    consultation = room.consultation

    db.session.delete(room)
    db.session.flush()   # ensures entries removed before recalculation

    # 🔁 Recalculate consultation total
    consultation.total_points = sum(
        e.calculated_points for e in consultation.entries
    )

    db.session.commit()

    return jsonify({"message": "Room deleted"}), 200

class ConsultationSection(db.Model):
    __tablename__ = "consultation_sections"

    id = db.Column(db.Integer, primary_key=True)

    name = db.Column(db.String(100), nullable=False, unique=True)
    description = db.Column(db.Text, nullable=True)

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    items = db.relationship(
        "ConsultationItem",
        backref="section",
        lazy=True,
        cascade="all, delete-orphan"
    )

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "created_at": self.created_at.isoformat() if self.created_at else None
        }
    

@app.route("/consultation/sections", methods=["POST"])
@admin_or_manager_required()
def create_consultation_section():
    data = request.get_json() or {}

    name = data.get("name")
    description = data.get("description")

    if not name:
        return jsonify({"error": "Section name is required"}), 400

    if ConsultationSection.query.filter_by(name=name).first():
        return jsonify({"error": "Section name already exists"}), 400

    section = ConsultationSection(
        name=name,
        description=description
    )

    db.session.add(section)
    db.session.commit()

    return jsonify(section.to_dict()), 201

@app.route("/consultation/sections", methods=["GET"])
@auth_required()
def get_consultation_sections():
    sections = (
        ConsultationSection.query
        .order_by(ConsultationSection.name.asc())
        .all()
    )

    return jsonify([s.to_dict() for s in sections]), 200


@app.route("/consultation/sections/<int:section_id>", methods=["GET"])
@auth_required()
def get_consultation_section(section_id):
    section = ConsultationSection.query.get_or_404(section_id)

    data = section.to_dict()
    data["items"] = [i.to_dict() for i in section.items]

    return jsonify(data), 200

@app.route("/consultation/sections/<int:section_id>", methods=["PATCH"])
@admin_or_manager_required()
def update_consultation_section(section_id):
    section = ConsultationSection.query.get_or_404(section_id)
    data = request.get_json() or {}

    name = data.get("name")
    description = data.get("description")

    if name:
        existing = ConsultationSection.query.filter_by(name=name).first()
        if existing and existing.id != section.id:
            return jsonify({"error": "Section name already exists"}), 400
        section.name = name

    if description is not None:
        section.description = description

    db.session.commit()

    return jsonify(section.to_dict()), 200

@app.route("/consultation/sections/<int:section_id>", methods=["DELETE"])
@admin_required()
def delete_consultation_section(section_id):
    section = ConsultationSection.query.get_or_404(section_id)

    db.session.delete(section)
    db.session.commit()

    return jsonify({"message": "Consultation section deleted"}), 200


class ConsultationItem(db.Model):
    __tablename__ = "consultation_items"

    id = db.Column(db.Integer, primary_key=True)

    section_id = db.Column(
        db.Integer,
        db.ForeignKey("consultation_sections.id"),
        nullable=False
    )

    title = db.Column(db.String(150), nullable=False)
    notes = db.Column(db.Text, nullable=True)

    base_points = db.Column(db.Integer, nullable=False, default=1)

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    def to_dict(self):
        return {
            "id": self.id,
            "section_id": self.section_id,
            "title": self.title,
            "notes": self.notes,
            "base_points": self.base_points,
            "created_at": self.created_at.isoformat() if self.created_at else None
        }

@app.route("/consultation/items", methods=["POST"])
@admin_or_manager_required()
def create_consultation_item():
    data = request.get_json() or {}

    section_id = data.get("section_id")
    title = data.get("title")
    notes = data.get("notes")
    base_points = data.get("base_points", 1)

    if not section_id or not title:
        return jsonify({"error": "section_id and title are required"}), 400

    # Ensure section exists
    section = ConsultationSection.query.get(section_id)
    if not section:
        return jsonify({"error": "Invalid section_id"}), 400

    item = ConsultationItem(
        section_id=section_id,
        title=title,
        notes=notes,
        base_points=base_points
    )

    db.session.add(item)
    db.session.commit()

    return jsonify(item.to_dict()), 201

@app.route("/consultation/items", methods=["GET"])
@admin_or_manager_required()
def get_all_consultation_items():
    items = (
        ConsultationItem.query
        .order_by(ConsultationItem.created_at.desc())
        .all()
    )

    return jsonify([i.to_dict() for i in items]), 200


@app.route("/consultation/sections/<int:section_id>/items", methods=["GET"])
@auth_required()
def get_items_by_section(section_id):
    section = ConsultationSection.query.get_or_404(section_id)

    items = (
        ConsultationItem.query
        .filter_by(section_id=section.id)
        .order_by(ConsultationItem.title.asc())
        .all()
    )

    return jsonify([i.to_dict() for i in items]), 200

@app.route("/consultation/items/<int:item_id>", methods=["GET"])
@auth_required()
def get_consultation_item(item_id):
    item = ConsultationItem.query.get_or_404(item_id)
    return jsonify(item.to_dict()), 200


@app.route("/consultation/items/<int:item_id>", methods=["PATCH"])
@admin_or_manager_required()
def update_consultation_item(item_id):
    item = ConsultationItem.query.get_or_404(item_id)
    data = request.get_json() or {}

    if "section_id" in data:
        section = ConsultationSection.query.get(data["section_id"])
        if not section:
            return jsonify({"error": "Invalid section_id"}), 400
        item.section_id = data["section_id"]

    if "title" in data:
        item.title = data["title"]

    if "notes" in data:
        item.notes = data["notes"]

    if "base_points" in data:
        item.base_points = data["base_points"]

    db.session.commit()

    return jsonify(item.to_dict()), 200


@app.route("/consultation/items/<int:item_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_consultation_item(item_id):
    item = ConsultationItem.query.get_or_404(item_id)

    db.session.delete(item)
    db.session.commit()

    return jsonify({"message": "Consultation item deleted"}), 200


from decimal import Decimal


    
@app.route("/consultation/items/bulk", methods=["POST"])
@admin_or_manager_required()
def create_consultation_items_bulk():
    data = request.get_json() or {}

    section_ids = data.get("section_ids", [])
    title = data.get("title")
    notes = data.get("notes")
    base_points = data.get("base_points", 1)

    if not section_ids or not title:
        return jsonify({"error": "section_ids and title required"}), 400

    created_items = []

    for sid in section_ids:
        section = ConsultationSection.query.get(sid)
        if not section:
            continue

        item = ConsultationItem(
            section_id=sid,
            title=title,
            notes=notes,
            base_points=base_points
        )

        db.session.add(item)
        created_items.append(item)

    db.session.commit()

    return jsonify([i.to_dict() for i in created_items]), 201


class ConsultationMultiplier(db.Model):
    __tablename__ = "consultation_multipliers"

    id = db.Column(db.Integer, primary_key=True)

    label = db.Column(db.String(100), nullable=False)
    multiplier = db.Column(db.Float, nullable=False)  # 2.0, 3.0, 4.0
    notes = db.Column(db.Text, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "label": self.label,
            "multiplier": self.multiplier,
            "notes": self.notes
        }

@app.route("/consultation/multipliers", methods=["POST"])
@admin_or_manager_required()
def create_consultation_multiplier():
    data = request.get_json() or {}

    label = data.get("label")
    multiplier = data.get("multiplier")
    notes = data.get("notes")

    if not label or multiplier is None:
        return jsonify({"error": "label and multiplier are required"}), 400

    m = ConsultationMultiplier(
        label=label,
        multiplier=multiplier,
        notes=notes
    )

    db.session.add(m)
    db.session.commit()

    return jsonify(m.to_dict()), 201


@app.route("/consultation/multipliers", methods=["GET"])
@auth_required()
def get_consultation_multipliers():
    multipliers = (
        ConsultationMultiplier.query
        .order_by(ConsultationMultiplier.multiplier.asc())
        .all()
    )

    return jsonify([m.to_dict() for m in multipliers]), 200

@app.route("/consultation/multipliers/<int:multiplier_id>", methods=["GET"])
@auth_required()
def get_consultation_multiplier(multiplier_id):
    multiplier = ConsultationMultiplier.query.get_or_404(multiplier_id)
    return jsonify(multiplier.to_dict()), 200


@app.route("/consultation/multipliers/<int:multiplier_id>", methods=["PATCH"])
@admin_or_manager_required()
def update_consultation_multiplier(multiplier_id):
    multiplier = ConsultationMultiplier.query.get_or_404(multiplier_id)
    data = request.get_json() or {}

    if "label" in data:
        multiplier.label = data["label"]

    if "multiplier" in data:
        multiplier.multiplier = data["multiplier"]

    if "notes" in data:
        multiplier.notes = data["notes"]

    db.session.commit()

    return jsonify(multiplier.to_dict()), 200

@app.route("/consultation/multipliers/<int:multiplier_id>", methods=["DELETE"])
@admin_required()
def delete_consultation_multiplier(multiplier_id):
    multiplier = ConsultationMultiplier.query.get_or_404(multiplier_id)

    db.session.delete(multiplier)
    db.session.commit()

    return jsonify({"message": "Consultation multiplier deleted"}), 200


from decimal import Decimal, ROUND_HALF_UP

from decimal import Decimal, ROUND_HALF_UP

def calculate_consultation_points(
    base_points: int,
    multipliers: list[float] | None = None,
    room_multiplier: float = 1.0
) -> Decimal:
    """
    Calculates total consultation points.

    Formula:
        (base_points)
        × product of multipliers
        × room_multiplier

    Returns Decimal rounded to 2 decimal places.
    """

    if base_points is None:
        base_points = 0

    total = Decimal(str(base_points))

    # Apply multipliers
    if multipliers:
        for m in multipliers:
            try:
                total *= Decimal(str(m))
            except (TypeError, ValueError):
                continue

    # Apply room multiplier
    try:
        total *= Decimal(str(room_multiplier or 1))
    except (TypeError, ValueError):
        pass

    return total.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

@app.route("/consultation/items/apply-to-all", methods=["POST"])
@admin_or_manager_required()
def create_item_for_all_sections():
    data = request.get_json() or {}

    title = data.get("title")
    notes = data.get("notes")
    base_points = data.get("base_points", 1)

    if not title:
        return jsonify({"error": "title is required"}), 400

    sections = ConsultationSection.query.all()

    created_items = []
    skipped_sections = []

    for section in sections:
        # 🚀 Prevent duplicates
        existing = ConsultationItem.query.filter_by(
            section_id=section.id,
            title=title
        ).first()

        if existing:
            skipped_sections.append(section.name)
            continue

        item = ConsultationItem(
            section_id=section.id,
            title=title,
            notes=notes,
            base_points=base_points
        )

        db.session.add(item)
        created_items.append(item)

    db.session.commit()

    return jsonify({
        "created": [i.to_dict() for i in created_items],
        "skipped": skipped_sections
    }), 201

class ConsultationEntry(db.Model):
    __tablename__ = "consultation_entries"

    id = db.Column(db.Integer, primary_key=True)

    # 👇 Parent consultation
    consultation_id = db.Column(
        db.Integer,
        db.ForeignKey("consultations.id"),
        nullable=False,
        index=True
    )

    # 👇 WHO performed it
    created_by_admin_id = db.Column(
        db.Integer,
        db.ForeignKey("admin_users.id"),
        nullable=True
    )

    created_by_staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id"),
        nullable=True
    )


    quantity = db.Column(
        db.Integer,
        nullable=False,
        default=1,
        server_default="1"
    )

    # 👇 WHAT was evaluated (IDs for linkage)
    section_id = db.Column(db.Integer, nullable=False)
    item_id = db.Column(db.Integer, nullable=False)

    # 👇 SNAPSHOTS (history-safe)
    section_name = db.Column(db.String(100), nullable=False)
    item_title = db.Column(db.String(150), nullable=False)


    # 👇 Modifiers
    multiplier_ids = db.Column(db.JSON, nullable=True)

    # 👇 Result
    calculated_points = db.Column(db.Numeric(10, 2), nullable=False)

    # 👇 Optional notes
    notes = db.Column(db.Text, nullable=True)

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        index=True
    )
    room_id = db.Column(
        db.Integer,
        db.ForeignKey("consultation_rooms.id"),
        nullable=True,
        index=True
    )



    def to_dict(self):
        return {
            "id": self.id,
            "consultation_id": self.consultation_id,
            "client_id": self.consultation.client_id,

            "section_id": self.section_id,
            "section_name": self.section_name,

            "item_id": self.item_id,
            "item_title": self.item_title,
            "quantity": self.quantity,

            "multiplier_ids": self.multiplier_ids,
            "calculated_points": self.calculated_points,
            "room_id": self.room_id,

            "notes": self.notes,
            "created_at": self.created_at.isoformat() if self.created_at else None
            }
    def to_view_dict(self):
        item = ConsultationItem.query.get(self.item_id)
        section = ConsultationSection.query.get(self.section_id)

        multipliers = []
        if self.multiplier_ids:
            multipliers = ConsultationMultiplier.query.filter(
                ConsultationMultiplier.id.in_(self.multiplier_ids)
            ).all()

        return {
            "id": self.id,

            # ───────── Section ─────────
            "section_id": self.section_id,
            "section_name": self.section_name,
            "section_description": section.description if section else None,

            # ───────── Item ─────────
            "item_id": self.item_id,
            "item_title": self.item_title,
            "item_notes": item.notes if item else None,
            "base_points": item.base_points if item else None,
            "quantity": self.quantity,

            # ───────── Room ─────────
            "room_id": self.room_id,
            "room_sqft_multiplier": (
                self.room.sqft_multiplier if self.room_id and self.room else 1
            ),

            # ───────── Multipliers (expanded) ─────────
            "multipliers": [
                {
                    "id": m.id,
                    "label": m.label,
                    "multiplier": m.multiplier,
                    "notes": m.notes,
                }
                for m in multipliers
            ],

            # ───────── Result ─────────
            "calculated_points": self.calculated_points,

            # ───────── Entry Notes ─────────
            "entry_notes": self.notes,

            # ───────── Metadata ─────────
            "created_by": (
                "admin" if self.created_by_admin_id
                else "staff" if self.created_by_staff_id
                else None
            ),

            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

@app.route("/consultations/<int:consultation_id>/entries", methods=["POST"])
@auth_required()
def create_consultation_entry(consultation_id):
    consultation = Consultation.query.get_or_404(consultation_id)
    data = request.get_json() or {}

    section_id = data.get("section_id")
    item_id = data.get("item_id")
    multiplier_ids = data.get("multiplier_ids", [])
    notes = data.get("notes")
    room_id = data.get("room_id")

    # ⭐ Quantity support
    quantity = data.get("quantity", 1)

    # Safety: ensure valid integer
    try:
        quantity = int(quantity)
        if quantity < 1:
            quantity = 1
    except:
        quantity = 1

    if not section_id or not item_id:
        return jsonify({"error": "section_id and item_id are required"}), 400

    # 🔍 Fetch source records
    section = ConsultationSection.query.get_or_404(section_id)
    item = ConsultationItem.query.get_or_404(item_id)

    # 🔍 Fetch room (optional)
    room = None
    if room_id:
        room = ConsultationRoom.query.get_or_404(room_id)

        if room.consultation_id != consultation.id:
            return jsonify({"error": "Room does not belong to this consultation"}), 400

    # 🔍 Fetch multipliers
    multipliers = []
    if multiplier_ids:
        multipliers = ConsultationMultiplier.query.filter(
            ConsultationMultiplier.id.in_(multiplier_ids)
        ).all()

    multiplier_values = [m.multiplier for m in multipliers]

    # 🧮 Base calculation WITH QUANTITY
    base_points_total = item.base_points * quantity

    calculated_points = calculate_consultation_points(
        base_points=base_points_total,
        multipliers=multiplier_values,
        room_multiplier=room.sqft_multiplier if room else 1
    )

    # 🧱 Create entry
    entry = ConsultationEntry(
        consultation_id=consultation.id,
        room_id=room.id if room else None,

        created_by_admin_id=getattr(request, "admin", None).id if hasattr(request, "admin") else None,
        created_by_staff_id=getattr(request, "staff", None).id if hasattr(request, "staff") else None,

        section_id=section.id,
        item_id=item.id,

        section_name=section.name,
        item_title=item.title,

        multiplier_ids=multiplier_ids,
        quantity=quantity,
        calculated_points=calculated_points,
        notes=notes
    )

    db.session.add(entry)
    db.session.flush()

    # 🔁 Update consultation total
    consultation.total_points = sum(
        e.calculated_points for e in consultation.entries
    )

    db.session.commit()

    return jsonify(entry.to_dict()), 201


@app.route("/consultations/<int:consultation_id>/entries", methods=["GET"])
@auth_required()
def get_consultation_entries(consultation_id):
    consultation = Consultation.query.get_or_404(consultation_id)

    return jsonify([
        e.to_view_dict() for e in consultation.entries
    ]), 200


@app.route("/consultation-entries/<int:entry_id>", methods=["GET"])
@auth_required()
def get_consultation_entry(entry_id):
    entry = ConsultationEntry.query.get_or_404(entry_id)
    return jsonify(entry.to_dict()), 200


# ✅ Public Client Cleaning + Consultation Portal
@app.route("/cleaning", methods=["POST"])
def view_client_cleaning():
    data = request.get_json() or {}

    last_name = data.get("last_name", "").strip().lower()
    last4 = data.get("last4", "").strip()

    if not last_name or not last4:
        return jsonify({"error": "Last name and last 4 digits of phone required"}), 400

    # ─── Match client ─────────────────────────────────────────────
    clients = Client.query.all()
    matched = None

    for client in clients:
        phone_digits = "".join(filter(str.isdigit, client.phone or ""))
        if (
            client.last_name.strip().lower() == last_name
            and phone_digits.endswith(last4)
        ):
            matched = client
            break

    if not matched:
        return jsonify({"error": "Client not found"}), 404

    # ─── Client Core Info ─────────────────────────────────────────
    client_dict = matched.to_dict(
        include_assignments=True,
        include_schedules=True
    )

    # ─── Shifts ───────────────────────────────────────────────────
    shifts = (
        ClientWorkShift.query
        .filter_by(client_id=matched.id)
        .order_by(ClientWorkShift.check_in_at.desc())
        .all()
    )
    shift_dicts = [s.to_dict() for s in shifts]

    # ─── Consultations ────────────────────────────────────────────
    consultations = (
        Consultation.query
        .filter_by(client_id=matched.id)
        .order_by(Consultation.created_at.desc())
        .all()
    )

    consultation_dicts = []
    for consultation in consultations:
        c_dict = consultation.to_dict()
        c_dict["rooms"] = [r.to_dict() for r in consultation.rooms]

        # Performed by:
        if consultation.created_by_admin_id:
            admin = AdminUser.query.get(consultation.created_by_admin_id)
            c_dict["performed_by"] = {
                "role": "admin",
                "username": admin.username if admin else None,
                "profile": admin.profile.to_dict() if admin and admin.profile else None
            }
        elif consultation.created_by_staff_id:
            staff = Staff.query.get(consultation.created_by_staff_id)
            c_dict["performed_by"] = {
                "role": "staff",
                "username": staff.username if staff else None,
                "profile": staff.profile.to_dict() if staff and staff.profile else None
            }
        else:
            c_dict["performed_by"] = None

        # Consultation entries
        c_dict["entries"] = [
            e.to_view_dict() for e in consultation.entries
        ]

        consultation_dicts.append(c_dict)

    # ─── Completed Checklist Sessions ─────────────────────────────
    completed_checklists = []

    checklist_sessions = (
        ChecklistSession.query
        .join(Consultation, ChecklistSession.consultation_id == Consultation.id)
        .filter(
            Consultation.client_id == matched.id,
            ChecklistSession.status == "completed"
        )
        .order_by(ChecklistSession.created_at.desc())
        .all()
    )

    for session in checklist_sessions:
        session_dict = session.to_dict()

        # Completed entries only
        completed_entries = (
            ChecklistEntry.query
            .filter_by(
                checklist_session_id=session.id,
                completed=True
            )
            .order_by(ChecklistEntry.completed_at.asc())
            .all()
        )

        session_dict["entries"] = [e.to_dict() for e in completed_entries]
        completed_checklists.append(session_dict)

    # ─── Final Payload ────────────────────────────────────────────
    return jsonify({
        "client": client_dict,
        "shifts": shift_dicts,
        "consultations": consultation_dicts,
        "completed_checklists": completed_checklists  # ✅ new!
    }), 200


@app.route("/consultation-entries/<int:entry_id>", methods=["PATCH"])
@auth_required()
def update_consultation_entry(entry_id):
    entry = ConsultationEntry.query.get_or_404(entry_id)
    data = request.get_json() or {}

    # ⭐ Update multipliers
    if "multiplier_ids" in data:
        entry.multiplier_ids = data["multiplier_ids"]

    # ⭐ Update quantity
    if "quantity" in data:
        try:
            qty = int(data["quantity"])
            entry.quantity = max(qty, 1)
        except:
            entry.quantity = 1

    # ⭐ Update notes
    if "notes" in data:
        entry.notes = data["notes"]

    # ─────────────────────────────
    # 🔁 RECALCULATE POINTS
    # ─────────────────────────────
    item = ConsultationItem.query.get(entry.item_id)

    multipliers = []
    if entry.multiplier_ids:
        multipliers = ConsultationMultiplier.query.filter(
            ConsultationMultiplier.id.in_(entry.multiplier_ids)
        ).all()

    multiplier_values = [m.multiplier for m in multipliers]

    # ⭐ QUANTITY INCLUDED
    base_points_total = item.base_points * (entry.quantity or 1)

    entry.calculated_points = calculate_consultation_points(
        base_points=base_points_total,
        multipliers=multiplier_values,
        room_multiplier=entry.room.sqft_multiplier if entry.room else 1
    )

    # 🔁 Update consultation total
    entry.consultation.total_points = sum(
        e.calculated_points for e in entry.consultation.entries
    )

    db.session.commit()

    return jsonify(entry.to_dict()), 200

@app.route("/consultation-entries/<int:entry_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_consultation_entry(entry_id):
    entry = ConsultationEntry.query.get_or_404(entry_id)
    consultation = entry.consultation

    db.session.delete(entry)
    db.session.flush()

    consultation.total_points = sum(
        e.calculated_points for e in consultation.entries
    )

    db.session.commit()

    return jsonify({"message": "Consultation entry deleted"}), 200

@app.route("/consultations/<int:consultation_id>/clone-template", methods=["GET"])
@auth_required()
def clone_consultation_template(consultation_id):
    consultation = Consultation.query.get_or_404(consultation_id)

    rooms = []
    entries = []

    for room in consultation.rooms:
        rooms.append(room.to_dict())

    for entry in consultation.entries:
        entries.append(entry.to_dict())

    return jsonify({
        "rooms": rooms,
        "entries": entries
    })


@app.route("/clients/<int:client_id>/latest-consultation", methods=["GET"])
@auth_required()
def get_latest_consultation(client_id):

    consultation = (
        Consultation.query
        .filter_by(client_id=client_id)
        .order_by(Consultation.created_at.desc())
        .offset(1)   # 👈 skip newest consultation
        .first()
    )

    if not consultation:
        return jsonify({"consultation_id": None})

    return jsonify({
        "consultation_id": consultation.id
    })

from decimal import Decimal

@app.route("/consultations/<int:consultation_id>/prefill", methods=["POST"])
@auth_required()
def prefill_consultation(consultation_id):

    consultation = Consultation.query.get_or_404(consultation_id)
    data = request.get_json() or {}

    rooms = data.get("rooms", [])
    entries = data.get("entries", [])

    room_map = {}
    total_points = Decimal("0.00")

    # ─────────────────────────────
    # Clone Rooms
    # ─────────────────────────────
    new_rooms = []

    for room in rooms:
        new_room = ConsultationRoom(
            consultation_id=consultation.id,
            label=room["label"],
            square_feet=room.get("square_feet"),
            sqft_multiplier=room.get("sqft_multiplier", 1)
        )

        new_rooms.append(new_room)

    db.session.add_all(new_rooms)
    db.session.flush()   # IDs assigned here

    for old_room, new_room in zip(rooms, new_rooms):
        room_map[old_room["id"]] = new_room.id

    # ─────────────────────────────
    # Clone Entries
    # ─────────────────────────────
    new_entries = []

    for entry in entries:

        points = Decimal(str(entry["calculated_points"]))

        new_entry = ConsultationEntry(
            consultation_id=consultation.id,
            room_id=room_map.get(entry["room_id"]),
            section_id=entry["section_id"],
            item_id=entry["item_id"],
            section_name=entry["section_name"],
            item_title=entry["item_title"],
            multiplier_ids=entry["multiplier_ids"],
            quantity=entry.get("quantity", 1),
            calculated_points=points,
            notes=entry.get("notes")
        )

        total_points += points
        new_entries.append(new_entry)

    db.session.add_all(new_entries)

    # ─────────────────────────────
    # Set Consultation Total
    # ─────────────────────────────
    consultation.total_points = total_points

    db.session.commit()

    return jsonify({"message": "Consultation template copied"}), 200




























class ChecklistSession(db.Model):
    __tablename__ = "checklist_sessions"

    id = db.Column(db.Integer, primary_key=True)

    consultation_id = db.Column(
        db.Integer,
        db.ForeignKey("consultations.id"),
        nullable=False,
        index=True
    )

    # ✅ THIS LINE WAS MISSING — ADD IT HERE
    consultation = db.relationship("Consultation", lazy="selectin")

    created_by_admin_id = db.Column(
        db.Integer,
        db.ForeignKey("admin_users.id"),
        nullable=True
    )
    created_by_staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id"),
        nullable=True
    )

    label = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(50), default="pending")

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    entries = db.relationship(
        "ChecklistEntry",
        backref="session",
        cascade="all, delete-orphan"
    )

    def to_dict(self):
        consultation = self.consultation
        client = consultation.client if consultation else None

        return {
            "id": self.id,
            "consultation_id": self.consultation_id,
            "label": self.label,
            "status": self.status,
            "created_at": self.created_at.isoformat(),

            "created_by": {
                "role": "admin" if self.created_by_admin_id else "staff",
                "id": self.created_by_admin_id or self.created_by_staff_id
            },

            # ✅ CLIENT NOW WORKS
            "client": {
                "id": client.id,
                "first_name": client.first_name,
                "last_name": client.last_name,
            } if client else None
        }

@app.route("/checklist-sessions", methods=["POST"])
@auth_required()
def create_checklist_session():
    data = request.get_json() or {}

    consultation_id = data.get("consultation_id")
    label = data.get("label")
    status = data.get("status", "pending")  # default = "pending"

    if not consultation_id:
        return jsonify({"error": "consultation_id is required"}), 400

    session = ChecklistSession(
        consultation_id=consultation_id,
        label=label,
        status=status
    )

    if request.auth_role == "admin":
        session.created_by_admin_id = request.admin.id
    elif request.auth_role == "staff":
        session.created_by_staff_id = request.staff.id

    db.session.add(session)
    db.session.commit()

    return jsonify(session.to_dict()), 201

@app.route("/checklist-sessions/<int:session_id>", methods=["GET"])
@auth_required()
def get_checklist_session(session_id):
    session = ChecklistSession.query.get_or_404(session_id)
    return jsonify(session.to_dict()), 200

@app.route("/checklist-sessions/by-consultation/<int:consultation_id>", methods=["GET"])
@auth_required()
def get_sessions_by_consultation(consultation_id):
    sessions = (
        ChecklistSession.query
        .filter_by(consultation_id=consultation_id)
        .order_by(ChecklistSession.created_at.desc())
        .all()
    )

    return jsonify([s.to_dict() for s in sessions]), 200

@app.route("/checklist-sessions/<int:session_id>", methods=["PATCH"])
@auth_required()
def update_checklist_session(session_id):
    session = ChecklistSession.query.get_or_404(session_id)
    data = request.get_json() or {}

    if "label" in data:
        session.label = data["label"]

    if "status" in data:
        session.status = data["status"]  # No restriction — let frontend manage

    db.session.commit()
    return jsonify(session.to_dict()), 200

@app.route("/checklist-sessions/<int:session_id>", methods=["DELETE"])
@auth_required()
def delete_checklist_session(session_id):
    session = ChecklistSession.query.get_or_404(session_id)

    db.session.delete(session)
    db.session.commit()

    return jsonify({"message": "Checklist session deleted"}), 200



class ChecklistEntry(db.Model):
    __tablename__ = "checklist_entries"

    id = db.Column(db.Integer, primary_key=True)

    checklist_session_id = db.Column(db.Integer, db.ForeignKey("checklist_sessions.id"), nullable=False, index=True)
    consultation_entry_id = db.Column(db.Integer, db.ForeignKey("consultation_entries.id"), nullable=False)

    completed = db.Column(db.Boolean, default=False)
    completed_by_admin_id = db.Column(db.Integer, db.ForeignKey("admin_users.id"), nullable=True)
    completed_by_staff_id = db.Column(db.Integer, db.ForeignKey("staff_users.id"), nullable=True)

    note = db.Column(db.Text, nullable=True)
    completed_at = db.Column(db.DateTime)

    consultation_entry = db.relationship("ConsultationEntry")
    admin = db.relationship("AdminUser")
    staff = db.relationship("Staff")

    def to_dict(self):
        # Who completed it
        role = "admin" if self.completed_by_admin_id else "staff" if self.completed_by_staff_id else None
        user = self.admin if role == "admin" else self.staff if role == "staff" else None
        profile = user.profile if user and hasattr(user, "profile") else None

        # Linked consultation entry (THIS IS THE KEY)
        ce = self.consultation_entry

        return {
            "id": self.id,
            "session_id": self.checklist_session_id,
            "completed": self.completed,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "note": self.note,

            # 👤 Completed by
            "completed_by": {
                "role": role,
                "id": self.completed_by_admin_id or self.completed_by_staff_id,
                "name": (
                    f"{profile.first_name} {profile.last_name[0]}."
                    if profile and profile.first_name and profile.last_name
                    else None
                ),
                "profile": profile.to_dict() if profile else None,
            },

            # 🧠 Consultation snapshot (THIS FIXES “Unnamed Task”)
            "consultation_entry": {
                "id": ce.id,
                "section_name": ce.section_name,
                "item_title": ce.item_title,
                "calculated_points": ce.calculated_points,
                "notes": ce.notes,
            } if ce else None,
        }


@app.route("/checklist-entries", methods=["POST"])
@auth_required()
def create_checklist_entry():
    data = request.get_json() or {}

    session_id = data.get("checklist_session_id")
    consultation_entry_id = data.get("consultation_entry_id")
    note = data.get("note", "")
    completed = data.get("completed", False)

    if not session_id or not consultation_entry_id:
        return jsonify({"error": "checklist_session_id and consultation_entry_id are required"}), 400

    entry = ChecklistEntry(
        checklist_session_id=session_id,
        consultation_entry_id=consultation_entry_id,
        note=note,
        completed=completed,
        completed_at=datetime.now(timezone.utc) if completed else None
    )

    # Track who created/completed it
    if completed:
        if request.auth_role == "admin":
            entry.completed_by_admin_id = request.admin.id
        elif request.auth_role == "staff":
            entry.completed_by_staff_id = request.staff.id

    db.session.add(entry)
    db.session.commit()

    return jsonify(entry.to_dict()), 201


@app.route("/checklist-entries/<int:entry_id>", methods=["GET"])
@auth_required()
def get_checklist_entry(entry_id):
    entry = ChecklistEntry.query.get_or_404(entry_id)
    return jsonify(entry.to_dict()), 200


@app.route("/checklist-entries/by-session/<int:session_id>", methods=["GET"])
@auth_required()
def get_entries_by_session(session_id):
    entries = (
        ChecklistEntry.query
        .filter_by(checklist_session_id=session_id)
        .order_by(ChecklistEntry.id.asc())
        .all()
    )
    return jsonify([e.to_dict() for e in entries]), 200


@app.route("/checklist-entries/<int:entry_id>", methods=["PATCH"])
@auth_required()
def update_checklist_entry(entry_id):
    entry = ChecklistEntry.query.get_or_404(entry_id)
    data = request.get_json() or {}

    # 🔒 Permission
    if request.auth_role == "staff" and request.staff.role != "manager":
        return jsonify({"error": "Forbidden"}), 403

    # ✅ Toggle completed (existing logic)
    if "completed" in data:
        entry.completed = data["completed"]
        entry.completed_at = datetime.now(timezone.utc) if data["completed"] else None

        if entry.completed:
            if request.auth_role == "admin":
                entry.completed_by_admin_id = request.admin.id
                entry.completed_by_staff_id = None
            elif request.auth_role == "staff":
                entry.completed_by_staff_id = request.staff.id
                entry.completed_by_admin_id = None
        else:
            entry.completed_by_admin_id = None
            entry.completed_by_staff_id = None
            entry.completed_at = None

    # 🧠 REASSIGN COMPLETED BY (NEW)
    if entry.completed:
        if "completed_by_admin_id" in data:
            entry.completed_by_admin_id = data["completed_by_admin_id"]
            entry.completed_by_staff_id = None

        if "completed_by_staff_id" in data:
            entry.completed_by_staff_id = data["completed_by_staff_id"]
            entry.completed_by_admin_id = None

    if "note" in data:
        entry.note = data["note"]

    db.session.commit()
    return jsonify(entry.to_dict()), 200


@app.route("/checklist-entries/<int:entry_id>", methods=["DELETE"])
@auth_required()
def delete_checklist_entry(entry_id):
    entry = ChecklistEntry.query.get_or_404(entry_id)

    db.session.delete(entry)
    db.session.commit()

    return jsonify({"message": "Checklist entry deleted"}), 200


@app.route("/checklist-sessions/all", methods=["GET"])
@auth_required()
def get_all_checklist_sessions():
    # Allow admin + manager
    if request.auth_role == "staff" and request.staff.role != "manager":
        return jsonify({"error": "Forbidden"}), 403

    sessions = (
        ChecklistSession.query
        .order_by(ChecklistSession.created_at.desc())
        .all()
    )

    return jsonify([s.to_dict() for s in sessions]), 200







class StaffInventory(db.Model):
    __tablename__ = "staff_inventory"

    id = db.Column(db.Integer, primary_key=True)

    staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    item_id = db.Column(
        db.Integer,
        db.ForeignKey("inventory_items.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    quantity = db.Column(db.Integer, nullable=False, default=0)

    staff = db.relationship("Staff", lazy="joined")
    item = db.relationship("InventoryItem", lazy="joined")

    __table_args__ = (
        db.UniqueConstraint("staff_id", "item_id", name="uq_staff_item"),
    )

    def to_dict(self):
        return {
            "staff_id": self.staff_id,
            "staff_name": self.staff.username if self.staff else None,
            "item_id": self.item_id,
            "item_name": self.item.name if self.item else None,
            "quantity": self.quantity,
        }

@app.route("/inventory/items/<int:item_id>/assign", methods=["POST"])
@admin_or_manager_required()
def assign_inventory_to_staff(item_id):
    data = request.get_json() or {}
    staff_id = data.get("staff_id")
    qty = int(data.get("quantity", 0))

    if qty <= 0:
        return jsonify({"error": "Quantity must be greater than 0"}), 400

    item = InventoryItem.query.get_or_404(item_id)

    if item.total_inventory < qty:
        return jsonify({"error": "Not enough inventory available"}), 400

    inv = StaffInventory.query.filter_by(
        staff_id=staff_id,
        item_id=item.id
    ).first()

    if inv:
        inv.quantity += qty
    else:
        inv = StaffInventory(
            staff_id=staff_id,
            item_id=item.id,
            quantity=qty
        )
        db.session.add(inv)

    item.total_inventory -= qty

    db.session.commit()

    return jsonify({
        "item": item.to_dict(),
        "staff_inventory": inv.to_dict()
    }), 200


@app.route("/inventory/items/<int:item_id>/return", methods=["POST"])
@admin_or_manager_required()
def return_inventory_from_staff(item_id):
    data = request.get_json() or {}
    staff_id = data.get("staff_id")
    qty = int(data.get("quantity", 0))

    inv = StaffInventory.query.filter_by(
        staff_id=staff_id,
        item_id=item_id
    ).first_or_404()

    if qty <= 0 or qty > inv.quantity:
        return jsonify({"error": "Invalid return quantity"}), 400

    inv.quantity -= qty
    inv.item.total_inventory += qty

    if inv.quantity == 0:
        db.session.delete(inv)

    db.session.commit()

    return jsonify({"success": True}), 200



class PurchaseHistory(db.Model):
    __tablename__ = "purchase_history"

    id = db.Column(db.Integer, primary_key=True)

    item_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "inventory_items.id",
            ondelete="CASCADE"   # 🔥 THIS WAS MISSING
        ),
        nullable=False
    )

    total_cost = db.Column(db.Numeric(10, 2), nullable=False, default=0.00)
    quantity = db.Column(db.Integer, nullable=False, default=1)
    description = db.Column(db.Text, nullable=True)
    purchase_date = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    receipt_image_url = db.Column(db.String(500), nullable=True)

    added_by_role = db.Column(db.String(20), nullable=False)
    added_by_id = db.Column(db.Integer, nullable=False)
    added_by_username = db.Column(db.String(100), nullable=False)

    item = db.relationship("InventoryItem")


    def to_dict(self):
        return {
            "id": self.id,
            "item_name": self.item.name if self.item else "Unknown Item",
            "item_id": self.item_id,
            "total_cost": float(self.total_cost), # Convert decimal to float for JSON
            "quantity": self.quantity,
            "description": self.description,
            "purchase_date": self.purchase_date.isoformat(),
            "receipt_image_url": self.receipt_image_url,
            "added_by": {
                "username": self.added_by_username,
                "role": self.added_by_role,
                "id": self.added_by_id
            }
        }
    
@app.route("/purchases", methods=["POST"])
@admin_or_manager_required()
def add_purchase():
    data = request.get_json() or {}
    
    item_id = data.get("item_id")
    quantity = data.get("quantity", 1)
    total_cost = data.get("total_cost", 0.0)  # 👈 Added cost extraction
    description = data.get("description")
    image_url = data.get("image_url")
    date_str = data.get("purchase_date") 

    if not item_id:
        return jsonify({"error": "item_id is required"}), 400

    item = InventoryItem.query.get(item_id)
    if not item:
        return jsonify({"error": "Item not found"}), 404

    # Determine who is logged in from the request decorators
    if hasattr(request, "admin"):
        user_id = request.admin.id
        username = request.admin.username
        role = "admin"
    else:
        user_id = request.staff.id
        username = request.staff.username
        role = request.staff.role 

    try:
        new_purchase = PurchaseHistory(
            item_id=item.id,
            quantity=int(quantity),
            total_cost=float(total_cost),  # 👈 Added to model instantiation
            description=description,
            receipt_image_url=image_url,
            added_by_role=role,
            added_by_id=user_id,
            added_by_username=username
        )
        
        if date_str:
            # Handle possible ISO format strings from JS (YYYY-MM-DD)
            try:
                new_purchase.purchase_date = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
            except ValueError:
                # Fallback if the date string is just YYYY-MM-DD
                new_purchase.purchase_date = datetime.strptime(date_str, '%Y-%m-%d')

        # Logic: Increment the inventory count
        item.total_inventory += int(quantity)

        db.session.add(new_purchase)
        db.session.commit()

        return jsonify({
            "message": "Purchase recorded and inventory updated",
            "purchase": new_purchase.to_dict()
        }), 201

    except Exception as e:
        db.session.rollback()
        print(f"🔥 Error adding purchase: {str(e)}") # Helpful for debugging Render logs
        return jsonify({"error": str(e)}), 500

@app.route("/purchases", methods=["GET"])
@auth_required() # All staff can see the history
def get_purchase_history():
    purchases = PurchaseHistory.query.order_by(PurchaseHistory.purchase_date.desc()).all()
    return jsonify([p.to_dict() for p in purchases]), 200

@app.route("/purchases/<int:purchase_id>", methods=["PUT"])
@admin_or_manager_required()
def update_purchase(purchase_id):
    data = request.get_json() or {}
    purchase = PurchaseHistory.query.get(purchase_id)

    if not purchase:
        return jsonify({"error": "Purchase record not found"}), 404

    try:
        # 1. Handle Quantity/Inventory Sync
        if "quantity" in data:
            new_qty = int(data["quantity"])
            old_qty = purchase.quantity
            diff = new_qty - old_qty
            
            # Adjust the main inventory by the difference
            if purchase.item:
                purchase.item.total_inventory += diff
            purchase.quantity = new_qty

        # 2. Handle Cost Update (New)
        if "total_cost" in data:
            purchase.total_cost = float(data["total_cost"])

        # 3. Update other fields
        if "description" in data:
            purchase.description = data["description"]
        if "image_url" in data:
            purchase.receipt_image_url = data["image_url"]
            
        if "purchase_date" in data:
            date_str = data["purchase_date"]
            try:
                # Handles ISO strings or YYYY-MM-DD
                purchase.purchase_date = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
            except ValueError:
                purchase.purchase_date = datetime.strptime(date_str, '%Y-%m-%d')

        db.session.commit()
        
        return jsonify({
            "message": "Purchase updated successfully",
            "purchase": purchase.to_dict()
        }), 200

    except Exception as e:
        db.session.rollback()
        print(f"🔥 Error updating purchase {purchase_id}: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route("/purchases/<int:purchase_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_purchase(purchase_id):
    purchase = PurchaseHistory.query.get(purchase_id)

    if not purchase:
        return jsonify({"error": "Purchase record not found"}), 404

    try:
        # Subtract the quantity from the inventory before deleting the record
        item = purchase.item
        if item:
            item.total_inventory -= purchase.quantity
            # Logic check: prevent negative inventory if desired
            if item.total_inventory < 0:
                item.total_inventory = 0

        db.session.delete(purchase)
        db.session.commit()

        return jsonify({"message": "Purchase deleted and inventory adjusted"}), 200

    except Exception as e:
        db.session.rollback()
        return jsonify({"error": str(e)}), 500

class InventoryItem(db.Model):
    __tablename__ = "inventory_items"

    id = db.Column(db.Integer, primary_key=True)

    name = db.Column(db.String(150), nullable=False)
    category = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=True)
    image_url = db.Column(db.String(500), nullable=True)

    total_inventory = db.Column(db.Integer, nullable=False, default=0)

    staff_requirements = db.relationship(
        "ItemStaffRequirement",
        backref="item",
        cascade="all, delete-orphan",
        lazy="selectin"
    )

    # ✅ THIS LINE IS REQUIRED
    purchase_history = db.relationship(
        "PurchaseHistory",
        cascade="all, delete-orphan",
        passive_deletes=True,   # 🔥 THIS IS THE KEY
        lazy="selectin"
    )

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "image_url": self.image_url,
            "total_inventory": self.total_inventory,
            "staff_requirements": [
                r.to_dict() for r in self.staff_requirements
            ],
        }


class ItemStaffRequirement(db.Model):
    __tablename__ = "item_staff_requirements"

    id = db.Column(db.Integer, primary_key=True)

    item_id = db.Column(
        db.Integer,
        db.ForeignKey("inventory_items.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    required_quantity = db.Column(
        db.Integer,
        nullable=False,
        default=0
    )

    staff = db.relationship("Staff", lazy="joined")

    __table_args__ = (
        db.UniqueConstraint("item_id", "staff_id", name="uq_item_staff"),
    )
    

    def to_dict(self):
        return {
            "staff_id": self.staff_id,
            "staff_name": self.staff.username if self.staff else None,
            "required_quantity": self.required_quantity,
        }

    def __repr__(self):
        return (
            f"<ItemStaffRequirement "
            f"item={self.item_id} "
            f"staff={self.staff_id} "
            f"qty={self.required_quantity}>"
        )





@app.route("/inventory/items", methods=["POST"])
@admin_or_manager_required()
def create_inventory_item():
    data = request.get_json() or {}

    item = InventoryItem(
        name=data["name"],
        category=data["category"],
        description=data.get("description"),
        image_url=data.get("image_url"),
        total_inventory=data.get("total_inventory", 0),
    )

    db.session.add(item)
    db.session.flush()  # get item.id

    assigned_total = 0

    for req in data.get("staff_requirements", []):
        qty = int(req.get("required_quantity", 0))
        staff_id = req["staff_id"]

        if qty <= 0:
            continue

        assigned_total += qty

        # 1️⃣ Save the requirement (planning / reference)
        db.session.add(
            ItemStaffRequirement(
                item_id=item.id,
                staff_id=staff_id,
                required_quantity=qty,
            )
        )

        # 2️⃣ Seed staff inventory (ACTUAL ownership)
        db.session.add(
            StaffInventory(
                staff_id=staff_id,
                item_id=item.id,
                quantity=qty,
            )
        )

    # 3️⃣ Enforce inventory availability
    if assigned_total > item.total_inventory:
        db.session.rollback()
        return jsonify({
            "error": "Assigned staff quantities exceed available inventory"
        }), 400

    # 4️⃣ Subtract what was given out
    item.total_inventory -= assigned_total

    db.session.commit()
    return jsonify(item.to_dict()), 201


@app.route("/inventory/items", methods=["GET"])
@admin_or_manager_required()
def list_inventory_items():
    items = InventoryItem.query.order_by(InventoryItem.name.asc()).all()
    return jsonify([i.to_dict() for i in items])


@app.route("/inventory/items/<int:item_id>", methods=["GET"])
@admin_or_manager_required()
def get_inventory_item(item_id):
    item = InventoryItem.query.get_or_404(item_id)

    staff_inventory = StaffInventory.query.filter_by(
        item_id=item.id
    ).all()

    data = item.to_dict()
    data["staff_inventory"] = [inv.to_dict() for inv in staff_inventory]

    return jsonify(data)


@app.route("/inventory/items/<int:item_id>", methods=["PUT"])
@admin_or_manager_required()
def update_inventory_item(item_id):
    item = InventoryItem.query.get_or_404(item_id)
    data = request.get_json() or {}

    item.name = data.get("name", item.name)
    item.category = data.get("category", item.category)
    item.description = data.get("description", item.description)
    item.image_url = data.get("image_url", item.image_url)
    item.total_inventory = data.get(
        "total_inventory", item.total_inventory
    )

    # 🔁 Replace staff requirements if provided
    if "staff_requirements" in data:
        item.staff_requirements.clear()

        for req in data["staff_requirements"]:
            item.staff_requirements.append(
                ItemStaffRequirement(
                    staff_id=req["staff_id"],
                    required_quantity=req.get("required_quantity", 0),
                )
            )

    db.session.commit()
    return jsonify(item.to_dict())


@app.route("/inventory/categories", methods=["GET"])
@admin_or_manager_required()
def list_inventory_categories():
    rows = (
        db.session.query(InventoryItem.category)
        .distinct()
        .order_by(InventoryItem.category.asc())
        .all()
    )

    categories = [r[0] for r in rows if r[0]]
    return jsonify(categories)


@app.route("/inventory/items/<int:item_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_inventory_item(item_id):
    item = InventoryItem.query.get_or_404(item_id)
    db.session.delete(item)
    db.session.commit()

    return jsonify({"success": True}), 200



@app.route("/inventory/items/<int:item_id>/staff/<int:staff_id>", methods=["PUT"])
@admin_or_manager_required()
def upsert_staff_requirement(item_id, staff_id):
    data = request.get_json() or {}
    qty = data.get("required_quantity", 0)

    item = InventoryItem.query.get_or_404(item_id)

    req = ItemStaffRequirement.query.filter_by(
        item_id=item.id,
        staff_id=staff_id
    ).first()

    if req:
        req.required_quantity = qty
    else:
        req = ItemStaffRequirement(
            item_id=item.id,
            staff_id=staff_id,
            required_quantity=qty
        )
        db.session.add(req)

    db.session.commit()
    return jsonify(item.to_dict())


@app.route(
    "/inventory/items/<int:item_id>/staff/<int:staff_id>",
    methods=["DELETE"]
)
@admin_or_manager_required()
def remove_staff_requirement(item_id, staff_id):
    req = ItemStaffRequirement.query.filter_by(
        item_id=item_id,
        staff_id=staff_id
    ).first_or_404()

    db.session.delete(req)
    db.session.commit()

    return jsonify({"success": True})




@app.route("/inventory/items/<int:item_id>/staff-requirements", methods=["PUT"])
@admin_or_manager_required()
def update_item_staff_requirements(item_id):
    item = InventoryItem.query.get_or_404(item_id)
    data = request.get_json() or {}

    # ✅ SAFE: clear via relationship
    item.staff_requirements.clear()
    db.session.flush()

    for req in data.get("staff_requirements", []):
        item.staff_requirements.append(
            ItemStaffRequirement(
                staff_id=req["staff_id"],
                required_quantity=req.get("required_quantity", 0),
            )
        )

    db.session.commit()
    return jsonify(item.to_dict())

@app.route("/inventory/staff", methods=["GET"])
@admin_or_manager_required()
def get_all_staff_inventory():
    rows = (
        db.session.query(
            Staff,
            InventoryItem,
            ItemStaffRequirement,
            StaffInventory,
            UserProfile,
        )
        # ✅ BASE: staff + requirements
        .join(
            ItemStaffRequirement,
            ItemStaffRequirement.staff_id == Staff.id
        )
        .join(
            InventoryItem,
            InventoryItem.id == ItemStaffRequirement.item_id
        )
        # ✅ OPTIONAL: inventory may not exist yet
        .outerjoin(
            StaffInventory,
            db.and_(
                StaffInventory.staff_id == Staff.id,
                StaffInventory.item_id == InventoryItem.id,
            )
        )
        .outerjoin(UserProfile, UserProfile.staff_id == Staff.id)
        .order_by(Staff.username.asc(), InventoryItem.name.asc())
        .all()
    )

    result = {}

    for staff, item, req, inv, profile in rows:
        if staff.id not in result:
            result[staff.id] = {
                "staff_id": staff.id,
                "username": staff.username,
                "display_name": (
                    f"{profile.first_name} {profile.last_name}".strip()
                    if profile and (profile.first_name or profile.last_name)
                    else staff.username
                ),
                "photo_url": profile.photo_url if profile else None,
                "items": []
            }

        result[staff.id]["items"].append({
            "item_id": item.id,
            "item_name": item.name,
            "item_image_url": item.image_url,
            "quantity": inv.quantity if inv else 0,        # ✅ DEFAULT ZERO
            "required_quantity": req.required_quantity,   # ✅ ALWAYS PRESENT
            "total_inventory": item.total_inventory,
        })

    return jsonify(list(result.values())), 200





@app.route("/staff/inventory/use", methods=["POST"])
@staff_required()
def staff_use_inventory_item():
    data = request.get_json() or {}

    item_id = data.get("item_id")
    qty = int(data.get("quantity", 1))

    if not item_id or qty <= 0:
        return jsonify({"error": "Invalid item or quantity"}), 400

    staff = request.staff  # 🔐 from token

    inv = StaffInventory.query.filter_by(
        staff_id=staff.id,
        item_id=item_id
    ).first()

    if not inv:
        return jsonify({"error": "Item not assigned to staff"}), 404

    if inv.quantity < qty:
        return jsonify({"error": "Not enough items to use"}), 400

    inv.quantity -= qty

    if inv.quantity == 0:
        db.session.delete(inv)

    db.session.commit()

    return jsonify({
        "success": True,
        "item_id": item_id,
        "used": qty,
        "remaining": inv.quantity if inv.quantity > 0 else 0
    }), 200

@app.route("/staff/inventory", methods=["GET"])
@staff_required()
def get_my_inventory():
    staff = request.staff  # 🔐 from token

    rows = (
        db.session.query(
            InventoryItem,
            ItemStaffRequirement,
            StaffInventory
        )
        # ✅ only items this staff member has requirements for
        .join(
            ItemStaffRequirement,
            ItemStaffRequirement.item_id == InventoryItem.id
        )
        .filter(
            ItemStaffRequirement.staff_id == staff.id
        )
        # ✅ inventory may not exist yet
        .outerjoin(
            StaffInventory,
            db.and_(
                StaffInventory.staff_id == staff.id,
                StaffInventory.item_id == InventoryItem.id,
            )
        )
        .order_by(InventoryItem.name.asc())
        .all()
    )

    items = []

    for item, req, inv in rows:
        items.append({
            "item_id": item.id,
            "item_name": item.name,
            "item_image_url": item.image_url,
            "quantity": inv.quantity if inv else 0,
            "required_quantity": req.required_quantity,
            "total_inventory": item.total_inventory,
        })

    return jsonify({
        "staff_id": staff.id,
        "username": staff.username,
        "items": items
    }), 200


class StaffTimeEntry(db.Model):
    __tablename__ = "staff_time_entries"

    id = db.Column(db.Integer, primary_key=True)

    staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id"),
        nullable=False,
        index=True
    )

    clock_in_at = db.Column(
        db.DateTime,
        nullable=False,
        index=True        # 👈 IMPORTANT for weekly queries
    )

    clock_out_at = db.Column(db.DateTime, nullable=True)

    duration_seconds = db.Column(db.Integer, nullable=True)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    staff = db.relationship("Staff", backref="time_entries")

    def to_dict(self):
        return {
            "id": self.id,
            "staff_id": self.staff_id,
            "clock_in_at": self.clock_in_at.isoformat() if self.clock_in_at else None,
            "clock_out_at": self.clock_out_at.isoformat() if self.clock_out_at else None,
            "duration_seconds": self.duration_seconds,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


@app.route("/admin/staff-time-entry", methods=["POST"])
@admin_required()
def admin_create_time_entry():
    data = request.get_json()

    staff_id = data.get("staff_id")
    clock_in_at = data.get("clock_in_at")
    clock_out_at = data.get("clock_out_at")

    if not staff_id or not clock_in_at or not clock_out_at:
        return jsonify({
            "error": "staff_id, clock_in_at, and clock_out_at are required"
        }), 400

    staff = Staff.query.get(staff_id)
    if not staff:
        return jsonify({"error": "Staff member not found"}), 404

    try:
        clock_in_dt = datetime.fromisoformat(clock_in_at)
        clock_out_dt = datetime.fromisoformat(clock_out_at)
    except ValueError:
        return jsonify({"error": "Invalid datetime format"}), 400

    if clock_out_dt <= clock_in_dt:
        return jsonify({
            "error": "Clock out time must be after clock in time"
        }), 400

    duration_seconds = int((clock_out_dt - clock_in_dt).total_seconds())

    entry = StaffTimeEntry(
        staff_id=staff_id,
        clock_in_at=clock_in_dt,
        clock_out_at=clock_out_dt,
        duration_seconds=duration_seconds
    )

    db.session.add(entry)
    db.session.commit()

    return jsonify({
        "message": "Manual time entry created",
        "entry": entry.to_dict()
    }), 201


from datetime import datetime

@app.route("/admin/staff-time-entry/<int:entry_id>", methods=["PATCH"])
@admin_or_manager_required()
def admin_update_time_entry(entry_id):
    data = request.get_json()
    entry = StaffTimeEntry.query.get(entry_id)

    if not entry:
        return jsonify({"error": "Entry not found"}), 404

    try:
        clock_in_at = data.get("clock_in_at")
        clock_out_at = data.get("clock_out_at")

        if clock_in_at:
            entry.clock_in_at = datetime.strptime(clock_in_at, "%Y-%m-%dT%H:%M")

        if clock_out_at:
            entry.clock_out_at = datetime.strptime(clock_out_at, "%Y-%m-%dT%H:%M")

        # Recalculate duration
        if entry.clock_in_at and entry.clock_out_at:
            entry.duration_seconds = int(
                (entry.clock_out_at - entry.clock_in_at).total_seconds()
            )
        else:
            entry.duration_seconds = None

        db.session.commit()
        return jsonify(entry.to_dict()), 200

    except Exception as e:
        print("TIME ENTRY UPDATE ERROR:", e)
        return jsonify({"error": f"Update failed: {str(e)}"}), 400

@app.route("/admin/staff-clock", methods=["POST"])
@admin_or_manager_required()
def admin_manual_clock():
    data = request.get_json()
    staff_id = data.get("staff_id")
    action = data.get("action")  # "in" or "out"
    timestamp = data.get("timestamp")  # optional ISO8601 datetime

    if not staff_id or action not in ["in", "out"]:
        return jsonify({"error": "Missing or invalid staff_id or action"}), 400

    staff = Staff.query.get(staff_id)
    if not staff:
        return jsonify({"error": "Staff member not found"}), 404

    now = datetime.fromisoformat(timestamp) if timestamp else datetime.now(timezone.utc)

    if action == "in":
        # Check if they already have an open entry
        existing = StaffTimeEntry.query.filter_by(staff_id=staff_id, clock_out_at=None).first()
        if existing:
            return jsonify({"error": "Staff member already clocked in"}), 400

        entry = StaffTimeEntry(
            staff_id=staff_id,
            clock_in_at=now
        )
        db.session.add(entry)
        db.session.commit()
        return jsonify({
            "message": f"Manually clocked in staff_id {staff_id}",
            "entry": entry.to_dict()
        }), 201

    elif action == "out":
        entry = StaffTimeEntry.query.filter_by(staff_id=staff_id, clock_out_at=None).first()
        if not entry:
            return jsonify({"error": "No open clock-in found"}), 400

        entry.clock_out_at = now
        entry.duration_seconds = int((entry.clock_out_at - entry.clock_in_at).total_seconds())

        db.session.commit()
        return jsonify({
            "message": f"Manually clocked out staff_id {staff_id}",
            "entry": entry.to_dict()
        }), 200


@app.route("/admin/staff-time-entry/<int:entry_id>", methods=["DELETE"])
@admin_or_manager_required()
def admin_delete_time_entry(entry_id):
    entry = StaffTimeEntry.query.get(entry_id)

    if not entry:
        return jsonify({"error": "Entry not found"}), 404

    db.session.delete(entry)
    db.session.commit()
    return jsonify({"message": "Entry deleted successfully"}), 200


@app.route("/staff/clock-in", methods=["POST"])
@staff_required()
def staff_clock_in():
    staff = request.staff

    # Check if already clocked in (open entry exists)
    open_entry = StaffTimeEntry.query.filter_by(
        staff_id=staff.id,
        clock_out_at=None
    ).first()

    if open_entry:
        return jsonify({"error": "Already clocked in"}), 400

    entry = StaffTimeEntry(
        staff_id=staff.id,
        clock_in_at=datetime.now(timezone.utc)
    )

    db.session.add(entry)
    db.session.commit()

    return jsonify({
        "message": "Clocked in",
        "entry": entry.to_dict()
    }), 201

@app.route("/admin/reports/live", methods=["GET"])
@admin_or_manager_required()
def admin_live_clocked_in():
    now = datetime.now(timezone.utc)

    rows = (
        db.session.query(
            StaffTimeEntry.id,
            Staff.id,
            Staff.username,
            StaffTimeEntry.clock_in_at
        )
        .join(Staff, Staff.id == StaffTimeEntry.staff_id)
        .filter(StaffTimeEntry.clock_out_at == None)
        .order_by(StaffTimeEntry.clock_in_at.asc())
        .all()
    )

    live = []
    for entry_id, staff_id, username, clock_in_at in rows:
        seconds = int((now - clock_in_at).total_seconds())

        live.append({
            "entry_id": entry_id,
            "staff_id": staff_id,
            "username": username,
            "clock_in_at": clock_in_at.isoformat(),
            "current_seconds": seconds,
            "current_hours": round(seconds / 3600, 2),
        })

    return jsonify({
        "now": now.isoformat(),
        "active_count": len(live),
        "active": live
    }), 200


@app.route("/staff/clock-out", methods=["POST"])
@staff_required()
def staff_clock_out():
    staff = request.staff

    entry = StaffTimeEntry.query.filter_by(
        staff_id=staff.id,
        clock_out_at=None
    ).first()

    if not entry:
        return jsonify({"error": "No active clock-in found"}), 400

    now = datetime.now(timezone.utc)
    entry.clock_out_at = now

    duration = int((now - entry.clock_in_at).total_seconds())
    entry.duration_seconds = duration

    db.session.commit()

    return jsonify({
        "message": "Clocked out",
        "entry": entry.to_dict(),
        "duration_seconds": duration
    }), 200

@app.route("/staff/me/clock-status", methods=["GET"])
@staff_required()
def get_my_clock_status():
    staff = request.staff

    entry = StaffTimeEntry.query.filter_by(
        staff_id=staff.id,
        clock_out_at=None
    ).first()

    if entry:
        return jsonify({
            "clocked_in": True,
            "entry": entry.to_dict()
        }), 200
    else:
        return jsonify({
            "clocked_in": False
        }), 200


from sqlalchemy.orm import aliased

@app.route("/admin/reports/weekly", methods=["GET"])
@admin_or_manager_required()
def admin_weekly_report():
    start_param = request.args.get("start")

    if start_param:
        start_of_week = datetime.fromisoformat(start_param)
    else:
        now = datetime.now(timezone.utc)
        start_of_week = now - timedelta(days=now.weekday())
        start_of_week = start_of_week.replace(hour=0, minute=0, second=0, microsecond=0)

    end_of_week = start_of_week + timedelta(days=7)

    # 👇 Join with user_profiles
    Profile = aliased(UserProfile)

    rows = (
        db.session.query(
            Staff.id,
            Staff.username,
            Profile.first_name,
            Profile.last_name,
            func.sum(StaffTimeEntry.duration_seconds)
        )
        .join(StaffTimeEntry, Staff.id == StaffTimeEntry.staff_id)
        .outerjoin(Profile, Profile.staff_id == Staff.id)
        .filter(
            StaffTimeEntry.clock_in_at >= start_of_week,
            StaffTimeEntry.clock_in_at < end_of_week,
            StaffTimeEntry.clock_out_at != None
        )
        .group_by(Staff.id, Staff.username, Profile.first_name, Profile.last_name)
        .all()
    )

    report = []
    for staff_id, username, first_name, last_name, total_seconds in rows:
        full_name = f"{first_name or ''} {last_name or ''}".strip() or username

        report.append({
            "staff_id": staff_id,
            "username": username,
            "first_name": first_name,
            "last_name": last_name,
            "full_name": full_name,
            "total_seconds": int(total_seconds or 0),
            "total_hours": round((total_seconds or 0) / 3600, 2)
        })

    return jsonify({
        "week_start": start_of_week.isoformat(),
        "week_end": end_of_week.isoformat(),
        "staff_totals": report
    }), 200


@app.route("/admin/reports/weeks", methods=["GET"])
@admin_or_manager_required()
def admin_list_weeks():
    first_entry = db.session.query(func.min(StaffTimeEntry.clock_in_at)).scalar()

    if not first_entry:
        return jsonify([]), 200

    first_date = first_entry.date()

    # ✅ Saturday instead of Monday
    first_saturday = first_date - timedelta(days=(first_date.weekday() - 5) % 7)

    today = datetime.now(timezone.utc).date()
    current_saturday = today - timedelta(days=(today.weekday() - 5) % 7)

    weeks = []
    cursor = first_saturday

    while cursor <= current_saturday:
        week_start = datetime.combine(cursor, datetime.min.time(), tzinfo=timezone.utc)
        week_end = week_start + timedelta(days=6)  # ✅ Saturday → Friday

        weeks.append({
            "week_start": week_start.isoformat(),
            "week_end": week_end.isoformat(),
            "label": f"{week_start.date().isoformat()} → {week_end.date().isoformat()}"
        })

        cursor += timedelta(days=7)

    weeks.reverse()
    return jsonify(weeks), 200


@app.route("/admin/reports/weekly/<int:staff_id>/entries", methods=["GET"])
@admin_or_manager_required()
def weekly_entries_for_staff(staff_id):
    start_param = request.args.get("start")
    if not start_param:
        return jsonify({"error": "Missing ?start parameter"}), 400

    try:
        start = datetime.fromisoformat(start_param)
    except ValueError:
        return jsonify({"error": "Invalid date format"}), 400

    end = start + timedelta(days=7)

    entries = (
        StaffTimeEntry.query
        .filter(
            StaffTimeEntry.staff_id == staff_id,
            StaffTimeEntry.clock_in_at >= start,
            StaffTimeEntry.clock_in_at < end,
            StaffTimeEntry.clock_out_at != None
        )
        .order_by(StaffTimeEntry.clock_in_at.asc())
        .all()
    )

    return jsonify([e.to_dict() for e in entries]), 200


from sqlalchemy import CheckConstraint



from datetime import timezone as report_utc
from zoneinfo import ZoneInfo


def _annual_staff_hours(entries, names):
    eastern = ZoneInfo("America/New_York")
    years = {}
    skipped = 0
    for sid, start, end, seconds in entries:
        if end is None:
            continue
        if not start or end < start or (seconds is not None and seconds < 0):
            skipped += 1
            continue
        if seconds is None:
            seconds = int((end - start).total_seconds())
        if start.tzinfo is None:
            start = start.replace(tzinfo=report_utc.utc)
        year = start.astimezone(eastern).year
        group = years.setdefault(year, {})
        row = group.setdefault(sid, dict(staff_id=sid, full_name=names.get(sid) or f"Staff #{sid}",
                                         total_seconds=0, count=0))
        row["total_seconds"] += seconds
        row["count"] += 1
    result = []
    for year in sorted(years, reverse=True):
        rows = sorted(years[year].values(), key=lambda r: (r["full_name"].casefold(), r["staff_id"]))
        result.append(dict(year=year, staff_totals=rows,
                           total_seconds=sum(r["total_seconds"] for r in rows)))
    return dict(years=result, skipped=skipped)


@app.route("/admin/reports/annual", methods=["GET"])
@admin_or_manager_required()
def admin_annual_staff_hours():
    users = (db.session.query(Staff.id, Staff.username, UserProfile.first_name, UserProfile.last_name)
             .outerjoin(UserProfile, UserProfile.staff_id == Staff.id))
    names = {sid: f"{first or ''} {last or ''}".strip() or username
             for sid, username, first, last in users}
    entry = StaffTimeEntry
    entries = (db.session.query(entry.staff_id, entry.clock_in_at, entry.clock_out_at,
                                entry.duration_seconds)
               .filter(entry.clock_out_at.isnot(None)).yield_per(2000))
    return jsonify(_annual_staff_hours(entries, names)), 200


class UserProfile(db.Model):
    __tablename__ = "user_profiles"

    id = db.Column(db.Integer, primary_key=True)

    # Link to exactly one of these
    admin_id = db.Column(db.Integer, db.ForeignKey("admin_users.id"), nullable=True, unique=True)
    staff_id = db.Column(db.Integer, db.ForeignKey("staff_users.id"), nullable=True, unique=True)

    first_name = db.Column(db.String(100), nullable=True)
    last_name = db.Column(db.String(100), nullable=True)

    phone_number = db.Column(db.String(20), nullable=True)  # 👈 NEW

    photo_url = db.Column(db.Text, nullable=True)
    bio = db.Column(db.Text, nullable=True)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )

    __table_args__ = (
        UniqueConstraint("admin_id", name="uq_profile_admin"),
        UniqueConstraint("staff_id", name="uq_profile_staff"),
        CheckConstraint(
            "(admin_id IS NOT NULL AND staff_id IS NULL) OR (admin_id IS NULL AND staff_id IS NOT NULL)",
            name="ck_profile_one_owner"
        ),
    )

    admin = db.relationship("AdminUser", backref=db.backref("profile", uselist=False))
    staff = db.relationship("Staff", backref=db.backref("profile", uselist=False))

    def to_dict(self):
        return {
            "id": self.id,
            "admin_id": self.admin_id,
            "staff_id": self.staff_id,
            "first_name": self.first_name,
            "last_name": self.last_name,
            "phone_number": self.phone_number,  # 👈 NEW
            "photo_url": self.photo_url,
            "bio": self.bio,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


@app.route("/me/profile", methods=["GET"])
@auth_required()
def get_my_profile():
    if request.auth_role == "admin":
        admin = request.admin
        profile = UserProfile.query.filter_by(admin_id=admin.id).first()

        return jsonify({
            "role": "admin",
            "profile": profile.to_dict() if profile else None
        }), 200

    else:  # staff
        staff = request.staff
        profile = UserProfile.query.filter_by(staff_id=staff.id).first()

        return jsonify({
            "role": "staff",
            "profile": profile.to_dict() if profile else None
        }), 200



@app.route("/admin/staff/<int:staff_id>/profile", methods=["GET"])
@admin_or_manager_required()
def admin_get_staff_profile(staff_id):
    profile = UserProfile.query.filter_by(staff_id=staff_id).first()

    return jsonify({
        "staff_id": staff_id,
        "profile": profile.to_dict() if profile else None
    }), 200

@app.route("/me/profile", methods=["POST", "PATCH"])
@auth_required()
def upsert_my_profile():
    data = request.get_json() or {}

    first_name = data.get("first_name")
    last_name = data.get("last_name")
    photo_url = data.get("photo_url")
    bio = data.get("bio")
    phone_number = data.get("phone_number")  # 👈 NEW

    # Determine owner
    if request.auth_role == "admin":
        owner_type = "admin"
        owner_id = request.admin.id
        profile = UserProfile.query.filter_by(admin_id=owner_id).first()

        if not profile:
            profile = UserProfile(admin_id=owner_id)
            db.session.add(profile)

    else:  # staff or manager
        owner_type = "staff"
        owner_id = request.staff.id
        profile = UserProfile.query.filter_by(staff_id=owner_id).first()

        if not profile:
            profile = UserProfile(staff_id=owner_id)
            db.session.add(profile)

    # Update fields (PATCH-safe)
    if "first_name" in data:
        profile.first_name = first_name
    if "last_name" in data:
        profile.last_name = last_name
    if "photo_url" in data:
        profile.photo_url = photo_url
    if "bio" in data:
        profile.bio = bio
    if "phone_number" in data:
        profile.phone_number = phone_number  # 👈 NEW

    db.session.commit()

    return jsonify({
        "message": "Profile saved",
        "role": owner_type,
        "profile": profile.to_dict()
    }), 200

@app.route("/admin/staff/<int:staff_id>/profile", methods=["PATCH"])
@admin_required()
def admin_update_staff_profile(staff_id):
    data = request.get_json(silent=True) or {}

    staff = Staff.query.get(staff_id)

    if not staff:
        return jsonify({
            "error": "Staff member not found"
        }), 404

    profile = UserProfile.query.filter_by(staff_id=staff_id).first()

    if not profile:
        profile = UserProfile(staff_id=staff_id)
        db.session.add(profile)

    allowed_fields = (
        "first_name",
        "last_name",
        "phone_number",
        "photo_url",
        "bio",
    )

    for field in allowed_fields:
        if field in data:
            value = data[field]

            # Normalize empty strings while still allowing fields to be cleared.
            if isinstance(value, str):
                value = value.strip() or None

            setattr(profile, field, value)

    try:
        db.session.commit()
    except Exception as exc:
        db.session.rollback()
        app.logger.exception(
            "Failed to update profile for staff_id=%s",
            staff_id
        )

        return jsonify({
            "error": "Unable to save the staff profile"
        }), 500

    return jsonify({
        "message": "Staff profile updated by admin",
        "staff_id": staff_id,
        "profile": profile.to_dict()
    }), 200


@app.route("/admin/admins/<int:admin_id>/profile", methods=["PATCH"])
@admin_required()
def admin_update_admin_profile(admin_id):
    data = request.get_json() or {}

    profile = UserProfile.query.filter_by(admin_id=admin_id).first()

    if not profile:
        profile = UserProfile(admin_id=admin_id)
        db.session.add(profile)

    if "first_name" in data:
        profile.first_name = data["first_name"]
    if "last_name" in data:
        profile.last_name = data["last_name"]
    if "photo_url" in data:
        profile.photo_url = data["photo_url"]
    if "bio" in data:
        profile.bio = data["bio"]
    if "phone_number" in data:
        profile.phone_number = data["phone_number"]  # 📞 NEW

    db.session.commit()

    return jsonify({
        "message": "Admin profile updated by admin",
        "admin_id": admin_id,
        "profile": profile.to_dict()
    }), 200



class CleaningGallery(db.Model):
    __tablename__ = "cleaning_gallery"

    id = db.Column(db.Integer, primary_key=True)

    # Who created it
    created_by_staff_id = db.Column(db.Integer, db.ForeignKey("staff_users.id"), nullable=True)
    created_by_admin_id = db.Column(db.Integer, db.ForeignKey("admin_users.id"), nullable=True)

    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=True)
    image_url = db.Column(db.Text, nullable=False)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "image_url": self.image_url,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "created_by_staff_id": self.created_by_staff_id,
            "created_by_admin_id": self.created_by_admin_id,
        }


@app.route("/gallery", methods=["POST"])
@admin_or_manager_required()
def create_gallery_item():
    data = request.get_json() or {}

    title = data.get("title")
    description = data.get("description")
    image_url = data.get("image_url")

    if not title or not image_url:
        return jsonify({"error": "title and image_url are required"}), 400

    item = CleaningGallery(
        title=title,
        description=description,
        image_url=image_url,
        created_by_admin_id=request.admin.id if hasattr(request, "admin") else None,
        created_by_staff_id=request.staff.id if hasattr(request, "staff") else None,
    )

    db.session.add(item)
    db.session.commit()

    return jsonify({
        "message": "Gallery item created",
        "gallery_item": item.to_dict(),
        "created_by_role": request.auth_role
    }), 201

@app.route("/gallery/<int:item_id>", methods=["PATCH"])
@admin_or_manager_required()
def update_gallery_item(item_id):
    item = CleaningGallery.query.get_or_404(item_id)
    data = request.get_json() or {}

    if "title" in data:
        item.title = data["title"]
    if "description" in data:
        item.description = data["description"]
    if "image_url" in data:
        item.image_url = data["image_url"]

    db.session.commit()

    return jsonify({
        "message": "Gallery item updated",
        "gallery_item": item.to_dict(),
        "updated_by_role": request.auth_role
    }), 200

@app.route("/gallery/<int:item_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_gallery_item(item_id):
    item = CleaningGallery.query.get_or_404(item_id)

    db.session.delete(item)
    db.session.commit()

    return jsonify({
        "message": "Gallery item deleted",
        "deleted_id": item_id,
        "deleted_by_role": request.auth_role
    }), 200

@app.route("/gallery", methods=["GET"])
@admin_or_manager_required()
def get_all_gallery_items():
    entries = CleaningGallery.query.order_by(CleaningGallery.created_at.desc()).all()
    return jsonify([e.to_dict() for e in entries])

@app.route("/gallery/public", methods=["GET"])
def get_public_gallery():
    entries = CleaningGallery.query.order_by(CleaningGallery.created_at.desc()).all()
    return jsonify([e.to_dict() for e in entries])





class StaffNote(db.Model):
    __tablename__ = "staff_notes"

    id = db.Column(db.Integer, primary_key=True)

    staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    # Who created it
    created_by_admin_id = db.Column(
        db.Integer,
        db.ForeignKey("admin_users.id"),
        nullable=True
    )
    created_by_staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id"),
        nullable=True
    )

    note_type = db.Column(
        db.String(50),
        nullable=False,
        default="general"
    )  # write_up | notice | praise | general

    content = db.Column(db.Text, nullable=False)

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        index=True
    )

    staff = db.relationship(
        "Staff",
        foreign_keys=[staff_id],
        backref=db.backref("notes", cascade="all, delete-orphan")
    )

    admin = db.relationship("AdminUser")
    creator_staff = db.relationship("Staff", foreign_keys=[created_by_staff_id])

    def to_dict(self):
        return {
            "id": self.id,
            "staff_id": self.staff_id,
            "note_type": self.note_type,
            "content": self.content,
            "created_at": self.created_at.isoformat(),
            "created_by": (
                self.admin.username
                if self.admin
                else self.creator_staff.username
                if self.creator_staff
                else None
            ),
            "created_by_role": (
                "admin" if self.admin else "manager"
            ),
        }

@app.route("/staff/<int:staff_id>/notes", methods=["GET"])
@admin_or_manager_required()
def get_staff_notes(staff_id):
    Staff.query.get_or_404(staff_id)

    notes = (
        StaffNote.query
        .filter_by(staff_id=staff_id)
        .order_by(StaffNote.created_at.desc())
        .all()
    )

    return jsonify([n.to_dict() for n in notes]), 200


@app.route("/staff/notes/<int:note_id>", methods=["DELETE"])
@admin_required()
def delete_staff_note(note_id):
    note = StaffNote.query.get_or_404(note_id)
    db.session.delete(note)
    db.session.commit()
    return jsonify({"success": True}), 200


@app.route("/staff/<int:staff_id>/notes", methods=["POST"])
@admin_or_manager_required()
def create_staff_note(staff_id):
    data = request.get_json() or {}

    content = data.get("content")
    note_type = data.get("note_type", "general")

    if not content:
        return jsonify({"error": "content is required"}), 400

    note = StaffNote(
        staff_id=staff_id,
        content=content,
        note_type=note_type,
        created_by_admin_id=(
            request.admin.id if request.auth_role == "admin" else None
        ),
        created_by_staff_id=(
            request.staff.id
            if request.auth_role == "staff" and request.staff.role == "manager"
            else None
        ),
    )

    db.session.add(note)
    db.session.commit()

    return jsonify(note.to_dict()), 201





class ClientRequest(db.Model):
    __tablename__ = "client_requests"

    id = db.Column(db.Integer, primary_key=True)

    client_id = db.Column(db.Integer, db.ForeignKey("clients.id"), nullable=False)

    # Category: "add request", "remove request", "feedback", etc.
    category = db.Column(db.String(100), nullable=False)

    # Message from client
    description = db.Column(db.Text, nullable=False)

    # Status: e.g. "new", "read", "completed", etc.
    status = db.Column(db.String(50), nullable=False, default="new", index=True)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    # Relationship back to client
    client = db.relationship("Client", backref=db.backref("requests", cascade="all, delete-orphan"))

    def to_dict(self):
        return {
            "id": self.id,
            "client_id": self.client_id,
            "category": self.category,
            "description": self.description,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
    def to_admin_dict(self):
        return {
            "id": self.id,
            "category": self.category,
            "description": self.description,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,

            "client": {
                "id": self.client.id,
                "first_name": self.client.first_name,
                "last_name": self.client.last_name,
                "email": self.client.email,
                "phone": self.client.phone,
            } if self.client else None,
        }

@app.route("/client-requests", methods=["POST"])
def create_client_request():
    data = request.get_json() or {}

    client_id = data.get("client_id")
    category = data.get("category", "").strip()
    description = data.get("description", "").strip()

    if not client_id or not category or not description:
        return jsonify({"error": "client_id, category, and description are required"}), 400

    # Optional: check client exists
    client = Client.query.get(client_id)
    if not client:
        return jsonify({"error": "Client not found"}), 404

    request_obj = ClientRequest(
        client_id=client_id,
        category=category,
        description=description,
        status="new"
    )

    db.session.add(request_obj)
    db.session.commit()

    return jsonify({
        "message": "Request submitted",
        "request": request_obj.to_dict()
    }), 201

@app.route("/client-requests", methods=["GET"])
@admin_or_manager_required()
def get_all_client_requests():
    requests = (
        ClientRequest.query
        .order_by(ClientRequest.created_at.desc())
        .all()
    )

    return jsonify([r.to_admin_dict() for r in requests]), 200


@app.route("/client-requests/<int:request_id>/status", methods=["PATCH"])
@admin_or_manager_required()
def update_client_request_status(request_id):
    req = ClientRequest.query.get_or_404(request_id)
    data = request.get_json() or {}

    new_status = data.get("status", "").strip().lower()
    if not new_status:
        return jsonify({"error": "New status required"}), 400

    req.status = new_status
    db.session.commit()

    return jsonify({
        "message": f"Request status updated to '{new_status}'",
        "request": req.to_dict()
    }), 200

@app.route("/client-requests/<int:request_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_client_request(request_id):
    req = ClientRequest.query.get_or_404(request_id)

    db.session.delete(req)
    db.session.commit()

    return jsonify({"message": "Request deleted"}), 200


@app.route("/clients/<int:client_id>/requests", methods=["GET"])
@admin_or_manager_required()
def get_requests_by_client(client_id):
    requests = (
        ClientRequest.query
        .filter_by(client_id=client_id)
        .order_by(ClientRequest.created_at.desc())
        .all()
    )

    return jsonify([r.to_admin_dict() for r in requests]), 200





def parse_date(s, default=None):
    if not s:
        return default
    return datetime.fromisoformat(s).date()  # expects "YYYY-MM-DD"

def time_to_minutes(t):
    # "HH:MM" -> minutes
    if not t:
        return None
    h, m = t.split(":")
    return int(h) * 60 + int(m)

def overlaps(a_start, a_end, b_start, b_end):
    # Treat as half-open intervals [start, end)
    return a_start < b_end and b_start < a_end

def build_exception_map(exceptions):
    """
    returns:
      by_original[date] = exception
      replacements = list of exception that create new date
    """
    by_original = {}
    for e in exceptions:
        by_original[e.original_date] = e
    return by_original

def first_occurrence_on_or_after(start_date, target_dow, from_date):
    """
    For weekly/bi-weekly schedules with day_of_week:
    - start_date: schedule.start_date
    - target_dow: 0=Mon..6=Sun
    - from_date: range start
    Returns the first date >= from_date that matches target_dow and is >= start_date.
    """
    base = max(start_date, from_date)
    # Python date.weekday(): 0=Mon..6=Sun
    delta = (target_dow - base.weekday()) % 7
    return base + timedelta(days=delta)

def expand_schedule_occurrences(schedule, client, range_start, range_end):
    """
    Returns a list of occurrences (dicts) for one schedule within the [range_start, range_end] window.
    Applies exceptions:
      - original_date canceled if exception exists (unless replacement_date provided)
      - replacement_date added as new occurrence (with optional override times)
    """
    occs = []

    # Load exceptions (already eager loaded)
    exceptions = list(getattr(schedule, "exceptions", []) or [])
    ex_by_original = build_exception_map(exceptions)

    def add_occ(d, start_time, end_time, is_replacement=False, exception=None):
        occs.append({
            "schedule_id": schedule.id,
            "client_id": schedule.client_id,
            "client_name": f"{client.first_name} {client.last_name}".strip() if client else None,
            "schedule_type": schedule.schedule_type,
            "status": schedule.status,
            "date": d.isoformat(),
            "start_time": start_time,
            "end_time": end_time,
            "start_minutes": time_to_minutes(start_time),
            "end_minutes": time_to_minutes(end_time),
            "is_exception_replacement": is_replacement,
            "exception": exception.to_dict() if exception else None,
        })

    # Convenience
    st = schedule.start_time
    et = schedule.end_time

    # 1) one_time schedules
    if schedule.schedule_type == "one_time":
        d = schedule.start_date
        if range_start <= d <= range_end:
            ex = ex_by_original.get(d)
            if ex:
                # canceled or moved
                if ex.replacement_date:
                    add_occ(
                        ex.replacement_date,
                        ex.start_time or st,
                        ex.end_time or et,
                        is_replacement=True,
                        exception=ex
                    )
                # else canceled (no occurrence)
            else:
                add_occ(d, st, et)
        return occs

    # 2) recurring schedules
    # We only expand active/paused. If ended, just return empty.
    if schedule.status == "ended":
        return occs

    # Weekly / bi-weekly require day_of_week
    if schedule.schedule_type in ("weekly", "bi_weekly"):
        if schedule.day_of_week is None:
            return occs

        step_days = 7 if schedule.schedule_type == "weekly" else 14
        d = first_occurrence_on_or_after(schedule.start_date, schedule.day_of_week, range_start)

        while d <= range_end:
            ex = ex_by_original.get(d)
            if ex:
                if ex.replacement_date:
                    add_occ(
                        ex.replacement_date,
                        ex.start_time or st,
                        ex.end_time or et,
                        is_replacement=True,
                        exception=ex
                    )
                # else canceled
            else:
                add_occ(d, st, et)

            d = d + timedelta(days=step_days)

        return occs

    # Monthly (simple: every month on the same day-of-month as start_date)
    # If you later want "nth weekday of month" logic, we can add it.
    if schedule.schedule_type == "monthly":
        # basic month increment loop
        d = schedule.start_date
        # advance to first >= range_start
        while d < range_start:
            # add ~1 month safely
            year = d.year + (1 if d.month == 12 else 0)
            month = 1 if d.month == 12 else d.month + 1
            day = min(d.day, 28)  # safe fallback; refine if you want exact month day handling
            d = date(year, month, day)

        while d <= range_end:
            ex = ex_by_original.get(d)
            if ex:
                if ex.replacement_date:
                    add_occ(
                        ex.replacement_date,
                        ex.start_time or st,
                        ex.end_time or et,
                        is_replacement=True,
                        exception=ex
                    )
            else:
                add_occ(d, st, et)

            year = d.year + (1 if d.month == 12 else 0)
            month = 1 if d.month == 12 else d.month + 1
            day = min(d.day, 28)
            d = date(year, month, day)

        return occs

    # Unknown schedule_type
    return occs


@app.route("/admin/owners/<string:owner_type>/<int:owner_id>/schedule", methods=["GET"])
@admin_or_manager_required()
def get_owner_full_schedule(owner_type, owner_id):
    """
    owner_type: "staff" | "admin"
    Returns assigned clients, schedules, exceptions, and expanded occurrences for a date range.
    Query params:
      start=YYYY-MM-DD (optional)
      end=YYYY-MM-DD (optional)
      days=90 (optional, used if end not provided)
    """

    # Range defaults
    today = datetime.now(timezone.utc).date()
    range_start = parse_date(request.args.get("start"), default=today)
    end_param = request.args.get("end")
    days_param = request.args.get("days")

    if end_param:
        range_end = parse_date(end_param, default=range_start + timedelta(days=90))
    else:
        days = int(days_param) if days_param else 90
        range_end = range_start + timedelta(days=days)

    # 1) Client assignments -> client_ids
    assignment_q = ClientAssignment.query
    if owner_type == "staff":
        assignment_q = assignment_q.filter(ClientAssignment.staff_id == owner_id)
    elif owner_type == "admin":
        assignment_q = assignment_q.filter(ClientAssignment.admin_id == owner_id)
    else:
        return jsonify({"error": "owner_type must be 'staff' or 'admin'"}), 400

    assignments = assignment_q.all()
    client_ids = [a.client_id for a in assignments]
    if not client_ids:
        return jsonify({
            "owner_type": owner_type,
            "owner_id": owner_id,
            "range": {"start": range_start.isoformat(), "end": range_end.isoformat()},
            "assigned_client_ids": [],
            "schedules": [],
            "occurrences": [],
        }), 200

    # 2) Pull schedules for those clients + eager load client + exceptions
    schedules = (
        ClientSchedule.query
        .options(
            joinedload(ClientSchedule.client),
            joinedload(ClientSchedule.exceptions),
        )
        .filter(ClientSchedule.client_id.in_(client_ids))
        .filter(ClientSchedule.status.in_(["active", "paused"]))  # ignore ended
        .all()
    )

    # 3) Expand occurrences
    occurrences = []
    for sched in schedules:
        occurrences.extend(
            expand_schedule_occurrences(
                schedule=sched,
                client=sched.client,
                range_start=range_start,
                range_end=range_end
            )
        )

    # Sort occurrences by date then start_time
    occurrences.sort(key=lambda o: (o["date"], o["start_minutes"] or 0))

    # 4) Serialize schedules (include client + exceptions)
    schedules_payload = [s.to_dict(include_client=True, include_exceptions=True) for s in schedules]

    return jsonify({
        "owner_type": owner_type,
        "owner_id": owner_id,
        "range": {"start": range_start.isoformat(), "end": range_end.isoformat()},
        "assigned_client_ids": client_ids,
        "schedules": schedules_payload,
        "occurrences": occurrences,
    }), 200


class ClientIntakeStatus(db.Model):
    __tablename__ = "client_intake_status"

    id = db.Column(db.Integer, primary_key=True)
    accepting = db.Column(db.Boolean, default=True)

    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )

def is_accepting_clients():
    status = ClientIntakeStatus.query.get(1)

    if not status:
        return True

    return status.accepting

@app.route("/admin/client-intake", methods=["GET", "POST"])
@admin_required()
def client_intake_toggle():
    status = ClientIntakeStatus.query.get(1)

    if not status:
        status = ClientIntakeStatus(id=1, accepting=True)
        db.session.add(status)
        db.session.commit()

    if request.method == "GET":
        return jsonify({"accepting": status.accepting})

    data = request.get_json()
    accepting = data.get("accepting")

    if accepting is None:
        return jsonify({"error": "accepting is required"}), 400

    status.accepting = bool(accepting)
    db.session.commit()

    return jsonify({"accepting": status.accepting})

class JobApplication(db.Model):
    __tablename__ = "job_applications"

    id = db.Column(db.Integer, primary_key=True)

    # --------------------------------------------------
    # Applicant information
    # --------------------------------------------------

    first_name = db.Column(
        db.String(100),
        nullable=False
    )

    last_name = db.Column(
        db.String(100),
        nullable=False
    )

    phone = db.Column(
        db.String(50),
        nullable=False
    )

    email = db.Column(
        db.String(255),
        nullable=False,
        index=True
    )

    best_contact_method = db.Column(
        db.String(50),
        nullable=False
    )
    # Suggested:
    # phone
    # text
    # email

    town = db.Column(
        db.String(150),
        nullable=False,
        index=True
    )

    # --------------------------------------------------
    # Employment information
    # --------------------------------------------------

    experience = db.Column(
        db.Text,
        nullable=True
    )

    availability = db.Column(
        db.Text,
        nullable=False
    )

    reliable_transportation = db.Column(
        db.Boolean,
        nullable=False,
        default=False
    )

    # Prefer this instead of using citizenship itself
    # as a hiring criterion.
    work_authorization_status = db.Column(
        db.String(100),
        nullable=True
    )

    # Kept here if your application specifically
    # requires this field.
    citizenship_status = db.Column(
        db.String(100),
        nullable=True
    )

    # --------------------------------------------------
    # Optional self-identification / sensitive fields
    # --------------------------------------------------

    veteran_status = db.Column(
        db.String(100),
        nullable=True
    )

    disability_status = db.Column(
        db.String(100),
        nullable=True
    )

    prior_convictions = db.Column(
        db.Text,
        nullable=True
    )

    # --------------------------------------------------
    # Internal application management
    # --------------------------------------------------

    status = db.Column(
        db.String(50),
        nullable=False,
        default="new",
        index=True
    )
    # Suggested:
    # new
    # reviewing
    # contacted
    # interview
    # hired
    # rejected
    # withdrawn

    internal_notes = db.Column(
        db.Text,
        nullable=True
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True
    )

    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    def to_dict(self, include_internal=False):
        data = {
            "id": self.id,

            "first_name": self.first_name,
            "last_name": self.last_name,
            "phone": self.phone,
            "email": self.email,
            "best_contact_method": self.best_contact_method,
            "town": self.town,

            "experience": self.experience,
            "availability": self.availability,
            "reliable_transportation": self.reliable_transportation,

            "work_authorization_status": self.work_authorization_status,
            "citizenship_status": self.citizenship_status,

            "veteran_status": self.veteran_status,
            "disability_status": self.disability_status,
            "prior_convictions": self.prior_convictions,

            "status": self.status,

            "created_at": (
                self.created_at.isoformat()
                if self.created_at
                else None
            ),

            "updated_at": (
                self.updated_at.isoformat()
                if self.updated_at
                else None
            ),
        }

        if include_internal:
            data["internal_notes"] = self.internal_notes

        return data

class JobApplicationSettings(db.Model):
    __tablename__ = "job_application_settings"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    applications_open = db.Column(
        db.Boolean,
        nullable=False,
        default=True
    )

    closed_message = db.Column(
        db.Text,
        nullable=True
    )

    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    def to_dict(self):
        return {
            "id": self.id,
            "applications_open": self.applications_open,
            "closed_message": self.closed_message,
            "updated_at": (
                self.updated_at.isoformat()
                if self.updated_at
                else None
            ),
        }


@app.route("/job-applications/status", methods=["GET"])
def get_job_application_status():

    settings = JobApplicationSettings.query.first()

    if not settings:
        settings = JobApplicationSettings(
            applications_open=True
        )

        db.session.add(settings)
        db.session.commit()

    return jsonify(settings.to_dict()), 200

@app.route("/job-applications", methods=["POST"])
def create_job_application():

    settings = JobApplicationSettings.query.first()

    if settings and not settings.applications_open:
        return jsonify({
            "error": "Applications are currently closed.",
            "message": settings.closed_message
        }), 403

    data = request.get_json() or {}

    required_fields = [
        "first_name",
        "last_name",
        "phone",
        "email",
        "best_contact_method",
        "town",
        "availability",
    ]

    missing_fields = [
        field
        for field in required_fields
        if not str(data.get(field, "")).strip()
    ]

    if missing_fields:
        return jsonify({
            "error": "Missing required fields.",
            "fields": missing_fields
        }), 400

    application = JobApplication(
        first_name=data["first_name"].strip(),
        last_name=data["last_name"].strip(),
        phone=data["phone"].strip(),
        email=data["email"].strip().lower(),

        best_contact_method=data[
            "best_contact_method"
        ].strip(),

        town=data["town"].strip(),

        experience=data.get("experience"),
        availability=data["availability"],

        reliable_transportation=bool(
            data.get("reliable_transportation", False)
        ),

        work_authorization_status=data.get(
            "work_authorization_status"
        ),

        citizenship_status=data.get(
            "citizenship_status"
        ),

        veteran_status=data.get(
            "veteran_status"
        ),

        disability_status=data.get(
            "disability_status"
        ),

        prior_convictions=data.get(
            "prior_convictions"
        ),

        status="new",
    )

    db.session.add(application)
    db.session.commit()

    return jsonify({
        "message": "Application submitted successfully.",
        "application": application.to_dict()
    }), 201




@app.route("/job-applications", methods=["GET"])
@auth_required()
def get_job_applications():

    status = request.args.get("status")

    query = JobApplication.query

    if status:
        query = query.filter(
            JobApplication.status == status
        )

    applications = (
        query
        .order_by(JobApplication.created_at.desc())
        .all()
    )

    return jsonify([
        application.to_dict(include_internal=True)
        for application in applications
    ]), 200

@app.route("/job-applications/<int:application_id>", methods=["GET"])
@auth_required()
def get_job_application(application_id):

    application = JobApplication.query.get_or_404(
        application_id
    )

    return jsonify(
        application.to_dict(include_internal=True)
    ), 200

@app.route("/job-applications/<int:application_id>", methods=["PATCH"])
@auth_required()
def update_job_application(application_id):

    application = JobApplication.query.get_or_404(
        application_id
    )

    data = request.get_json() or {}

    editable_fields = [
        "first_name",
        "last_name",
        "phone",
        "email",
        "best_contact_method",
        "town",
        "experience",
        "availability",
        "reliable_transportation",
        "work_authorization_status",
        "citizenship_status",
        "veteran_status",
        "disability_status",
        "prior_convictions",
        "status",
        "internal_notes",
    ]

    for field in editable_fields:
        if field in data:
            setattr(
                application,
                field,
                data[field]
            )

    db.session.commit()

    return jsonify({
        "message": "Application updated successfully.",
        "application": application.to_dict(
            include_internal=True
        )
    }), 200

@app.route("/job-applications/<int:application_id>", methods=["DELETE"])
@auth_required()
def delete_job_application(application_id):

    application = JobApplication.query.get_or_404(
        application_id
    )

    db.session.delete(application)
    db.session.commit()

    return jsonify({
        "message": "Application deleted successfully."
    }), 200

@app.route("/job-applications/settings", methods=["PATCH"])
@auth_required()
def update_job_application_settings():

    settings = JobApplicationSettings.query.first()

    if not settings:
        settings = JobApplicationSettings(
            applications_open=True
        )

        db.session.add(settings)

    data = request.get_json() or {}

    if "applications_open" in data:
        settings.applications_open = bool(
            data["applications_open"]
        )

    if "closed_message" in data:
        settings.closed_message = data[
            "closed_message"
        ]

    db.session.commit()

    return jsonify({
        "message": "Application settings updated.",
        "settings": settings.to_dict()
    }), 200

# ───────────────────────────────
# 🧑‍💼 Client Model (Inquiry + Profile)
# ───────────────────────────────
class Client(db.Model):
    __tablename__ = "clients"

    id = db.Column(db.Integer, primary_key=True)

    # Core contact info
    first_name = db.Column(db.String(100), nullable=False)
    last_name = db.Column(db.String(100), nullable=False)

    email = db.Column(db.String(255), nullable=False, index=True)
    phone = db.Column(db.String(50), nullable=False)

    address = db.Column(db.Text, nullable=True)

    # 🆕 Geo coordinates
    latitude = db.Column(db.Float, nullable=True, index=True)
    longitude = db.Column(db.Float, nullable=True, index=True)

    # Initial inquiry message
    message = db.Column(db.Text, nullable=False)

    # Internal notes
    general_notes = db.Column(db.Text, nullable=True)
    cleaning_notes = db.Column(db.Text, nullable=True)

    status = db.Column(
        db.String(50),
        nullable=False,
        default="new",
        index=True
    )

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )

    assignments = db.relationship(
        "ClientAssignment",
        backref="client",
        cascade="all, delete-orphan"
    )

    schedules = db.relationship(
        "ClientSchedule",
        backref="client",
        cascade="all, delete-orphan"
    )

    def to_dict(
        self,
        include_assignments=False,
        include_schedules=False,
        include_requests=False,   # 👈 NEW
    ):
        data = {
            "id": self.id,
            "first_name": self.first_name,
            "last_name": self.last_name,
            "email": self.email,
            "phone": self.phone,
            "address": self.address,

            # 🆕 geo
            "latitude": self.latitude,
            "longitude": self.longitude,

            "message": self.message,
            "general_notes": self.general_notes,
            "cleaning_notes": self.cleaning_notes,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

        if include_assignments:
            data["cleaners"] = [a.to_dict() for a in self.assignments]

        if include_schedules:
            data["schedules"] = [s.to_dict() for s in self.schedules]

        if include_requests:
            data["requests"] = [
                r.to_dict()
                for r in sorted(
                    self.requests,
                    key=lambda r: r.created_at,
                    reverse=True
                )
            ]

        return data



@app.route("/consultation/clients", methods=["GET"])
@auth_required()
def get_clients_for_consultations():
    clients = (
        Client.query
        .order_by(Client.last_name.asc(), Client.first_name.asc())
        .all()
    )

    return jsonify([
        {
            "id": c.id,
            "first_name": c.first_name,
            "last_name": c.last_name,
            "email": c.email,
            "phone": c.phone,
            "status": c.status,
        }
        for c in clients
    ]), 200


def backfill_client_locations(limit=None):
    query = Client.query.filter(
        Client.address.isnot(None),
        (Client.latitude.is_(None)) | (Client.longitude.is_(None))
    )

    if limit:
        query = query.limit(limit)

    clients = query.all()

    print(f"Found {len(clients)} clients to geocode")

    updated = 0
    failed = 0

    for client in clients:
        print(f"Geocoding client {client.id}: {client.address}")

        lat, lng = geocode_address(client.address)

        if lat is None or lng is None:
            print(f"❌ Failed to geocode client {client.id}")
            failed += 1
            continue

        client.latitude = lat
        client.longitude = lng
        updated += 1

    db.session.commit()

    print(f"✅ Updated: {updated}")
    print(f"⚠️ Failed: {failed}")



@app.route("/__maintenance/backfill-client-geo", methods=["POST"])
def run_backfill_client_locations():
    limit = request.args.get("limit", type=int)

    try:
        backfill_client_locations(limit=limit)
        return jsonify({
            "message": "Backfill completed",
            "limit": limit
        }), 200

    except Exception as e:
        traceback.print_exc()
        return jsonify({
            "error": "Backfill failed",
            "message": str(e)
        }), 500

def geocode_address(address: str):
    api_key = os.getenv("GOOGLE_MAPS_API_KEY")

    if not api_key or not address:
        return None, None

    url = "https://maps.googleapis.com/maps/api/geocode/json"
    params = {
        "address": address,
        "key": api_key
    }

    try:
        r = requests.get(url, params=params, timeout=5)
        data = r.json()

        if data.get("status") != "OK":
            print("❌ Geocode failed:", data.get("status"))
            return None, None

        loc = data["results"][0]["geometry"]["location"]
        return loc["lat"], loc["lng"]

    except Exception as e:
        print("🔥 Geocode exception:", e)
        return None, None



@app.route("/clients/inquiry", methods=["POST"])
def create_client_inquiry():
    data = request.get_json() or {}

    required = ["first_name", "last_name", "email", "phone", "message"]
    for field in required:
        if not data.get(field):
            return jsonify({"error": f"{field} is required"}), 400

    address = data.get("address")
    lat, lng = geocode_address(address) if address else (None, None)

    accepting = is_accepting_clients()

    client = Client(
        first_name=data["first_name"],
        last_name=data["last_name"],
        email=data["email"],
        phone=data["phone"],
        address=address,
        latitude=lat,
        longitude=lng,
        message=data["message"],
        status="new" if accepting else "waitlist"
    )

    db.session.add(client)
    db.session.commit()

    if accepting:
        msg = "Submitted! We will contact you soon."
    else:
        msg = "Added to Waitlist. At this time we are not accepting new clients but will reach out when availability opens."

    return jsonify({
        "message": msg,
        "accepting": accepting,
        "client": client.to_dict()
    }), 201

@app.route("/clients", methods=["GET"])
@admin_or_manager_required()
def get_all_clients():
    clients = Client.query.order_by(Client.created_at.desc()).all()
    return jsonify([
        c.to_dict(include_assignments=True, include_schedules=True)
    for c in clients]), 200


@app.route("/clients/<int:client_id>/notes", methods=["PATCH"])
@admin_or_manager_required()
def update_client_notes(client_id):
    client = Client.query.get_or_404(client_id)
    data = request.get_json() or {}

    if "general_notes" in data:
        client.general_notes = data["general_notes"]

    if "cleaning_notes" in data:
        client.cleaning_notes = data["cleaning_notes"]

    db.session.commit()

    return jsonify({
        "message": "Client notes updated",
        "client": client.to_dict()
    }), 200


@app.route("/staff/clients", methods=["GET"])
@staff_required()
def get_clients_for_staff():
    """
    Staff → only assigned clients
    Managers → all clients
    Archived clients are hidden
    """

    staff = request.staff

    # 👑 MANAGER → see ALL clients
    if staff.role == "manager":
        clients = (
            Client.query
            .filter(Client.status != "archived")
            .order_by(Client.created_at.desc())
            .all()
        )

    # 👤 STAFF → only assigned
    else:
        clients = (
            Client.query
            .join(ClientAssignment, ClientAssignment.client_id == Client.id)
            .filter(
                ClientAssignment.staff_id == staff.id,
                Client.status != "archived"
            )
            .order_by(Client.created_at.desc())
            .distinct()
            .all()
        )

    return jsonify([
        c.to_dict(include_assignments=True, include_schedules=True)
        for c in clients
    ]), 200

@app.route("/staff/clients/<int:client_id>", methods=["GET"])
@staff_required()
def get_single_client_for_staff(client_id):
    client = Client.query.get_or_404(client_id)
    return jsonify(client.to_dict(include_assignments=True)), 200

@app.route("/staff/clients/<int:client_id>/assignments", methods=["GET"])
@staff_required()
def get_client_assignments_for_staff(client_id):
    client = Client.query.get_or_404(client_id)

    assignments = ClientAssignment.query.filter_by(client_id=client.id).all()

    return jsonify({
        "client_id": client.id,
        "assignments": [a.to_dict() for a in assignments]
    }), 200





@app.route("/clients/<int:client_id>", methods=["PATCH"])
@admin_or_manager_required()
def update_client(client_id):
    client = Client.query.get_or_404(client_id)
    data = request.get_json() or {}

    # Allowed status values
    ALLOWED_STATUSES = ["new", "active", "inactive", "paused", "archived", "contacted", "unresponsive"]

    # Core identity fields
    if "first_name" in data:
        client.first_name = data["first_name"]

    if "last_name" in data:
        client.last_name = data["last_name"]

    if "email" in data:
        client.email = data["email"]

    if "phone" in data:
        client.phone = data["phone"]

    if "address" in data:
        client.address = data["address"]

        lat, lng = geocode_address(client.address)
        client.latitude = lat
        client.longitude = lng


    # Original inquiry message (editable)
    if "message" in data:
        client.message = data["message"]

    # Internal notes
    if "general_notes" in data:
        client.general_notes = data["general_notes"]

    if "cleaning_notes" in data:
        client.cleaning_notes = data["cleaning_notes"]

    # 🆕 Status update
    if "status" in data:
        new_status = data["status"].lower().strip()

        if new_status not in ALLOWED_STATUSES:
            return jsonify({
                "error": "Invalid status",
                "allowed": ALLOWED_STATUSES
            }), 400

        client.status = new_status

    db.session.commit()

    return jsonify({
        "message": "Client updated",
        "client": client.to_dict(include_assignments=True)
    }), 200


@app.route("/clients/<int:client_id>", methods=["DELETE"])
@admin_required()  # or @admin_or_manager_required()
def delete_client(client_id):
    client = Client.query.get_or_404(client_id)

    db.session.delete(client)
    db.session.commit()

    return jsonify({
        "message": "Client deleted successfully",
        "client_id": client_id
    }), 200







class ConsultationAppointment(db.Model):
    __tablename__ = "consultation_appointments"

    id = db.Column(db.Integer, primary_key=True)

    client_id = db.Column(
        db.Integer,
        db.ForeignKey("clients.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    # POLYMORPHIC ASSIGNEE
    assigned_user_id = db.Column(db.Integer, nullable=True, index=True)

    assigned_user_type = db.Column(
        db.String(50),
        nullable=True,
        index=True
    )
    # "admin" OR "staff"

    scheduled_for = db.Column(db.DateTime, nullable=False, index=True)

    notes = db.Column(db.Text, nullable=True)

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    # relationships
    client = db.relationship("Client", backref="appointments")

    # ──────────────
    # Safe display name helper
    # ──────────────
    @property
    def assigned_user_display(self):
        if not self.assigned_user_id:
            return None

        if self.assigned_user_type == "admin":
            user = AdminUser.query.get(self.assigned_user_id)
            return user.username if user else None

        if self.assigned_user_type == "staff":
            user = Staff.query.get(self.assigned_user_id)
            return user.username if user else None

        return None

    def to_dict(self):
        return {
            "id": self.id,

            "client_id": self.client_id,

            "client_name": (
                f"{self.client.first_name} {self.client.last_name}"
                if self.client else None
            ),

            # ⭐ ADD THIS LINE
            "client_address": self.client.address if self.client else None,

            # OPTIONAL BUT VERY USEFUL:
            "client_phone": self.client.phone if self.client else None,
            "client_email": self.client.email if self.client else None,

            "assigned_user_id": self.assigned_user_id,
            "assigned_user_type": self.assigned_user_type,
            "assigned_user_name": self.assigned_user_display,

            "scheduled_for": self.scheduled_for.isoformat(),
            "notes": self.notes,
        }



def validate_assignee(user_id, user_type):
    if not user_id or not user_type:
        return None

    if user_type == "admin":
        return AdminUser.query.get(user_id)

    if user_type == "staff":
        staff = Staff.query.get(user_id)
        if staff and staff.role == "manager":
            return staff

    return None

@app.route("/clients/<int:client_id>/appointments", methods=["POST"])
@admin_or_manager_required()
def create_appointment(client_id):
    print("\n===== CREATE CONSULTATION APPOINTMENT =====")

    data = request.get_json() or {}
    print("📥 Incoming data:", data)

    # ─────────────────────────────
    # Validate client
    # ─────────────────────────────
    client = Client.query.get_or_404(client_id)

    # ─────────────────────────────
    # Validate datetime
    # ─────────────────────────────
    scheduled_for_str = data.get("scheduled_for")

    if not scheduled_for_str:
        return jsonify({"error": "scheduled_for is required"}), 400

    try:
        scheduled_for = datetime.fromisoformat(scheduled_for_str)
    except Exception:
        return jsonify({"error": "Invalid datetime format"}), 400

    # ─────────────────────────────
    # Validate assignee (optional)
    # ─────────────────────────────
    assigned_user_id = data.get("assigned_user_id")
    assigned_user_type = data.get("assigned_user_type")

    # If one is provided, both must be provided
    if assigned_user_id or assigned_user_type:
        if not assigned_user_id or not assigned_user_type:
            return jsonify({
                "error": "Both assigned_user_id and assigned_user_type are required together"
            }), 400

        assignee = validate_assignee(assigned_user_id, assigned_user_type)

        if not assignee:
            return jsonify({"error": "Invalid assignee"}), 400

    # ─────────────────────────────
    # Create appointment
    # ─────────────────────────────
    try:
        appointment = ConsultationAppointment(
            client_id=client_id,
            assigned_user_id=assigned_user_id,
            assigned_user_type=assigned_user_type,
            scheduled_for=scheduled_for,
            notes=data.get("notes"),
        )

        db.session.add(appointment)
        db.session.commit()

        print("✅ Appointment created:", appointment.id)

        return jsonify(appointment.to_dict()), 201

    except Exception as e:
        print("🔥 Error creating appointment:", str(e))
        db.session.rollback()
        return jsonify({"error": "Failed to create appointment"}), 500


@app.route("/clients/<int:client_id>/appointments", methods=["GET"])
@admin_or_manager_required()
def get_client_appointments(client_id):
    print("\n===== GET CLIENT APPOINTMENTS =====")

    client = Client.query.get_or_404(client_id)

    appointments = ConsultationAppointment.query.filter_by(
        client_id=client_id
    ).order_by(ConsultationAppointment.scheduled_for).all()

    print(f"✅ Found {len(appointments)} appointments")

    return jsonify([a.to_dict() for a in appointments]), 200


@app.route("/clients/<int:client_id>/appointments/<int:appointment_id>", methods=["GET"])
@admin_or_manager_required()
def get_appointment(client_id, appointment_id):
    print("\n===== GET APPOINTMENT =====")

    appointment = ConsultationAppointment.query.filter_by(
        id=appointment_id,
        client_id=client_id
    ).first_or_404()

    return jsonify(appointment.to_dict()), 200
@app.route("/clients/<int:client_id>/appointments/<int:appointment_id>", methods=["PATCH"])
@admin_or_manager_required()
def update_appointment(client_id, appointment_id):
    print("\n===== UPDATE APPOINTMENT =====")

    appointment = ConsultationAppointment.query.filter_by(
        id=appointment_id,
        client_id=client_id
    ).first_or_404()

    data = request.get_json() or {}
    print("📥 Update data:", data)

    try:
        # ─────────────────────────────
        # Update datetime
        # ─────────────────────────────
        if "scheduled_for" in data:
            scheduled_for_str = data.get("scheduled_for")

            if not scheduled_for_str:
                return jsonify({"error": "scheduled_for cannot be empty"}), 400

            try:
                appointment.scheduled_for = datetime.fromisoformat(scheduled_for_str)
            except Exception:
                return jsonify({"error": "Invalid datetime format"}), 400

        # ─────────────────────────────
        # Update notes
        # ─────────────────────────────
        if "notes" in data:
            appointment.notes = data.get("notes")

        # ─────────────────────────────
        # Update assignee
        # ─────────────────────────────
        if "assigned_user_id" in data or "assigned_user_type" in data:

            user_id = data.get("assigned_user_id")
            user_type = data.get("assigned_user_type")

            # CASE 1: Clearing assignee
            if not user_id and not user_type:
                appointment.assigned_user_id = None
                appointment.assigned_user_type = None

            else:
                # Require both fields
                if not user_id or not user_type:
                    return jsonify({
                        "error": "Both assigned_user_id and assigned_user_type are required together"
                    }), 400

                assignee = validate_assignee(user_id, user_type)

                if not assignee:
                    return jsonify({"error": "Invalid assignee"}), 400

                appointment.assigned_user_id = user_id
                appointment.assigned_user_type = user_type

        # ─────────────────────────────
        # Save changes
        # ─────────────────────────────
        db.session.commit()

        print("✅ Appointment updated:", appointment.id)

        return jsonify(appointment.to_dict()), 200

    except Exception as e:
        print("🔥 Update failed:", str(e))
        db.session.rollback()
        return jsonify({"error": "Failed to update appointment"}), 500


@app.route("/clients/<int:client_id>/appointments/<int:appointment_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_appointment(client_id, appointment_id):
    print("\n===== DELETE APPOINTMENT =====")

    appointment = ConsultationAppointment.query.filter_by(
        id=appointment_id,
        client_id=client_id
    ).first_or_404()

    try:
        db.session.delete(appointment)
        db.session.commit()

        print("🗑️ Appointment deleted:", appointment.id)

        return jsonify({"message": "Appointment deleted"}), 200

    except Exception as e:
        print("🔥 Delete failed:", str(e))
        db.session.rollback()
        return jsonify({"error": "Failed to delete appointment"}), 500

@app.route("/appointments", methods=["GET"])
@admin_or_manager_required()
def get_all_appointments():
    print("\n===== GET ALL CONSULTATION APPOINTMENTS =====")

    appointments = ConsultationAppointment.query \
        .order_by(ConsultationAppointment.scheduled_for.desc()) \
        .all()

    print(f"✅ Found {len(appointments)} total appointments")

    return jsonify([a.to_dict() for a in appointments]), 200


# ───────────────────────────────
# 🔗 Client ↔ Staff/Admin Assignment (Many-to-Many)
# ───────────────────────────────
class ClientAssignment(db.Model):
    __tablename__ = "client_assignments"

    id = db.Column(db.Integer, primary_key=True)

    client_id = db.Column(
        db.Integer,
        db.ForeignKey("clients.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id", ondelete="CASCADE"),
        nullable=True,
        index=True
    )

    admin_id = db.Column(
        db.Integer,
        db.ForeignKey("admin_users.id", ondelete="CASCADE"),
        nullable=True,
        index=True
    )

    assigned_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    staff = db.relationship("Staff")
    admin = db.relationship("AdminUser")

    __table_args__ = (
        CheckConstraint(
            "(staff_id IS NOT NULL AND admin_id IS NULL) "
            "OR (staff_id IS NULL AND admin_id IS NOT NULL)",
            name="ck_assignment_one_owner"
        ),
    )

    def to_dict(self):
        if self.staff:
            return {
                "assignment_id": self.id,
                "type": "staff",
                "id": self.staff.id,
                "username": self.staff.username,
                "role": self.staff.role,
                "assigned_at": self.assigned_at.isoformat(),
                "profile": self.staff.profile.to_dict() if self.staff.profile else None
            }
        else:
            return {
                "assignment_id": self.id,
                "type": "admin",
                "id": self.admin.id,
                "username": self.admin.username,
                "assigned_at": self.assigned_at.isoformat(),
                "profile": self.admin.profile.to_dict() if self.admin.profile else None
            }



def admin_manager_or_staff_required():
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            auth_header = request.headers.get("Authorization", "")
            token = auth_header.replace("Bearer ", "").strip()

            if not token:
                return jsonify({"error": "Missing token"}), 401

            try:
                decoded = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
                token_type = decoded.get("token_type")

                # 🔐 Admin path
                if token_type == "admin":
                    admin_id = decoded.get("admin_id")
                    admin = AdminUser.query.get(admin_id)
                    if not admin or not admin.is_active:
                        return jsonify({"error": "Admin not found or inactive"}), 403

                    request.auth_role = "admin"
                    request.admin = admin
                    return f(*args, **kwargs)

                # 🔐 Staff path (any role: staff or manager)
                elif token_type == "staff":
                    staff_id = decoded.get("staff_id")
                    staff = Staff.query.get(staff_id)
                    if not staff or not staff.is_active:
                        return jsonify({"error": "Staff not found or inactive"}), 403

                    request.auth_role = "staff"
                    request.staff = staff
                    return f(*args, **kwargs)

                else:
                    return jsonify({"error": "Invalid token type"}), 401

            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Token expired"}), 401
            except jwt.InvalidTokenError:
                return jsonify({"error": "Invalid token"}), 401

        return wrapper
    return decorator


@app.route("/clients/<int:client_id>/assign-one", methods=["POST"])
@admin_or_manager_required()
def assign_one_cleaner(client_id):
    client = Client.query.get_or_404(client_id)
    data = request.get_json() or {}

    staff_id = data.get("staff_id")
    admin_id = data.get("admin_id")

    # Must provide exactly one
    if not staff_id and not admin_id:
        return jsonify({"error": "staff_id or admin_id is required"}), 400

    if staff_id and admin_id:
        return jsonify({"error": "Provide only one of staff_id or admin_id"}), 400

    # Prevent duplicates
    existing = ClientAssignment.query.filter_by(
        client_id=client.id,
        staff_id=staff_id if staff_id else None,
        admin_id=admin_id if admin_id else None
    ).first()

    if existing:
        return jsonify({"error": "Already assigned"}), 400

    assignment = ClientAssignment(client_id=client.id)

    if staff_id:
        staff = Staff.query.get_or_404(staff_id)
        assignment.staff_id = staff.id

    if admin_id:
        admin = AdminUser.query.get_or_404(admin_id)
        assignment.admin_id = admin.id

    db.session.add(assignment)
    db.session.commit()

    return jsonify({
        "message": "Cleaner assigned",
        "assignment": assignment.to_dict(),
        "client": client.to_dict(include_assignments=True)
    }), 201


@app.route("/clients/<int:client_id>/assignments/<int:assignment_id>", methods=["DELETE"])
@admin_or_manager_required()
def remove_cleaner_assignment(client_id, assignment_id):
    assignment = ClientAssignment.query.filter_by(
        id=assignment_id,
        client_id=client_id
    ).first_or_404()

    db.session.delete(assignment)
    db.session.commit()

    return jsonify({
        "message": "Cleaner unassigned",
        "removed_assignment_id": assignment_id
    }), 200

@app.route("/clients/<int:client_id>/assignments", methods=["GET"])
@admin_or_manager_required()
def get_client_assignments(client_id):
    client = Client.query.get_or_404(client_id)

    assignments = ClientAssignment.query.filter_by(client_id=client.id).all()

    return jsonify({
        "client_id": client.id,
        "assignments": [a.to_dict() for a in assignments]
    }), 200

@app.route("/public/clients/<int:client_id>/assignments", methods=["GET"])
def get_client_assignments_public(client_id):
    client = Client.query.get_or_404(client_id)
    assignments = ClientAssignment.query.filter_by(client_id=client.id).all()
    return jsonify({
        "client_id": client.id,
        "assignments": [a.to_dict() for a in assignments]
    }), 200





class ClientScheduleException(db.Model):
    __tablename__ = "client_schedule_exceptions"

    id = db.Column(db.Integer, primary_key=True)

    schedule_id = db.Column(
        db.Integer,
        db.ForeignKey("client_schedules.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    # The original occurrence being canceled
    original_date = db.Column(db.Date, nullable=False, index=True)

    # Optional replacement date
    replacement_date = db.Column(db.Date, nullable=True, index=True)

    # Optional override times (usually same as schedule)
    start_time = db.Column(db.String(10), nullable=True)
    end_time = db.Column(db.String(10), nullable=True)

    reason = db.Column(db.Text, nullable=True)

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    schedule = db.relationship(
        "ClientSchedule",
        backref=db.backref(
            "exceptions",
            cascade="all, delete-orphan",
            passive_deletes=True
        )
    )

    __table_args__ = (
        db.UniqueConstraint(
            "schedule_id",
            "original_date",
            name="uq_schedule_original_date"
        ),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "schedule_id": self.schedule_id,
            "original_date": self.original_date.isoformat(),
            "replacement_date": self.replacement_date.isoformat() if self.replacement_date else None,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "reason": self.reason,
        }


@app.route("/schedules/<int:schedule_id>/exceptions", methods=["POST"])
@admin_or_manager_required()
def create_schedule_exception(schedule_id):
    schedule = ClientSchedule.query.get_or_404(schedule_id)
    data = request.get_json() or {}

    if not data.get("original_date"):
        return jsonify({"error": "original_date is required"}), 400

    # Parse dates once
    try:
        original_date = datetime.fromisoformat(data["original_date"]).date()
        replacement_date = (
            datetime.fromisoformat(data["replacement_date"]).date()
            if data.get("replacement_date") else None
        )
    except ValueError:
        return jsonify({"error": "Invalid date format"}), 400

    # Prevent no-op reschedules
    if replacement_date and replacement_date == original_date:
        return jsonify({
            "error": "replacement_date must differ from original_date"
        }), 400

    # Prevent duplicate exceptions for the same occurrence
    existing = ClientScheduleException.query.filter_by(
        schedule_id=schedule.id,
        original_date=original_date
    ).first()

    if existing:
        return jsonify({
            "error": "An exception already exists for this date"
        }), 409

    exception = ClientScheduleException(
        schedule_id=schedule.id,
        original_date=original_date,
        replacement_date=replacement_date,
        start_time=data.get("start_time"),
        end_time=data.get("end_time"),
        reason=data.get("reason"),
    )

    db.session.add(exception)
    db.session.commit()

    return jsonify({
        "message": "Schedule exception created",
        "exception": exception.to_dict()
    }), 201


@app.route("/schedules/<int:schedule_id>/exceptions", methods=["GET"])
@admin_manager_or_staff_required()
def get_schedule_exceptions(schedule_id):
    schedule = ClientSchedule.query.get_or_404(schedule_id)

    return jsonify([
        e.to_dict() for e in schedule.exceptions
    ]), 200

@app.route("/schedule-exceptions/<int:exception_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_schedule_exception(exception_id):
    exception = ClientScheduleException.query.get_or_404(exception_id)

    db.session.delete(exception)
    db.session.commit()

    return jsonify({
        "message": "Exception removed",
        "deleted_id": exception_id
    }), 200

@app.route("/schedule-exceptions", methods=["GET"])
@admin_or_manager_required()
def get_all_schedule_exceptions():
    exceptions = (
        ClientScheduleException.query
        .order_by(ClientScheduleException.created_at.desc())
        .all()
    )

    return jsonify([
        {
            **e.to_dict(),
            "schedule": {
                "id": e.schedule.id,
                "client_id": e.schedule.client_id,
                "schedule_type": e.schedule.schedule_type,
                "start_date": e.schedule.start_date.isoformat(),
                "day_of_week": e.schedule.day_of_week,
            }
        }
        for e in exceptions
    ]), 200


@app.route("/schedule-exceptions/<int:exception_id>", methods=["PATCH"])
@admin_or_manager_required()
def update_schedule_exception(exception_id):
    exception = ClientScheduleException.query.get_or_404(exception_id)
    data = request.get_json() or {}

    if "replacement_date" in data:
        if data["replacement_date"] == exception.original_date.isoformat():
            return jsonify({
                "error": "replacement_date must differ from original_date"
            }), 400

        exception.replacement_date = (
            datetime.fromisoformat(data["replacement_date"]).date()
            if data["replacement_date"] else None
        )

    if "start_time" in data:
        exception.start_time = data["start_time"]

    if "end_time" in data:
        exception.end_time = data["end_time"]

    if "reason" in data:
        exception.reason = data["reason"]

    db.session.commit()

    return jsonify({
        "message": "Exception updated",
        "exception": exception.to_dict()
    }), 200


class ClientSchedule(db.Model):
    __tablename__ = "client_schedules"

    id = db.Column(db.Integer, primary_key=True)

    client_id = db.Column(
        db.Integer,
        db.ForeignKey("clients.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    # one_time | weekly | bi_weekly | monthly
    schedule_type = db.Column(db.String(50), nullable=False, index=True)

    # Start of recurrence (or date of one-time clean)
    start_date = db.Column(db.Date, nullable=False, index=True)

    # 0 = Monday ... 6 = Sunday (only for recurring)
    day_of_week = db.Column(db.Integer, nullable=True, index=True)

    # Times stored as strings "09:00", "14:30" (easy for frontend)
    start_time = db.Column(db.String(10), nullable=False)
    end_time = db.Column(db.String(10), nullable=False)

    description = db.Column(db.Text, nullable=True)

    # active | paused | ended
    status = db.Column(db.String(50), nullable=False, default="active", index=True)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )


    def to_dict(self, include_client=False, include_exceptions=False):
        data = {
            "id": self.id,
            "client_id": self.client_id,
            "schedule_type": self.schedule_type,
            "start_date": self.start_date.isoformat() if self.start_date else None,
            "day_of_week": self.day_of_week,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "description": self.description,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
        if include_client:
            data["client"] = self.client.to_dict(include_assignments=True)
        if include_exceptions:
            data["exceptions"] = [e.to_dict() for e in self.exceptions]
        return data


@app.route("/clients/<int:client_id>/schedules", methods=["POST"])
@admin_or_manager_required()
def create_client_schedule(client_id):
    client = Client.query.get_or_404(client_id)
    data = request.get_json() or {}

    required = ["schedule_type", "start_date", "start_time", "end_time"]
    for f in required:
        if not data.get(f):
            return jsonify({"error": f"{f} is required"}), 400

    schedule_type = data["schedule_type"]
    if schedule_type not in ["one_time", "weekly", "bi_weekly", "monthly"]:
        return jsonify({"error": "Invalid schedule_type"}), 400

    day_of_week = data.get("day_of_week")  # required for recurring

    if schedule_type != "one_time" and day_of_week is None:
        return jsonify({"error": "day_of_week required for recurring schedules"}), 400

    schedule = ClientSchedule(
        client_id=client.id,
        schedule_type=schedule_type,
        start_date=datetime.fromisoformat(data["start_date"]).date(),
        day_of_week=day_of_week,
        start_time=data["start_time"],
        end_time=data["end_time"],
        description=data.get("description"),
        status="active"
    )

    db.session.add(schedule)
    db.session.commit()

    return jsonify({
        "message": "Schedule created",
        "schedule": schedule.to_dict(include_client=True)
    }), 201


@app.route("/schedules", methods=["GET"])
@admin_manager_or_staff_required()
def get_all_schedules():
    schedules = ClientSchedule.query.order_by(ClientSchedule.start_date.asc()).all()
    return jsonify([
        s.to_dict(include_client=True, include_exceptions=True)
        for s in schedules
    ]), 200



@app.route("/staff/schedules", methods=["GET"])
@staff_required()
def get_staff_schedules():
    staff = request.staff

    schedules = (
        ClientSchedule.query
        .join(
            ClientAssignment,
            ClientAssignment.client_id == ClientSchedule.client_id
        )
        .filter(ClientAssignment.staff_id == staff.id)
        .order_by(
            ClientSchedule.start_date.asc(),
            ClientSchedule.start_time.asc()
        )
        .distinct()
        .all()
    )

    return jsonify([
        schedule.to_dict(
            include_client=True,
            include_exceptions=True
        )
        for schedule in schedules
    ]), 200


@app.route("/staff/clients/<int:client_id>/schedules", methods=["GET"])
@staff_required()
def get_staff_client_schedules(client_id):
    staff = request.staff

    assignment = ClientAssignment.query.filter_by(
        client_id=client_id,
        staff_id=staff.id
    ).first()

    if not assignment:
        return jsonify({
            "error": "You are not assigned to this client"
        }), 403

    client = Client.query.get_or_404(client_id)

    schedules = (
        ClientSchedule.query
        .filter_by(client_id=client.id)
        .order_by(
            ClientSchedule.start_date.asc(),
            ClientSchedule.start_time.asc()
        )
        .all()
    )

    return jsonify({
        "client": client.to_dict(include_assignments=True),
        "schedules": [
            schedule.to_dict(include_exceptions=True)
            for schedule in schedules
        ]
    }), 200

@app.route("/clients/<int:client_id>/schedules", methods=["GET"])
@staff_required()
def get_client_schedules(client_id):
    client = Client.query.get_or_404(client_id)

    return jsonify({
        "client": client.to_dict(include_assignments=True),
        "schedules": [s.to_dict() for s in client.schedules]
    }), 200


@app.route("/schedules/<int:schedule_id>", methods=["PATCH"])
@admin_or_manager_required()
def update_schedule(schedule_id):
    schedule = ClientSchedule.query.get_or_404(schedule_id)
    data = request.get_json() or {}

    if "schedule_type" in data:
        schedule.schedule_type = data["schedule_type"]

    if "start_date" in data:
        schedule.start_date = datetime.fromisoformat(data["start_date"]).date()

    if "day_of_week" in data:
        schedule.day_of_week = data["day_of_week"]

    if "start_time" in data:
        schedule.start_time = data["start_time"]

    if "end_time" in data:
        schedule.end_time = data["end_time"]

    if "description" in data:
        schedule.description = data["description"]

    if "status" in data:
        schedule.status = data["status"]

    db.session.commit()

    return jsonify({
        "message": "Schedule updated",
        "schedule": schedule.to_dict(include_client=True)
    }), 200


@app.route("/schedules/<int:schedule_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_schedule(schedule_id):
    schedule = ClientSchedule.query.get_or_404(schedule_id)

    db.session.delete(schedule)
    db.session.commit()

    return jsonify({
        "message": "Schedule deleted",
        "deleted_id": schedule_id
    }), 200



from sqlalchemy import CheckConstraint

class ClientWorkShift(db.Model):
    __tablename__ = "client_work_shifts"

    id = db.Column(db.Integer, primary_key=True)

    # 🔑 Exactly one of these must be set
    staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id"),
        nullable=True,
        index=True
    )

    admin_id = db.Column(
        db.Integer,
        db.ForeignKey("admin_users.id"),
        nullable=True,
        index=True
    )

    client_id = db.Column(
        db.Integer,
        db.ForeignKey("clients.id"),
        nullable=False,
        index=True
    )

    schedule_id = db.Column(
        db.Integer,
        db.ForeignKey("client_schedules.id"),
        nullable=True,
        index=True
    )
    
    # Geo at check-in
    check_in_lat = db.Column(db.Float, nullable=True)
    check_in_lng = db.Column(db.Float, nullable=True)

    check_in_at = db.Column(db.DateTime, nullable=False, index=True)
    check_out_at = db.Column(db.DateTime, nullable=True)

    duration_seconds = db.Column(db.Integer, nullable=True)

    # Optional extras
    image_urls = db.Column(db.JSON, nullable=True)

    message = db.Column(db.Text, nullable=True)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    # Relationships
    staff = db.relationship("Staff")
    admin = db.relationship("AdminUser")
    client = db.relationship("Client")
    schedule = db.relationship("ClientSchedule")

    __table_args__ = (
        CheckConstraint(
            "(staff_id IS NOT NULL AND admin_id IS NULL) "
            "OR (staff_id IS NULL AND admin_id IS NOT NULL)",
            name="ck_shift_one_owner"
        ),
    )

    def to_dict(self):
        return {
            "id": self.id,

            # Ownership
            "staff_id": self.staff_id,
            "admin_id": self.admin_id,
            "owner_type": "staff" if self.staff_id else "admin",

            # 👇 ADD THESE
            "staff": self.staff.to_dict() if self.staff else None,
            "admin": self.admin.to_dict() if self.admin else None,
            "client": self.client.to_dict() if self.client else None,

            "client_id": self.client_id,
            "schedule_id": self.schedule_id,

            "check_in_at": self.check_in_at.isoformat(),
            "check_out_at": self.check_out_at.isoformat() if self.check_out_at else None,
            "duration_seconds": self.duration_seconds,

            "check_in_lat": self.check_in_lat,
            "check_in_lng": self.check_in_lng,

            "image_urls": self.image_urls or [],

            "message": self.message,
        }


import math

def miles_between(lat1, lng1, lat2, lng2):
    R = 3958.8  # Earth radius in miles

    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lng2 - lng1)

    a = (
        math.sin(dphi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    )

    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))

    return R * c
from sqlalchemy.exc import IntegrityError



import json
from datetime import datetime

@app.route("/admin/shifts", methods=["POST"])
@admin_required()
def admin_create_shift():
    data = request.get_json() or {}

    staff_id = data.get("staff_id")
    admin_id = data.get("admin_id")
    client_id = data.get("client_id")
    schedule_id = data.get("schedule_id")

    check_in_at = data.get("check_in_at")
    check_out_at = data.get("check_out_at")

    lat = data.get("lat")
    lng = data.get("lng")
    image_urls = data.get("image_urls")  # ✅ Already a list

    # ── Validation ────────────────
    if not client_id or not check_in_at:
        return jsonify({"error": "client_id and check_in_at required"}), 400

    if staff_id and admin_id:
        return jsonify({"error": "Choose either staff or admin, not both"}), 400

    if not staff_id and not admin_id:
        return jsonify({"error": "An owner (admin or staff) is required"}), 400

    # ── Parse times ───────────────
    start = datetime.fromisoformat(check_in_at)
    end = datetime.fromisoformat(check_out_at) if check_out_at else None
    duration = int((end - start).total_seconds()) if end else None

    # ── Create shift ──────────────
    shift = ClientWorkShift(
        staff_id=staff_id,
        admin_id=admin_id,
        client_id=client_id,
        schedule_id=schedule_id,
        check_in_at=start,
        check_out_at=end,
        duration_seconds=duration,
        check_in_lat=lat,
        check_in_lng=lng,
        image_urls=image_urls,  # ✅ Correct key
    )

    db.session.add(shift)
    db.session.commit()

    return jsonify({
        "message": "Shift created",
        "shift": shift.to_dict()
    }), 201

@app.route("/admin/shifts/<int:shift_id>", methods=["PUT"])
@admin_or_manager_required()
def admin_update_shift(shift_id):
    shift = ClientWorkShift.query.get_or_404(shift_id)
    data = request.get_json() or {}

    staff_id = data.get("staff_id")
    admin_id = data.get("admin_id")

    # ── Owner reassignment ────────
    if staff_id and admin_id:
        return jsonify({"error": "Choose either staff or admin, not both"}), 400

    if staff_id is not None or admin_id is not None:
        shift.staff_id = staff_id
        shift.admin_id = admin_id

    # ── Times ─────────────────────
    if "check_in_at" in data and data["check_in_at"]:
        shift.check_in_at = datetime.fromisoformat(data["check_in_at"])

    if "check_out_at" in data:
        shift.check_out_at = (
            datetime.fromisoformat(data["check_out_at"])
            if data["check_out_at"]
            else None
        )

    if shift.check_in_at and shift.check_out_at:
        shift.duration_seconds = int(
            (shift.check_out_at - shift.check_in_at).total_seconds()
        )
    else:
        shift.duration_seconds = None

    # ── Image URLs ────────────────
    if "image_urls" in data:
        image_urls = data["image_urls"]
        if image_urls is None:
            shift.image_urls = None
        elif isinstance(image_urls, list):
            shift.image_urls = image_urls
        else:
            return jsonify({"error": "image_urls must be an array"}), 400

    # ── Other fields ──────────────
    if "schedule_id" in data:
        shift.schedule_id = data["schedule_id"]

    if "message" in data:
        shift.message = data["message"]

    db.session.commit()

    return jsonify({
        "message": "Shift updated",
        "shift": shift.to_dict()
    }), 200


@app.route("/admin/shifts/<int:shift_id>", methods=["DELETE"])
@admin_required()
def admin_delete_shift(shift_id):
    shift = ClientWorkShift.query.get_or_404(shift_id)

    db.session.delete(shift)
    db.session.commit()

    return jsonify({
        "message": "Shift deleted"
    }), 200


@app.route("/staff/shifts/check-in", methods=["POST"])
@staff_required()
def staff_check_in_to_client():
    staff = request.staff
    data = request.get_json() or {}

    client_id = data.get("client_id")
    lat = data.get("lat")
    lng = data.get("lng")
    schedule_id = data.get("schedule_id")

    if not client_id or lat is None or lng is None:
        return jsonify({"error": "client_id, lat, lng required"}), 400

    client = Client.query.get_or_404(client_id)

    if not client.latitude or not client.longitude:
        return jsonify({"error": "Client location not configured"}), 400

    auto_clocked_in = False

    active_time_entry = StaffTimeEntry.query.filter_by(
        staff_id=staff.id,
        clock_out_at=None
    ).first()

    # 🔥 AUTO CLOCK IN IF NEEDED
    if not active_time_entry:
        auto_clocked_in = True
        active_time_entry = StaffTimeEntry(
            staff_id=staff.id,
            clock_in_at=datetime.now(timezone.utc)
        )
        db.session.add(active_time_entry)
        db.session.flush()
    # 🔒 Distance check
    distance = miles_between(
        lat, lng,
        client.latitude, client.longitude
    )

    if distance > 1.0:
        return jsonify({
            "error": "Too far from client location",
            "distance_miles": round(distance, 2)
        }), 403

    # 🔒 App-level check (fast path)
    open_shift = ClientWorkShift.query.filter_by(
        staff_id=staff.id,
        check_out_at=None
    ).first()

    if open_shift:
        return jsonify({"error": "Already checked in to a shift"}), 400

    # Create shift
    shift = ClientWorkShift(
        staff_id=staff.id,
        client_id=client.id,
        schedule_id=schedule_id,
        check_in_lat=lat,
        check_in_lng=lng,
        check_in_at=datetime.now(timezone.utc)
    )

    try:
        db.session.add(shift)
        db.session.commit()
    except IntegrityError:
        # 🔥 This catches race-condition double check-ins
        db.session.rollback()
        return jsonify({
            "error": "Already checked in to a shift (concurrent request blocked)"
        }), 400
    except Exception as e:
        db.session.rollback()
        traceback.print_exc()
        return jsonify({
            "error": "Failed to check in",
            "message": str(e)
        }), 500

    return jsonify({
        "message": "Checked in successfully",
        "auto_clocked_in_at": active_time_entry.clock_in_at.isoformat() if auto_clocked_in else None,
        "shift": shift.to_dict()
    }), 201

@app.route("/admin/shifts/check-in", methods=["POST"])
@admin_required()
def admin_check_in_to_client():
    admin = request.admin
    data = request.get_json() or {}

    client_id = data.get("client_id")
    lat = data.get("lat")
    lng = data.get("lng")
    schedule_id = data.get("schedule_id")

    if not client_id or lat is None or lng is None:
        return jsonify({"error": "client_id, lat, lng required"}), 400

    client = Client.query.get_or_404(client_id)

    if not client.latitude or not client.longitude:
        return jsonify({"error": "Client location not configured"}), 400

    # 🔒 Distance check (must be within 1 mile)
    distance = miles_between(
        lat, lng,
        client.latitude, client.longitude
    )

    if distance > 1.0:
        return jsonify({
            "error": "Too far from client location",
            "distance_miles": round(distance, 2)
        }), 403

    # 🚫 Prevent double open shift (ADMIN path)
    open_shift = ClientWorkShift.query.filter_by(
        admin_id=admin.id,
        check_out_at=None
    ).first()

    if open_shift:
        return jsonify({"error": "Already checked in to a shift"}), 400

    # ✅ Create admin-owned shift
    shift = ClientWorkShift(
        admin_id=admin.id,
        staff_id=None,
        client_id=client.id,
        schedule_id=schedule_id,
        check_in_lat=lat,
        check_in_lng=lng,
        check_in_at=datetime.now(timezone.utc)
    )

    db.session.add(shift)
    db.session.commit()

    return jsonify({
        "message": "Admin checked in successfully",
        "shift": shift.to_dict()
    }), 201

@app.route("/admin/shifts/check-out", methods=["POST"])
@admin_required()
def admin_check_out_from_client():
    admin = request.admin
    data = request.get_json() or {}

    # Optional checkout details
    image_urls = data.get("image_urls") or []
    message = data.get("message")

    # 🔍 Find admin-owned active shift
    shift = ClientWorkShift.query.filter_by(
        admin_id=admin.id,
        check_out_at=None
    ).first()

    if not shift:
        return jsonify({
            "error": "No active shift found"
        }), 400

    # ✅ Complete checkout
    now = datetime.now(timezone.utc)
    shift.check_out_at = now
    shift.duration_seconds = int(
        (now - shift.check_in_at).total_seconds()
    )

    # 🖼 Append uploaded images
    if image_urls:
        existing = shift.image_urls or []
        shift.image_urls = existing + image_urls

    # 📝 Save optional checkout notes
    if message:
        shift.message = message

    db.session.commit()

    return jsonify({
        "message": "Admin checked out successfully",
        "shift": shift.to_dict(),
        "duration_seconds": shift.duration_seconds,
    }), 200

@app.route("/admin/shifts/active", methods=["GET"])
@admin_required()
def get_admin_active_shift():
    admin = request.admin

    shift = ClientWorkShift.query.filter_by(
        admin_id=admin.id,
        check_out_at=None
    ).first()

    if not shift:
        return jsonify({
            "active": False
        }), 200

    return jsonify({
        "active": True,
        "shift": shift.to_dict(),
        "client": shift.client.to_dict(),
        "schedule": shift.schedule.to_dict() if shift.schedule else None
    }), 200


@app.route("/admin/shifts/me", methods=["GET"])
@admin_required()
def get_my_admin_shift_history():
    admin = request.admin

    shifts = (
        ClientWorkShift.query
        .filter_by(admin_id=admin.id)
        .order_by(ClientWorkShift.check_in_at.desc())
        .all()
    )

    return jsonify([
        {
            **s.to_dict(),
            "client": s.client.to_dict(
                include_assignments=True,
                include_schedules=True
            ),
            "schedule": s.schedule.to_dict(include_client=True) if s.schedule else None
        }
        for s in shifts
    ]), 200

from sqlalchemy.orm import joinedload
@app.route("/admin/shifts/active/all", methods=["GET"])
@admin_or_manager_required()
def get_all_active_shifts():
    shifts = (
        ClientWorkShift.query
        .options(
            joinedload(ClientWorkShift.staff).joinedload(Staff.profile),
            joinedload(ClientWorkShift.admin).joinedload(AdminUser.profile),
            joinedload(ClientWorkShift.client),
            joinedload(ClientWorkShift.schedule),
        )
        .filter(ClientWorkShift.check_out_at.is_(None))
        .order_by(ClientWorkShift.check_in_at.asc())
        .all()
    )

    results = []

    for s in shifts:
        profile = None

        if s.staff and s.staff.profile:
            profile = s.staff.profile.to_dict()
        elif s.admin and s.admin.profile:
            profile = s.admin.profile.to_dict()

        results.append({
            **s.to_dict(),
            "profile": profile,
            "client": s.client.to_dict(),
            "schedule": s.schedule.to_dict() if s.schedule else None
        })

    return jsonify(results), 200

@app.route("/admin/shifts/<int:shift_id>/force-checkout", methods=["POST"])
@admin_or_manager_required()
def force_checkout_shift(shift_id):
    shift = ClientWorkShift.query.get_or_404(shift_id)
    data = request.get_json() or {}

    image_urls = data.get("image_urls") or []
    message = data.get("message")

    if shift.check_out_at:
        return jsonify({"error": "Shift already checked out"}), 400

    now = datetime.now(timezone.utc)

    shift.check_out_at = now
    shift.duration_seconds = int(
        (now - shift.check_in_at).total_seconds()
    )

    # ✅ Merge images safely
    if image_urls:
        existing = shift.image_urls or []
        shift.image_urls = existing + image_urls

    # ✅ Optional message
    if message:
        shift.message = message

    db.session.commit()

    return jsonify({
        "message": "Shift forcefully checked out",
        "shift": shift.to_dict()
    }), 200

    
@app.route("/staff/me/weeks", methods=["GET"])
@staff_required()
def staff_list_weeks():
    staff = request.staff

    first_entry = (
        db.session.query(func.min(StaffTimeEntry.clock_in_at))
        .filter(StaffTimeEntry.staff_id == staff.id)
        .scalar()
    )

    if not first_entry:
        return jsonify([]), 200

    # ✅ Saturday instead of Sunday
    def get_saturday(d):
        return d - timedelta(days=(d.weekday() - 5) % 7)

    first_date = first_entry.date()
    first_saturday = get_saturday(first_date)

    today = datetime.now(timezone.utc).date()
    current_saturday = get_saturday(today)

    weeks = []
    cursor = first_saturday

    while cursor <= current_saturday:
        week_start = datetime.combine(cursor, datetime.min.time(), tzinfo=timezone.utc)
        week_end = week_start + timedelta(days=6)  # ✅ Saturday → Friday

        weeks.append({
            "week_start": week_start.isoformat(),
            "week_end": week_end.isoformat(),
            "label": f"{week_start.date()} → {week_end.date()}"
        })

        cursor += timedelta(days=7)

    weeks.reverse()
    return jsonify(weeks), 200


@app.route("/admin/shifts/<int:shift_id>/add-images", methods=["POST"])
@admin_or_manager_required()
def add_images_to_shift(shift_id):
    shift = ClientWorkShift.query.get_or_404(shift_id)
    data = request.get_json() or {}

    image_urls = data.get("image_urls") or []

    if not isinstance(image_urls, list):
        return jsonify({"error": "image_urls must be array"}), 400

    existing = shift.image_urls or []
    shift.image_urls = existing + image_urls

    db.session.commit()

    return jsonify({
        "message": "Images added",
        "shift": shift.to_dict()
    }), 200


@app.route("/staff/me/weekly-entries", methods=["GET"])
@staff_required()
def staff_my_weekly_entries():
    staff = request.staff

    start_param = request.args.get("start")
    if not start_param:
        return jsonify({"error": "Missing ?start parameter"}), 400

    start = datetime.fromisoformat(start_param)
    end = start + timedelta(days=7)

    entries = (
        StaffTimeEntry.query
        .filter(
            StaffTimeEntry.staff_id == staff.id,
            StaffTimeEntry.clock_in_at >= start,
            StaffTimeEntry.clock_in_at < end,
            StaffTimeEntry.clock_out_at != None
        )
        .order_by(StaffTimeEntry.clock_in_at.asc())
        .all()
    )

    total_seconds = sum(e.duration_seconds or 0 for e in entries)

    return jsonify({
        "entries": [e.to_dict() for e in entries],
        "total_seconds": total_seconds,
        "total_hours": round(total_seconds / 3600, 2)
    }), 200

    
@app.route("/staff/shifts/check-out", methods=["POST"])
@staff_required()
def staff_check_out_from_client():
    staff = request.staff
    data = request.get_json() or {}

    # Optional checkout details
    image_urls = data.get("image_urls") or []
    message = data.get("message")

    # 🔍 Find the staff member's active shift
    shift = ClientWorkShift.query.filter_by(
        staff_id=staff.id,
        check_out_at=None
    ).first()

    if not shift:
        return jsonify({
            "error": "No active shift found"
        }), 400

    # ✅ Complete the checkout
    now = datetime.now(timezone.utc)
    shift.check_out_at = now
    shift.duration_seconds = int(
        (now - shift.check_in_at).total_seconds()
    )

    # 🖼 Append uploaded images
    if image_urls:
        existing = shift.image_urls or []
        shift.image_urls = existing + image_urls

    # 📝 Save optional checkout notes
    if message:
        shift.message = message

    db.session.commit()

    return jsonify({
        "message": "Checked out successfully",
        "shift": shift.to_dict(),
        "duration_seconds": shift.duration_seconds,
    }), 200


@app.route("/staff/shifts/active", methods=["GET"])
@staff_required()
def get_my_active_shift():
    staff = request.staff

    shift = ClientWorkShift.query.filter_by(
        staff_id=staff.id,
        check_out_at=None
    ).first()

    if not shift:
        return jsonify({
            "active": False
        }), 200

    return jsonify({
        "active": True,
        "shift": shift.to_dict(),
        "client": shift.client.to_dict(),
        "schedule": shift.schedule.to_dict() if shift.schedule else None
    }), 200

@app.route("/staff/shifts", methods=["GET"])
@staff_required()
def get_my_shift_history():
    staff = request.staff

    shifts = (
        ClientWorkShift.query
        .filter_by(staff_id=staff.id)
        .order_by(ClientWorkShift.check_in_at.desc())
        .all()
    )

    return jsonify([
        {
            **s.to_dict(),

            # 👤 Full client with assignments + schedules
            "client": s.client.to_dict(
                include_assignments=True,
                include_schedules=True
            ),

            # 🗓️ Exact schedule used for this shift
            "schedule": s.schedule.to_dict(include_client=True) if s.schedule else None
        }
        for s in shifts
    ]), 200


@app.route("/admin/shifts", methods=["GET"])
@admin_or_manager_required()
def get_all_shift_history():
    staff_id = request.args.get("staff_id", type=int)
    client_id = request.args.get("client_id", type=int)

    query = ClientWorkShift.query

    if staff_id:
        query = query.filter_by(staff_id=staff_id)

    if client_id:
        query = query.filter_by(client_id=client_id)

    shifts = query.order_by(ClientWorkShift.check_in_at.desc()).all()

    return jsonify([
        {
            **s.to_dict(),

            # 👤 Ownership (ONE of these will be non-null)
            "staff": s.staff.to_dict() if s.staff else None,
            "admin": s.admin.to_dict() if s.admin else None,

            # 🧑‍💼 Client + schedule
            "client": s.client.to_dict(
                include_assignments=True,
                include_schedules=True
            ),
            "schedule": s.schedule.to_dict(include_client=True) if s.schedule else None
        }
        for s in shifts
    ]), 200



class Service(db.Model):
    __tablename__ = "services"

    id = db.Column(db.Integer, primary_key=True)

    title = db.Column(db.String(255), nullable=False, index=True)

    description = db.Column(db.Text, nullable=True)

    image_url = db.Column(db.Text, nullable=True)

    # 🔢 Order position (lower = shows first)
    position = db.Column(db.Integer, nullable=True, index=True)

    is_active = db.Column(db.Boolean, default=True, index=True)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )

    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "image_url": self.image_url,
            "position": self.position,          # 👈 NEW
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


@app.route("/admin/services", methods=["POST"])
@admin_or_manager_required()
def create_service():
    data = request.get_json() or {}

    title = data.get("title")
    if not title:
        return jsonify({"error": "title is required"}), 400

    # 🔢 Auto-assign next position if not provided
    if "position" in data and data["position"] is not None:
        position = int(data["position"])
    else:
        max_pos = db.session.query(db.func.max(Service.position)).scalar()
        position = (max_pos or 0) + 1

    service = Service(
        title=title,
        description=data.get("description"),
        image_url=data.get("image_url"),
        position=position,                 # 👈 ALWAYS SET
        is_active=bool(data.get("is_active", True))
    )

    db.session.add(service)
    db.session.commit()

    return jsonify({
        "message": "Service created",
        "service": service.to_dict()
    }), 201





@app.route("/admin/services/<int:service_id>", methods=["PATCH"])
@admin_or_manager_required()
def update_service(service_id):
    service = Service.query.get_or_404(service_id)
    data = request.get_json() or {}

    if "title" in data:
        service.title = data["title"]

    if "description" in data:
        service.description = data["description"]

    if "image_url" in data:
        service.image_url = data["image_url"]

    # 🔢 Allow updating order
    if "position" in data:
        service.position = data["position"]

    if "is_active" in data:
        service.is_active = bool(data["is_active"])

    db.session.commit()

    return jsonify({
        "message": "Service updated",
        "service": service.to_dict()
    }), 200


@app.route("/admin/services/<int:service_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_service(service_id):
    service = Service.query.get_or_404(service_id)

    db.session.delete(service)
    db.session.commit()

    return jsonify({
        "message": "Service deleted",
        "deleted_id": service_id
    }), 200



@app.route("/services/public", methods=["GET"])
def get_public_services():
    services = (
        Service.query
        .filter_by(is_active=True)
        .order_by(
            Service.position.asc().nulls_last(),
            Service.created_at.desc()
        )
        .all()
    )
    return jsonify([s.to_dict() for s in services]), 200


@app.route("/admin/services", methods=["GET"])
@admin_or_manager_required()
def get_all_services_admin():
    services = (
        Service.query
        .order_by(
            Service.position.asc().nulls_last(),
            Service.created_at.desc()
        )
        .all()
    )
    return jsonify([s.to_dict() for s in services]), 200

class Review(db.Model):
    __tablename__ = "reviews"

    id = db.Column(db.Integer, primary_key=True)

    # Public identity (no full last name)
    first_name = db.Column(db.String(100), nullable=False)
    last_initial = db.Column(db.String(1), nullable=False)

    # Rating 1–5
    rating = db.Column(db.Integer, nullable=False, index=True)

    # Review body
    message = db.Column(db.Text, nullable=False)

    # 🔐 Moderation status
    status = db.Column(
        db.String(50),
        nullable=False,
        default="pending",   
        index=True
    )

    # Optional metadata
    ip_address = db.Column(db.String(100), nullable=True)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )

    __table_args__ = (
        CheckConstraint("rating >= 1 AND rating <= 5", name="ck_review_rating_range"),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "first_name": self.first_name,
            "last_initial": self.last_initial,
            "rating": self.rating,
            "message": self.message,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }



@app.route("/reviews", methods=["POST"])
def submit_review():
    data = request.get_json() or {}

    first_name = data.get("first_name")
    last_initial = data.get("last_initial")
    rating = data.get("rating")
    message = data.get("message")

    # Validation
    if not first_name or not last_initial or not rating or not message:
        return jsonify({"error": "first_name, last_initial, rating, and message are required"}), 400

    try:
        rating = int(rating)
    except:
        return jsonify({"error": "rating must be an integer"}), 400

    if rating < 1 or rating > 5:
        return jsonify({"error": "rating must be between 1 and 5"}), 400

    if len(last_initial) != 1:
        return jsonify({"error": "last_initial must be a single letter"}), 400

    review = Review(
        first_name=first_name.strip(),
        last_initial=last_initial.strip().upper(),
        rating=rating,
        message=message.strip(),
        status="pending",
        ip_address=request.remote_addr
    )

    db.session.add(review)
    db.session.commit()

    return jsonify({
        "message": "Review submitted and pending approval",
        "review": review.to_dict()
    }), 201

@app.route("/admin/reviews/<int:review_id>", methods=["PATCH"])
@admin_or_manager_required()
def update_review(review_id):
    review = Review.query.get_or_404(review_id)
    data = request.get_json() or {}

    # Editable fields
    if "first_name" in data:
        review.first_name = data["first_name"].strip()

    if "last_initial" in data:
        last_initial = data["last_initial"].strip().upper()
        if len(last_initial) != 1:
            return jsonify({"error": "last_initial must be a single letter"}), 400
        review.last_initial = last_initial

    if "rating" in data:
        try:
            rating = int(data["rating"])
        except:
            return jsonify({"error": "rating must be an integer"}), 400

        if rating < 1 or rating > 5:
            return jsonify({"error": "rating must be between 1 and 5"}), 400

        review.rating = rating

    if "message" in data:
        review.message = data["message"].strip()

    # Optional: allow admin to change status too
    if "status" in data:
        new_status = data["status"].lower().strip()
        if new_status not in ["pending", "approved", "rejected"]:
            return jsonify({
                "error": "Invalid status",
                "allowed": ["pending", "approved", "rejected"]
            }), 400
        review.status = new_status

    db.session.commit()

    return jsonify({
        "message": "Review updated",
        "review": review.to_dict()
    }), 200


@app.route("/reviews/public", methods=["GET"])
def get_public_reviews():
    reviews = (
        Review.query
        .filter_by(status="approved")
        .order_by(Review.created_at.desc())
        .all()
    )

    return jsonify([r.to_dict() for r in reviews]), 200


@app.route("/admin/reviews", methods=["GET"])
@admin_or_manager_required()
def get_all_reviews_admin():
    status = request.args.get("status")  # optional filter

    query = Review.query

    if status:
        query = query.filter_by(status=status)

    reviews = query.order_by(Review.created_at.desc()).all()

    return jsonify([r.to_dict() for r in reviews]), 200

@app.route("/admin/reviews/<int:review_id>/approve", methods=["PATCH"])
@admin_or_manager_required()
def approve_review(review_id):
    review = Review.query.get_or_404(review_id)

    review.status = "approved"
    db.session.commit()

    return jsonify({
        "message": "Review approved",
        "review": review.to_dict()
    }), 200

@app.route("/admin/reviews/<int:review_id>", methods=["DELETE"])
@admin_or_manager_required()
def delete_review(review_id):
    review = Review.query.get_or_404(review_id)

    db.session.delete(review)
    db.session.commit()

    return jsonify({
        "message": "Review deleted",
        "deleted_id": review_id
    }), 200




class TimeOffRequest(db.Model):
    __tablename__ = "time_off_requests"

    id = db.Column(db.Integer, primary_key=True)

    # Owner (exactly one)
    staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id"),
        nullable=True,
        index=True
    )
    admin_id = db.Column(
        db.Integer,
        db.ForeignKey("admin_users.id"),
        nullable=True,
        index=True
    )

    description = db.Column(db.Text, nullable=True)

    # 🔑 Multiple date/time entries
    entries = db.Column(db.JSON, nullable=False)

    status = db.Column(
        db.String(50),
        nullable=False,
        default="pending",   # pending | approved | rejected
        index=True
    )

    # 🔐 WHO approved/rejected
    approved_by_type = db.Column(
        db.String(20),
        nullable=True        # admin | manager
    )
    approved_by_id = db.Column(
        db.Integer,
        nullable=True
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )
    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )

    staff = db.relationship("Staff", foreign_keys=[staff_id])
    admin = db.relationship("AdminUser", foreign_keys=[admin_id])

    __table_args__ = (
        CheckConstraint(
            "(staff_id IS NOT NULL AND admin_id IS NULL) "
            "OR (staff_id IS NULL AND admin_id IS NOT NULL)",
            name="ck_timeoff_one_owner"
        ),
    )

    def to_dict(self):
        if self.staff:
            owner = self.staff
            profile = owner.profile
            owner_payload = {
                "id": owner.id,
                "type": "staff",
                "username": owner.username,
                "role": owner.role,
                "profile": profile.to_dict() if profile else None,
                "display_name": (
                    f"{profile.first_name} {profile.last_name}".strip()
                    if profile and (profile.first_name or profile.last_name)
                    else owner.username
                )
            }
        else:
            owner = self.admin
            profile = owner.profile
            owner_payload = {
                "id": owner.id,
                "type": "admin",
                "username": owner.username,
                "profile": profile.to_dict() if profile else None,
                "display_name": (
                    f"{profile.first_name} {profile.last_name}".strip()
                    if profile and (profile.first_name or profile.last_name)
                    else owner.username
                )
            }

        return {
            "id": self.id,

            # 👤 OWNER INFO (THIS IS WHAT YOU WERE MISSING)
            "owner": owner_payload,

            # 📝 REQUEST DETAILS
            "description": self.description,
            "entries": self.entries,
            "status": self.status,

            # 🔐 APPROVAL
            "approved_by_type": self.approved_by_type,
            "approved_by_id": self.approved_by_id,

            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


@app.route("/time-off", methods=["POST"])
@auth_required()
def create_time_off_request():
    data = request.get_json() or {}

    entries = data.get("entries")
    description = data.get("description")

    if not entries or not isinstance(entries, list):
        return jsonify({"error": "entries must be a non-empty list"}), 400

    processed_entries = []
    seen_dates = set()

    # 🔎 Load already-approved dates for this user
    if request.auth_role == "staff":
        approved_rows = TimeOffRequest.query.filter_by(
            staff_id=request.staff.id,
            status="approved"
        ).all()
    else:
        approved_rows = TimeOffRequest.query.filter_by(
            admin_id=request.admin.id,
            status="approved"
        ).all()

    approved_dates = {
        e["request_date"]
        for r in approved_rows
        for e in (r.entries or [])
    }

    for item in entries:
        request_date = item.get("request_date")
        is_all_day = bool(item.get("is_all_day", True))
        start_time = item.get("start_time")
        end_time = item.get("end_time")

        if not request_date:
            return jsonify({"error": "Each entry must include request_date"}), 400

        # 🚫 Prevent duplicate dates inside this request
        if request_date in seen_dates:
            return jsonify({
                "error": f"Duplicate request_date not allowed: {request_date}"
            }), 400

        # 🚫 Prevent conflicts with already-approved time off
        if request_date in approved_dates:
            return jsonify({
                "error": f"Date already approved for time off: {request_date}"
            }), 400

        seen_dates.add(request_date)

        if is_all_day:
            processed = {
                "request_date": request_date,
                "is_all_day": True,
                "start_time": None,
                "end_time": None
            }
        else:
            if not start_time or not end_time:
                return jsonify({
                    "error": "Partial day requires start_time and end_time"
                }), 400

            st = datetime.strptime(start_time, "%H:%M").time()
            et = datetime.strptime(end_time, "%H:%M").time()

            if et <= st:
                return jsonify({
                    "error": "end_time must be after start_time"
                }), 400

            processed = {
                "request_date": request_date,
                "is_all_day": False,
                "start_time": start_time,
                "end_time": end_time
            }

        processed_entries.append(processed)

    # ✅ Create record (no hour tracking)
    if request.auth_role == "staff":
        req = TimeOffRequest(
            staff_id=request.staff.id,
            description=description,
            entries=processed_entries,
            status="pending"
        )
    else:
        req = TimeOffRequest(
            admin_id=request.admin.id,
            description=description,
            entries=processed_entries,
            status="pending"
        )

    db.session.add(req)
    db.session.commit()

    return jsonify({
        "message": "Time off request submitted",
        "request": req.to_dict()
    }), 201


@app.route("/time-off/me", methods=["GET"])
@auth_required()
def get_my_time_off_requests():
    status = request.args.get("status")  # optional: pending | approved | rejected

    if request.auth_role == "staff":
        query = TimeOffRequest.query.filter_by(
            staff_id=request.staff.id
        )
    else:
        query = TimeOffRequest.query.filter_by(
            admin_id=request.admin.id
        )

    if status:
        query = query.filter_by(status=status)

    rows = query.order_by(TimeOffRequest.created_at.desc()).all()

    return jsonify([r.to_dict() for r in rows]), 200


@app.route("/time-off/all", methods=["GET"])
@admin_or_manager_required()
def get_all_time_off_requests():
    status = request.args.get("status")  # optional: pending | approved | rejected

    query = TimeOffRequest.query

    if status:
        query = query.filter_by(status=status)

    rows = query.order_by(TimeOffRequest.created_at.desc()).all()

    return jsonify([r.to_dict() for r in rows]), 200




@app.route("/time-off/<int:request_id>", methods=["PATCH"])
@admin_or_manager_required()
def admin_update_time_off_request(request_id):
    req = TimeOffRequest.query.get_or_404(request_id)
    data = request.get_json() or {}

    description = data.get("description")
    entries = data.get("entries")
    new_status = data.get("status")  # optional

    # ✏️ Update entries (no hours)
    if entries is not None:
        if not isinstance(entries, list) or not entries:
            return jsonify({"error": "entries must be a non-empty list"}), 400

        processed_entries = []
        seen_dates = set()

        # 🔎 Load already-approved dates for THIS SAME OWNER (excluding this request)
        if req.staff_id:
            approved_rows = TimeOffRequest.query.filter(
                TimeOffRequest.staff_id == req.staff_id,
                TimeOffRequest.status == "approved",
                TimeOffRequest.id != req.id
            ).all()
        else:
            approved_rows = TimeOffRequest.query.filter(
                TimeOffRequest.admin_id == req.admin_id,
                TimeOffRequest.status == "approved",
                TimeOffRequest.id != req.id
            ).all()

        approved_dates = {
            e["request_date"]
            for r in approved_rows
            for e in (r.entries or [])
        }

        for item in entries:
            request_date = item.get("request_date")
            is_all_day = bool(item.get("is_all_day", True))
            start_time = item.get("start_time")
            end_time = item.get("end_time")

            if not request_date:
                return jsonify({"error": "Each entry must include request_date"}), 400

            # 🚫 Prevent duplicate dates in same request
            if request_date in seen_dates:
                return jsonify({
                    "error": f"Duplicate request_date not allowed: {request_date}"
                }), 400

            # 🚫 Prevent conflicts with already-approved dates
            if request_date in approved_dates:
                return jsonify({
                    "error": f"Date already approved for time off: {request_date}"
                }), 400

            seen_dates.add(request_date)

            if is_all_day:
                processed = {
                    "request_date": request_date,
                    "is_all_day": True,
                    "start_time": None,
                    "end_time": None
                }
            else:
                if not start_time or not end_time:
                    return jsonify({
                        "error": "Partial day requires start_time and end_time"
                    }), 400

                st = datetime.strptime(start_time, "%H:%M").time()
                et = datetime.strptime(end_time, "%H:%M").time()

                if et <= st:
                    return jsonify({
                        "error": "end_time must be after start_time"
                    }), 400

                processed = {
                    "request_date": request_date,
                    "is_all_day": False,
                    "start_time": start_time,
                    "end_time": end_time
                }

            processed_entries.append(processed)

        req.entries = processed_entries

    # ✏️ Update description
    if description is not None:
        req.description = description

    # 🔁 Update status (optional)
    if new_status is not None:
        if new_status not in ["pending", "approved", "rejected"]:
            return jsonify({"error": "Invalid status"}), 400

        req.status = new_status

        if new_status == "approved":
            req.approved_by_type = request.auth_role

            if request.auth_role == "admin":
                req.approved_by_id = request.admin.id

            elif request.auth_role == "staff":
                # only managers can reach this route
                req.approved_by_id = request.staff.id

    db.session.commit()

    return jsonify({
        "message": "Time off request updated",
        "request": req.to_dict()
    }), 200

@app.route("/time-off/me/<int:request_id>", methods=["PATCH"])
@auth_required()
def update_my_time_off_request(request_id):
    data = request.get_json() or {}

    # 🔐 Only staff/admin editing THEIR OWN request
    if request.auth_role == "staff":
        req = TimeOffRequest.query.filter_by(
            id=request_id,
            staff_id=request.staff.id
        ).first_or_404()
    else:
        req = TimeOffRequest.query.filter_by(
            id=request_id,
            admin_id=request.admin.id
        ).first_or_404()

    # 🚫 Owners may only edit pending requests
    if req.status != "pending":
        return jsonify({
            "error": "Only pending requests can be edited by the owner"
        }), 403

    entries = data.get("entries")
    description = data.get("description")

    if entries is None or not isinstance(entries, list) or not entries:
        return jsonify({
            "error": "entries must be a non-empty list"
        }), 400

    processed_entries = []
    seen_dates = set()

    # 🔎 Load already-approved dates for THIS OWNER (excluding this request)
    if req.staff_id:
        approved_rows = TimeOffRequest.query.filter(
            TimeOffRequest.staff_id == req.staff_id,
            TimeOffRequest.status == "approved",
            TimeOffRequest.id != req.id
        ).all()
    else:
        approved_rows = TimeOffRequest.query.filter(
            TimeOffRequest.admin_id == req.admin_id,
            TimeOffRequest.status == "approved",
            TimeOffRequest.id != req.id
        ).all()

    approved_dates = {
        e["request_date"]
        for r in approved_rows
        for e in (r.entries or [])
    }

    # 🔁 Re-run same validation as create
    for item in entries:
        request_date = item.get("request_date")
        is_all_day = bool(item.get("is_all_day", True))
        start_time = item.get("start_time")
        end_time = item.get("end_time")

        if not request_date:
            return jsonify({
                "error": "Each entry must include request_date"
            }), 400

        # 🚫 Prevent duplicate dates in same request
        if request_date in seen_dates:
            return jsonify({
                "error": f"Duplicate request_date not allowed: {request_date}"
            }), 400

        # 🚫 Prevent conflict with already-approved time off
        if request_date in approved_dates:
            return jsonify({
                "error": f"Date already approved for time off: {request_date}"
            }), 400

        seen_dates.add(request_date)

        if is_all_day:
            processed = {
                "request_date": request_date,
                "is_all_day": True,
                "start_time": None,
                "end_time": None
            }
        else:
            if not start_time or not end_time:
                return jsonify({
                    "error": "Partial day requires start_time and end_time"
                }), 400

            st = datetime.strptime(start_time, "%H:%M").time()
            et = datetime.strptime(end_time, "%H:%M").time()

            if et <= st:
                return jsonify({
                    "error": "end_time must be after start_time"
                }), 400

            processed = {
                "request_date": request_date,
                "is_all_day": False,
                "start_time": start_time,
                "end_time": end_time
            }

        processed_entries.append(processed)

    # ✏️ Apply updates
    if description is not None:
        req.description = description

    req.entries = processed_entries
    # status stays pending
    # approver fields untouched

    db.session.commit()

    return jsonify({
        "message": "Your time off request was updated",
        "request": req.to_dict()
    }), 200



@app.route("/time-off/me/<int:request_id>", methods=["DELETE"])
@auth_required()
def delete_my_time_off_request(request_id):
    # Only staff or admin deleting their OWN request
    if request.auth_role == "staff":
        req = TimeOffRequest.query.filter_by(
            id=request_id,
            staff_id=request.staff.id
        ).first_or_404()
    else:
        req = TimeOffRequest.query.filter_by(
            id=request_id,
            admin_id=request.admin.id
        ).first_or_404()

    # Staff/Admin cannot delete if already approved or rejected
    if req.status != "pending":
        return jsonify({
            "error": "Only pending requests can be deleted by the owner"
        }), 403

    db.session.delete(req)
    db.session.commit()

    return jsonify({
        "message": "Your time off request was deleted",
        "deleted_id": request_id
    }), 200


@app.route("/time-off/<int:request_id>", methods=["DELETE"])
@admin_or_manager_required()
def admin_delete_time_off_request(request_id):
    req = TimeOffRequest.query.get_or_404(request_id)

    # No restriction: can delete pending, approved, rejected
    db.session.delete(req)
    db.session.commit()

    return jsonify({
        "message": "Time off request deleted by admin/manager",
        "deleted_id": request_id
    }), 200


from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy import CheckConstraint, UniqueConstraint

class UserAvailability(db.Model):
    __tablename__ = "user_availability"

    id = db.Column(db.Integer, primary_key=True)

    # Exactly one owner
    staff_id = db.Column(
        db.Integer,
        db.ForeignKey("staff_users.id"),
        nullable=True,
        index=True
    )
    admin_id = db.Column(
        db.Integer,
        db.ForeignKey("admin_users.id"),
        nullable=True,
        index=True
    )
    weekly = db.Column(JSONB, nullable=False)

    # 🔒 Locking
    is_locked = db.Column(db.Boolean, default=False, nullable=False)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )

    staff = db.relationship("Staff", backref="availability")
    admin = db.relationship("AdminUser", backref="availability")

    __table_args__ = (
        # One availability per user
        UniqueConstraint("staff_id", name="uq_staff_availability"),
        UniqueConstraint("admin_id", name="uq_admin_availability"),

        # Exactly one owner
        CheckConstraint(
            "(staff_id IS NOT NULL AND admin_id IS NULL) "
            "OR (staff_id IS NULL AND admin_id IS NOT NULL)",
            name="ck_availability_one_owner"
        ),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "owner_type": "staff" if self.staff_id else "admin",
            "staff_id": self.staff_id,
            "admin_id": self.admin_id,
            "weekly": self.weekly,
            "is_locked": self.is_locked,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


@app.route("/me/availability", methods=["POST", "PATCH"])
@auth_required()
def upsert_my_availability():
    data = request.get_json() or {}
    weekly = data.get("weekly")

    if not weekly or not isinstance(weekly, dict):
        return jsonify({"error": "weekly availability object required"}), 400

    if request.auth_role == "staff":
        availability = UserAvailability.query.filter_by(
            staff_id=request.staff.id
        ).first()

        if availability and availability.is_locked:
            return jsonify({
                "error": "Availability is locked by admin"
            }), 403

        if not availability:
            availability = UserAvailability(
                staff_id=request.staff.id,
                weekly=weekly
            )
            db.session.add(availability)
        else:
            availability.weekly = weekly

    else:  # admin editing their own
        availability = UserAvailability.query.filter_by(
            admin_id=request.admin.id
        ).first()

        if availability and availability.is_locked:
            return jsonify({
                "error": "Availability is locked"
            }), 403

        if not availability:
            availability = UserAvailability(
                admin_id=request.admin.id,
                weekly=weekly
            )
            db.session.add(availability)
        else:
            availability.weekly = weekly

    db.session.commit()

    return jsonify({
        "message": "Availability saved",
        "availability": availability.to_dict()
    }), 200

@app.route("/me/availability", methods=["GET"])
@auth_required()
def get_my_availability():
    if request.auth_role == "staff":
        availability = UserAvailability.query.filter_by(
            staff_id=request.staff.id
        ).first()
    else:
        availability = UserAvailability.query.filter_by(
            admin_id=request.admin.id
        ).first()

    return jsonify(
        availability.to_dict() if availability else None
    ), 200

@app.route("/admin/staff/<int:staff_id>/availability/lock", methods=["PATCH"])
@admin_or_manager_required()
def set_staff_availability_lock(staff_id):
    data = request.get_json() or {}
    lock = bool(data.get("is_locked", True))

    availability = UserAvailability.query.filter_by(
        staff_id=staff_id
    ).first_or_404()

    availability.is_locked = lock
    db.session.commit()

    return jsonify({
        "message": "Availability lock updated",
        "staff_id": staff_id,
        "is_locked": availability.is_locked
    }), 200


@app.route("/admin/staff/<int:staff_id>/availability", methods=["GET"])
@admin_or_manager_required()
def admin_get_staff_availability(staff_id):
    availability = UserAvailability.query.filter_by(
        staff_id=staff_id
    ).first()

    return jsonify(
        availability.to_dict() if availability else None
    ), 200

@app.route("/availability/all", methods=["GET"])
@auth_required()
def get_all_availability():
    rows = (
        UserAvailability.query
        .order_by(UserAvailability.updated_at.desc())
        .all()
    )

    output = []

    for a in rows:
        if a.staff:
            profile = a.staff.profile
            owner = {
                "id": a.staff.id,
                "type": "staff",
                "username": a.staff.username,
                "role": a.staff.role,
                "display_name": (
                    f"{profile.first_name} {profile.last_name}".strip()
                    if profile and (profile.first_name or profile.last_name)
                    else a.staff.username
                ),
                "phone_number": profile.phone_number if profile else None,
            }
        else:
            profile = a.admin.profile
            owner = {
                "id": a.admin.id,
                "type": "admin",
                "username": a.admin.username,
                "display_name": (
                    f"{profile.first_name} {profile.last_name}".strip()
                    if profile and (profile.first_name or profile.last_name)
                    else a.admin.username
                ),
                "phone_number": profile.phone_number if profile else None,
            }

        output.append({
            **a.to_dict(),
            "owner": owner
        })

    return jsonify(output), 200

@app.route("/admin/availability/lock-all", methods=["PATCH"])
@admin_or_manager_required()
def lock_all_availability():
    count = (
        UserAvailability.query
        .filter(UserAvailability.is_locked == False)
        .update(
            {UserAvailability.is_locked: True},
            synchronize_session=False
        )
    )

    db.session.commit()

    return jsonify({
        "message": "All availability locked",
        "affected_rows": count
    }), 200

@app.route("/admin/availability/unlock-all", methods=["PATCH"])
@admin_or_manager_required()
def unlock_all_availability():
    count = (
        UserAvailability.query
        .filter(UserAvailability.is_locked == True)
        .update(
            {UserAvailability.is_locked: False},
            synchronize_session=False
        )
    )

    db.session.commit()

    return jsonify({
        "message": "All availability unlocked",
        "affected_rows": count
    }), 200


@app.route("/admin/staff/<int:staff_id>/availability", methods=["PATCH"])
@admin_or_manager_required()
def admin_update_staff_availability(staff_id):

    print("\n🧠 ADMIN UPDATE STAFF AVAILABILITY")
    print("Staff ID:", staff_id)

    data = request.get_json() or {}
    weekly = data.get("weekly")

    print("Weekly payload:", weekly)

    if not weekly or not isinstance(weekly, dict):
        print("❌ INVALID WEEKLY PAYLOAD")
        return jsonify({"error": "weekly availability object required"}), 400

    availability = UserAvailability.query.filter_by(
        staff_id=staff_id
    ).first()

    if not availability:
        print("⚠️ No availability exists — creating it")
        availability = UserAvailability(
            staff_id=staff_id,
            weekly=weekly
        )
        db.session.add(availability)

    else:
        print("✅ Updating existing availability")
        if availability.is_locked:
            print("🔒 Availability is locked")
            return jsonify({"error": "Availability is locked"}), 403

        availability.weekly = weekly

    db.session.commit()

    print("💾 Availability saved")

    return jsonify({
        "message": "Staff availability updated",
        "availability": availability.to_dict()
    }), 200

@app.route("/admin/availability/overview", methods=["GET"])
@admin_or_manager_required()
def get_availability_overview():
    print("🔍 [OVERVIEW] Availability overview endpoint hit")

    results = []

    # ---------- STAFF ----------
    staff_users = Staff.query.filter_by(is_active=True).all()
    print(f"👥 [STAFF] Active staff count: {len(staff_users)}")

    for staff in staff_users:
        print(f"\n➡️ [STAFF] Processing staff_id={staff.id} username={staff.username}")

        profile = staff.profile
        print(f"   📇 Profile exists: {bool(profile)}")

        availability = UserAvailability.query.filter_by(
            staff_id=staff.id
        ).first()

        if availability:
            print(
                f"   🗓️ Availability found | locked={availability.is_locked} | "
                f"days={list((availability.weekly or {}).keys())}"
            )
        else:
            print("   ⚠️ No availability record")

        assignments = ClientAssignment.query.filter_by(
            staff_id=staff.id
        ).all()

        print(f"   🤝 Client assignments: {len(assignments)}")

        clients = []
        for a in assignments:
            client = a.client

            active_schedules = [
                {
                    "id": s.id,
                    "recurrence_type": s.schedule_type,      # one_time | weekly | bi_weekly | monthly
                    "starts_on": s.start_date.isoformat(),
                    "day_of_week": s.day_of_week,            # null for one_time
                    "start_time": s.start_time,
                    "end_time": s.end_time,
                    "description": s.description,
                    "status": s.status,
                }
                for s in client.schedules
                if s.status == "active"
            ]

            print(
                f"      🧑 Client {client.id} "
                f"{client.first_name} {client.last_name} | "
                f"active schedules: {len(active_schedules)}"
            )

            clients.append({
                "id": client.id,
                "first_name": client.first_name,
                "last_name": client.last_name,
                "schedules": active_schedules,
            })

        results.append({
            "id": staff.id,
            "type": "staff",
            "username": staff.username,
            "role": staff.role,
            "display_name": (
                f"{profile.first_name} {profile.last_name}".strip()
                if profile and (profile.first_name or profile.last_name)
                else staff.username
            ),
            "photo_url": profile.photo_url if profile else None,
            "availability": {
                "weekly": availability.weekly if availability else None,
                "is_locked": availability.is_locked if availability else False,
            },
            "clients": clients,
        })

    # ---------- ADMINS ----------
    admins = AdminUser.query.filter_by(is_active=True).all()
    print(f"\n🛡️ [ADMINS] Active admin count: {len(admins)}")

    for admin in admins:
        print(f"\n➡️ [ADMIN] Processing admin_id={admin.id} username={admin.username}")

        profile = admin.profile
        print(f"   📇 Profile exists: {bool(profile)}")

        availability = UserAvailability.query.filter_by(
            admin_id=admin.id
        ).first()   

        if availability:
            print(
                f"   🗓️ Availability found | locked={availability.is_locked} | "
                f"days={list((availability.weekly or {}).keys())}"
            )
        else:
            print("   ⚠️ No availability record")

        assignments = ClientAssignment.query.filter_by(
            admin_id=admin.id
        ).all()

        print(f"   🤝 Client assignments: {len(assignments)}")

        clients = []
        for a in assignments:
            client = a.client

            active_schedules = [
                {
                    "id": s.id,
                    "recurrence_type": s.schedule_type,
                    "starts_on": s.start_date.isoformat(),
                    "day_of_week": s.day_of_week,
                    "start_time": s.start_time,
                    "end_time": s.end_time,
                    "description": s.description,
                    "status": s.status,
                }
                for s in client.schedules
                if s.status == "active"
            ]

            print(
                f"      🧑 Client {client.id} "
                f"{client.first_name} {client.last_name} | "
                f"active schedules: {len(active_schedules)}"
            )

            clients.append({
                "id": client.id,
                "first_name": client.first_name,
                "last_name": client.last_name,
                "schedules": active_schedules,
            })

        results.append({
            "id": admin.id,
            "type": "admin",
            "username": admin.username,
            "display_name": (
                f"{profile.first_name} {profile.last_name}".strip()
                if profile and (profile.first_name or profile.last_name)
                else admin.username
            ),
            "photo_url": profile.photo_url if profile else None,
            "availability": {
                "weekly": availability.weekly if availability else None,
                "is_locked": availability.is_locked if availability else False,
            },
            "clients": clients,
        })

    print(f"\n✅ [OVERVIEW] Returning {len(results)} total users")
    return jsonify(results), 200



# ───────────────────────────────
# ❌ Global Error Handler (very useful)
# ───────────────────────────────
@app.errorhandler(NotFound)
def handle_404(e):
    return jsonify({
        "error": "Not Found",
        "path": request.path
    }), 404

@app.errorhandler(MethodNotAllowed)
def handle_405(e):
    return jsonify({
        "error": "Method Not Allowed",
        "method": request.method,
        "path": request.path
    }), 405

@app.errorhandler(Exception)
def handle_exception(e):
    traceback.print_exc()
    return jsonify({
        "error": "Internal Server Error",
        "message": str(e)
    }), 500
# ───────────────────────────────
# ▶️ Run locally
# ───────────────────────────────
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)