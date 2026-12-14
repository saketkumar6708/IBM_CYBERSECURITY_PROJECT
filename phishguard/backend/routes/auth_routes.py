import datetime
import re
from functools import wraps
import jwt
from flask import Blueprint, current_app, jsonify, request

from ..models.user_model import create_user, get_user_by_email, get_user_by_id, verify_password

auth_bp = Blueprint("auth", __name__, url_prefix="/api")

EMAIL_REGEX = re.compile(r"^[\w.+-]+@[\w-]+\.[a-zA-Z]{2,}$")


def create_token(user_id: int, email: str) -> str:
    payload = {
        "sub": int(user_id),
        "email": email,
        "iat": datetime.datetime.utcnow(),
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=24),
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"success": False, "error": "Authentication required."}), 401
        token = auth_header.split(" ", 1)[1].strip()
        try:
            payload = jwt.decode(
                token, current_app.config["JWT_SECRET_KEY"], algorithms=["HS256"]
            )
            user_id = int(payload.get("sub"))
            user = get_user_by_id(user_id)
            if not user:
                return jsonify({"success": False, "error": "User account not found."}), 401
            request.current_user = user
        except jwt.ExpiredSignatureError:
            return jsonify({"success": False, "error": "Session expired. Please log in again."}), 401
        except jwt.InvalidTokenError:
            return jsonify({"success": False, "error": "Invalid authentication token."}), 401
        return f(*args, **kwargs)

    return decorated


@auth_bp.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if len(name) < 2 or len(name) > 120:
        return jsonify({"success": False, "error": "Name must be between 2 and 120 characters."}), 400
    if not EMAIL_REGEX.match(email):
        return jsonify({"success": False, "error": "Please enter a valid email address."}), 400
    if len(password) < 8:
        return jsonify({"success": False, "error": "Password must be at least 8 characters long."}), 400

    if get_user_by_email(email):
        return jsonify({"success": False, "error": "An account with this email already exists."}), 409

    user = create_user(name, email, password)
    token = create_token(user["id"], user["email"])
    return jsonify(
        {
            "success": True,
            "message": "Registration successful.",
            "token": token,
            "user": {"id": user["id"], "name": user["name"], "email": user["email"]},
        }
    ), 201


@auth_bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not email or not password:
        return jsonify({"success": False, "error": "Email and password are required."}), 400

    user = get_user_by_email(email)
    if not user or not verify_password(user["password_hash"], password):
        return jsonify({"success": False, "error": "Invalid email or password."}), 401

    token = create_token(user["id"], user["email"])
    return jsonify(
        {
            "success": True,
            "message": "Login successful.",
            "token": token,
            "user": {"id": user["id"], "name": user["name"], "email": user["email"]},
        }
    ), 200


@auth_bp.post("/logout")
@token_required
def logout():
    return jsonify({"success": True, "message": "Logged out successfully."}), 200
