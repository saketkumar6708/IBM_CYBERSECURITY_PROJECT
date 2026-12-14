from flask import Blueprint, jsonify, request
from ..models.user_model import get_user_by_id, update_user_profile, verify_password
from ..database import get_db_connection
from .auth_routes import token_required

profile_bp = Blueprint("profile", __name__, url_prefix="/api")


@profile_bp.get("/profile")
@token_required
def get_profile():
    user = get_user_by_id(request.current_user["id"])
    if not user:
        return jsonify({"success": False, "error": "User not found."}), 404
    if hasattr(user.get("created_at"), "isoformat"):
        user["created_at"] = user["created_at"].isoformat()
    return jsonify({"success": True, "profile": user}), 200


@profile_bp.put("/profile")
@token_required
def edit_profile():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    current_password = data.get("current_password") or ""
    new_password = data.get("new_password") or ""

    if len(name) < 2 or len(name) > 120:
        return jsonify({"success": False, "error": "Name must be between 2 and 120 characters."}), 400

    if new_password:
        if len(new_password) < 8:
            return jsonify({"success": False, "error": "New password must be at least 8 characters."}), 400
        if not current_password:
            return jsonify({"success": False, "error": "Current password is required to set a new password."}), 400

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        try:
            cursor.execute("SELECT password_hash FROM users WHERE id = %s", (request.current_user["id"],))
            row = cursor.fetchone()
        finally:
            cursor.close()
            conn.close()

        if not row or not verify_password(row["password_hash"], current_password):
            return jsonify({"success": False, "error": "Current password is incorrect."}), 401

    updated = update_user_profile(
        user_id=request.current_user["id"],
        name=name,
        new_password=new_password if new_password else None,
    )
    if hasattr(updated.get("created_at"), "isoformat"):
        updated["created_at"] = updated["created_at"].isoformat()
    return jsonify({"success": True, "message": "Profile updated.", "profile": updated}), 200
