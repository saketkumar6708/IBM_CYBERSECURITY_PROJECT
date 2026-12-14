import os
from flask import Blueprint, current_app, jsonify, request
from werkzeug.utils import secure_filename

from ..models.analysis_model import (
    delete_analysis_by_id,
    get_analysis_by_id,
    get_dashboard_stats,
    list_analyses,
    save_analysis,
)
from ..services.detector_service import analyze_email_payload
from ..services.eml_parser import parse_eml_bytes
from .auth_routes import token_required

analysis_bp = Blueprint("analysis", __name__, url_prefix="/api")


@analysis_bp.post("/analyze")
@token_required
def analyze_pasted_email():
    data = request.get_json(silent=True) or {}
    subject = (data.get("subject") or "").strip()
    sender = (data.get("sender") or "").strip()
    body = (data.get("body") or "").strip()

    if not body and not subject:
        return jsonify({"success": False, "error": "Please provide email subject or body content."}), 400
    if len(body) > 200000:
        return jsonify({"success": False, "error": "Email body exceeds maximum allowed length."}), 400

    result = analyze_email_payload(subject=subject or "(No Subject)", sender=sender or "unknown@sender.local", body=body)
    record = save_analysis(
        user_id=request.current_user["id"],
        sender=sender or "unknown@sender.local",
        subject=subject or "(No Subject)",
        email_content=body,
        classification=result["classification"],
        risk_score=result["risk_score"],
        analysis_details=result["details"],
    )

    return jsonify({"success": True, "analysis": record}), 201


@analysis_bp.post("/analyze/upload")
@token_required
def analyze_uploaded_eml():
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No .eml file uploaded."}), 400

    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"success": False, "error": "Invalid file selection."}), 400

    safe_name = secure_filename(uploaded.filename)
    ext = os.path.splitext(safe_name)[1].lower()
    if ext not in current_app.config["ALLOWED_EXTENSIONS"]:
        return jsonify({"success": False, "error": "Only .eml files are allowed."}), 400

    raw_bytes = uploaded.read()
    if not raw_bytes:
        return jsonify({"success": False, "error": "Uploaded file is empty."}), 400
    if len(raw_bytes) > current_app.config["MAX_CONTENT_LENGTH"]:
        return jsonify({"success": False, "error": "Uploaded file exceeds size limit."}), 400

    # Save safely without executing
    os.makedirs(current_app.config["UPLOAD_FOLDER"], exist_ok=True)
    temp_path = os.path.join(current_app.config["UPLOAD_FOLDER"], f"u_{request.current_user['id']}_{safe_name}")
    with open(temp_path, "wb") as f:
        f.write(raw_bytes)

    try:
        parsed = parse_eml_bytes(raw_bytes)
    finally:
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass

    headers_meta = {
        "reply_to": parsed["reply_to"],
        "return_path": parsed["return_path"],
        "attachments": parsed["attachments"],
    }
    result = analyze_email_payload(
        subject=parsed["subject"],
        sender=parsed["sender"],
        body=parsed["body"],
        headers_meta=headers_meta,
    )

    record = save_analysis(
        user_id=request.current_user["id"],
        sender=parsed["sender"],
        subject=parsed["subject"],
        email_content=parsed["body"],
        classification=result["classification"],
        risk_score=result["risk_score"],
        analysis_details=result["details"],
    )

    return jsonify({"success": True, "analysis": record, "parsed_headers": headers_meta}), 201


@analysis_bp.get("/history")
@token_required
def get_history():
    search = request.args.get("search", "")
    classification = request.args.get("classification", "")
    items = list_analyses(request.current_user["id"], search=search, classification=classification)
    return jsonify({"success": True, "history": items}), 200


@analysis_bp.get("/history/<int:record_id>")
@token_required
def get_history_detail(record_id: int):
    record = get_analysis_by_id(record_id, request.current_user["id"])
    if not record:
        return jsonify({"success": False, "error": "Analysis record not found."}), 404
    return jsonify({"success": True, "analysis": record}), 200


@analysis_bp.delete("/history/<int:record_id>")
@token_required
def remove_history_item(record_id: int):
    deleted = delete_analysis_by_id(record_id, request.current_user["id"])
    if not deleted:
        return jsonify({"success": False, "error": "Analysis record not found."}), 404
    return jsonify({"success": True, "message": "Record deleted."}), 200


@analysis_bp.get("/dashboard/stats")
@token_required
def dashboard_stats():
    from ml.predict import get_model_metrics

    stats = get_dashboard_stats(request.current_user["id"])
    metrics = get_model_metrics()
    stats["model_accuracy"] = (
        round(float(metrics["accuracy"]) * 100, 1) if metrics and "accuracy" in metrics else None
    )
    stats["model_metrics"] = metrics
    return jsonify({"success": True, "stats": stats}), 200
