import os
import sys
from flask import Flask, jsonify, send_from_directory
from flask_cors import CORS

# Ensure project root is on sys.path so `ml` module can be imported cleanly
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.config import Config
from backend.database import init_db
from backend.routes.auth_routes import auth_bp
from backend.routes.analysis_routes import analysis_bp
from backend.routes.profile_routes import profile_bp


def create_app():
    frontend_dir = os.path.join(PROJECT_ROOT, "frontend")
    app = Flask(__name__, static_folder=frontend_dir, static_url_path="")
    app.config.from_object(Config)

    CORS(app, resources={r"/api/*": {"origins": "*"}})

    app.register_blueprint(auth_bp)
    app.register_blueprint(analysis_bp)
    app.register_blueprint(profile_bp)

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "service": "PhishGuard API"}), 200

    @app.get("/")
    def index():
        return send_from_directory(frontend_dir, "index.html")

    @app.get("/<path:page>")
    def serve_page(page):
        target = os.path.join(frontend_dir, page)
        if os.path.isfile(target):
            return send_from_directory(frontend_dir, page)
        return send_from_directory(frontend_dir, "index.html")

    @app.errorhandler(413)
    def file_too_large(e):
        return jsonify({"success": False, "error": "Uploaded file is too large."}), 413

    @app.errorhandler(500)
    def internal_error(e):
        return jsonify({"success": False, "error": "Internal server error."}), 500

    return app


app = create_app()

if __name__ == "__main__":
    try:
        init_db()
    except Exception as exc:
        print(f"Warning during DB auto-init: {exc}")
    app.run(host="0.0.0.0", port=5000, debug=True)
