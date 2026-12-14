import json
import os
import joblib
from .preprocess import preprocess_email_text

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "phishing_model.pkl")
VEC_PATH = os.path.join(BASE_DIR, "vectorizer.pkl")
METRICS_PATH = os.path.join(BASE_DIR, "metrics.json")

_MODEL = None
_VECTORIZER = None


def load_artifacts():
    global _MODEL, _VECTORIZER
    if _MODEL is None or _VECTORIZER is None:
        if not os.path.exists(MODEL_PATH) or not os.path.exists(VEC_PATH):
            raise FileNotFoundError(
                "Trained model or vectorizer not found. Run `python ml/train.py` first."
            )
        _MODEL = joblib.load(MODEL_PATH)
        _VECTORIZER = joblib.load(VEC_PATH)
    return _MODEL, _VECTORIZER


def get_model_metrics():
    if os.path.exists(METRICS_PATH):
        with open(METRICS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return None


def predict_phishing_probability(subject: str, sender: str, body: str) -> dict:
    model, vectorizer = load_artifacts()
    combined = f"Subject: {subject or ''} From: {sender or ''} Body: {body or ''}"
    processed = preprocess_email_text(combined)
    features = vectorizer.transform([processed])
    probs = model.predict_proba(features)[0]
    phishing_prob = float(probs[1]) if len(probs) > 1 else float(model.predict(features)[0])

    # Top contributing tokens
    feature_names = vectorizer.get_feature_names_out()
    coef = model.coef_[0]
    row = features.tocoo()
    matched_terms = []
    for col_idx, val in zip(row.col, row.data):
        weight = float(coef[col_idx] * val)
        if weight > 0.03:
            matched_terms.append({"term": str(feature_names[col_idx]), "weight": round(weight, 4)})
    matched_terms.sort(key=lambda x: x["weight"], reverse=True)

    return {
        "ml_probability": round(phishing_prob, 4),
        "processed_text": processed[:500],
        "top_ml_indicators": matched_terms[:8],
    }
