from ml.predict import predict_phishing_probability
from .rule_engine import run_rule_checks


def get_recommendations(classification: str) -> list[str]:
    if classification == "Phishing":
        return [
            "Do NOT click any links or download attachments in this email.",
            "Do NOT reply with passwords, PINs, OTPs, or financial information.",
            "Report the message to your IT security team or email provider's phishing reporting tool.",
            "If you already entered credentials, change your password immediately and enable Multi-Factor Authentication (MFA).",
        ]
    if classification == "Suspicious":
        return [
            "Treat links and attachments with caution; verify the sender via an independent, trusted channel.",
            "Inspect the full sender address and domain before taking any requested action.",
            "Avoid entering sensitive credentials from email links—navigate to the official website directly.",
        ]
    return [
        "No strong phishing indicators or anomalous patterns were detected.",
        "Continue practicing standard email hygiene and verify unexpected financial or sensitive requests.",
    ]


def analyze_email_payload(subject: str, sender: str, body: str, headers_meta: dict | None = None) -> dict:
    ml_result = predict_phishing_probability(subject, sender, body)
    rule_result = run_rule_checks(subject, sender, body, headers_meta=headers_meta)

    ml_prob = float(ml_result["ml_probability"])
    rule_score = float(rule_result["rule_score"])

    # Combine ML probability (0..100 scale) and rule-based risk score (0..100 scale)
    combined_score = (0.55 * (ml_prob * 100.0)) + (0.45 * rule_score)

    # Boost slightly if multiple strong rules trigger alongside ML
    if ml_prob >= 0.75 and rule_score >= 25:
        combined_score = max(combined_score, 78.0)

    risk_score = max(0, min(100, int(round(combined_score))))

    if risk_score >= 65:
        classification = "Phishing"
        risk_level = "High"
    elif risk_score >= 35:
        classification = "Suspicious"
        risk_level = "Medium"
    else:
        classification = "Safe"
        risk_level = "Low"

    indicators = list(rule_result["indicators"])
    if not indicators:
        if classification == "Safe":
            indicators.append("NLP model and security rules found no significant phishing signals.")
        else:
            indicators.append(
                f"NLP classifier detected linguistic patterns associated with {classification.lower()} messages (ML score: {round(ml_prob * 100, 1)}%)."
            )

    details = {
        "ml_probability": ml_prob,
        "ml_score_percent": round(ml_prob * 100, 1),
        "rule_score": int(rule_score),
        "risk_level": risk_level,
        "indicators": indicators,
        "suspicious_urls": rule_result["suspicious_urls"],
        "suspicious_keywords": rule_result["suspicious_keywords"],
        "top_ml_indicators": ml_result["top_ml_indicators"],
        "sender_info": {
            "raw_sender": sender,
            "domain": rule_result["sender_domain"] or "Unknown",
            "reply_to": (headers_meta or {}).get("reply_to") or "N/A",
            "return_path": (headers_meta or {}).get("return_path") or "N/A",
            "attachments_count": len((headers_meta or {}).get("attachments", [])),
        },
        "recommendations": get_recommendations(classification),
    }

    return {
        "classification": classification,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "details": details,
    }
