import json
from ..database import get_db_connection


def save_analysis(
    user_id: int,
    sender: str,
    subject: str,
    email_content: str,
    classification: str,
    risk_score: int,
    analysis_details: dict,
) -> dict:
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            INSERT INTO email_analysis
                (user_id, sender, subject, email_content, classification, risk_score, analysis_details)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                user_id,
                sender,
                subject,
                email_content,
                classification,
                int(risk_score),
                json.dumps(analysis_details),
            ),
        )
        conn.commit()
        record_id = cursor.lastrowid
        return get_analysis_by_id(record_id, user_id)
    finally:
        cursor.close()
        conn.close()


def list_analyses(user_id: int, search: str = "", classification: str = "") -> list[dict]:
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        query = (
            "SELECT id, user_id, sender, subject, classification, risk_score, analysis_details, created_at "
            "FROM email_analysis WHERE user_id = %s"
        )
        params: list = [user_id]

        if classification in {"Safe", "Suspicious", "Phishing"}:
            query += " AND classification = %s"
            params.append(classification)

        if search and search.strip():
            like_term = f"%{search.strip()}%"
            query += " AND (subject LIKE %s OR sender LIKE %s OR email_content LIKE %s)"
            params.extend([like_term, like_term, like_term])

        query += " ORDER BY created_at DESC, id DESC LIMIT 200"
        cursor.execute(query, tuple(params))
        rows = cursor.fetchall()
        for r in rows:
            if isinstance(r.get("analysis_details"), str):
                r["analysis_details"] = json.loads(r["analysis_details"])
            if hasattr(r.get("created_at"), "isoformat"):
                r["created_at"] = r["created_at"].isoformat()
        return rows
    finally:
        cursor.close()
        conn.close()


def get_analysis_by_id(record_id: int, user_id: int) -> dict | None:
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            "SELECT * FROM email_analysis WHERE id = %s AND user_id = %s",
            (record_id, user_id),
        )
        row = cursor.fetchone()
        if row:
            if isinstance(row.get("analysis_details"), str):
                row["analysis_details"] = json.loads(row["analysis_details"])
            if hasattr(row.get("created_at"), "isoformat"):
                row["created_at"] = row["created_at"].isoformat()
        return row
    finally:
        cursor.close()
        conn.close()


def delete_analysis_by_id(record_id: int, user_id: int) -> bool:
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "DELETE FROM email_analysis WHERE id = %s AND user_id = %s",
            (record_id, user_id),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        cursor.close()
        conn.close()


def get_dashboard_stats(user_id: int) -> dict:
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT
                COUNT(*) AS total_analyzed,
                SUM(CASE WHEN classification = 'Safe' THEN 1 ELSE 0 END) AS safe_count,
                SUM(CASE WHEN classification = 'Suspicious' THEN 1 ELSE 0 END) AS suspicious_count,
                SUM(CASE WHEN classification = 'Phishing' THEN 1 ELSE 0 END) AS phishing_count,
                COALESCE(AVG(risk_score), 0) AS avg_risk_score
            FROM email_analysis
            WHERE user_id = %s
            """,
            (user_id,),
        )
        summary = cursor.fetchone() or {}

        cursor.execute(
            """
            SELECT id, sender, subject, classification, risk_score, created_at
            FROM email_analysis
            WHERE user_id = %s
            ORDER BY created_at DESC, id DESC
            LIMIT 8
            """,
            (user_id,),
        )
        recent = cursor.fetchall()
        for r in recent:
            if hasattr(r.get("created_at"), "isoformat"):
                r["created_at"] = r["created_at"].isoformat()

        return {
            "total_analyzed": int(summary.get("total_analyzed") or 0),
            "safe_count": int(summary.get("safe_count") or 0),
            "suspicious_count": int(summary.get("suspicious_count") or 0),
            "phishing_count": int(summary.get("phishing_count") or 0),
            "avg_risk_score": round(float(summary.get("avg_risk_score") or 0.0), 1),
            "recent_analyses": recent,
        }
    finally:
        cursor.close()
        conn.close()
