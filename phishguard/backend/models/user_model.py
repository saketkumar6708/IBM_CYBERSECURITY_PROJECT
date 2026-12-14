from werkzeug.security import generate_password_hash, check_password_hash
from ..database import get_db_connection


def create_user(name: str, email: str, password: str) -> dict | None:
    password_hash = generate_password_hash(password, method="pbkdf2:sha256:600000")
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            "INSERT INTO users (name, email, password_hash) VALUES (%s, %s, %s)",
            (name, email.lower().strip(), password_hash),
        )
        conn.commit()
        user_id = cursor.lastrowid
        return get_user_by_id(user_id)
    finally:
        cursor.close()
        conn.close()


def get_user_by_email(email: str) -> dict | None:
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            "SELECT id, name, email, password_hash, created_at FROM users WHERE email = %s",
            (email.lower().strip(),),
        )
        return cursor.fetchone()
    finally:
        cursor.close()
        conn.close()


def get_user_by_id(user_id: int) -> dict | None:
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            "SELECT id, name, email, created_at FROM users WHERE id = %s",
            (user_id,),
        )
        return cursor.fetchone()
    finally:
        cursor.close()
        conn.close()


def update_user_profile(user_id: int, name: str, new_password: str | None = None) -> dict | None:
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        if new_password:
            pw_hash = generate_password_hash(new_password, method="pbkdf2:sha256:600000")
            cursor.execute(
                "UPDATE users SET name = %s, password_hash = %s WHERE id = %s",
                (name, pw_hash, user_id),
            )
        else:
            cursor.execute(
                "UPDATE users SET name = %s WHERE id = %s",
                (name, user_id),
            )
        conn.commit()
        return get_user_by_id(user_id)
    finally:
        cursor.close()
        conn.close()


def verify_password(stored_hash: str, candidate_password: str) -> bool:
    return check_password_hash(stored_hash, candidate_password)
