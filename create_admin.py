
import sqlite3
from getpass import getpass
from werkzeug.security import generate_password_hash
from database import DATABASE_NAME, create_tables


def create_admin():
    create_tables()

    conn = sqlite3.connect(DATABASE_NAME, timeout=30)
    conn.execute("PRAGMA foreign_keys = ON")

    try:
        cursor = conn.cursor()

        cursor.execute(
            "SELECT id FROM users WHERE role = ?",
            ("admin",)
        )

        existing_admin = cursor.fetchone()

        if existing_admin:
            print("Admin account already exists!")
            return

        username = input("Enter Admin Username: ").strip()
        email = input("Enter Admin Email: ").strip()

        password = getpass("Enter Admin Password: ")
        confirm_password = getpass("Confirm Admin Password: ")

        if not username or not email or not password:
            print("All fields are required!")
            return

        if len(password) < 12:
            print("Password must contain at least 12 characters!")
            return

        if password != confirm_password:
            print("Passwords do not match!")
            return

        password_hash = generate_password_hash(password)

        cursor.execute("""
            INSERT INTO users
            (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
        """, (username, email, password_hash, "admin"))

        conn.commit()

        print("Admin account created successfully!")

    except sqlite3.IntegrityError:
        conn.rollback()
        print("Username or Email already exists!")

    finally:
        conn.close()


if __name__ == "__main__":
    create_admin()
