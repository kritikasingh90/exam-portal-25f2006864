
import os
import sqlite3
from pathlib import Path

from werkzeug.security import generate_password_hash

PROJECT_DIR = Path(__file__).resolve().parent
DATABASE_NAME = str(
    Path(os.environ.get("EMP_DATABASE", PROJECT_DIR / "emp.db")).expanduser().resolve()
)


def create_tables():

    #1. Database Connection
    conn = sqlite3.connect(DATABASE_NAME, timeout=30)

    conn.execute("PRAGMA foreign_keys = ON")

    cursor = conn.cursor()

    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
                CHECK(role IN ('admin', 'examiner', 'student')),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE,
            student_id TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            phone TEXT,
            department TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (user_id)
            REFERENCES users(id)
            ON DELETE CASCADE
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS examiners (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE,
            examiner_id TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            phone TEXT,
            department TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (user_id)
            REFERENCES users(id)
            ON DELETE CASCADE
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS courses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            course_code TEXT NOT NULL UNIQUE,
            course_name TEXT NOT NULL,
            description TEXT,
            status TEXT NOT NULL DEFAULT 'active'
                CHECK(status IN ('active', 'inactive')),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
        # 8. Examinations Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS examinations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            course_id INTEGER NOT NULL,
            examination_name TEXT NOT NULL,

            examination_type TEXT NOT NULL
                CHECK(examination_type IN (
                    'Viva',
                    'Practical',
                    'Project Demo',
                    'Assessment'
                )),

            duration_mins INTEGER NOT NULL,
            max_marks INTEGER NOT NULL,

            slot_creation_start TEXT,
            slot_creation_end TEXT,

            booking_start TEXT,
            booking_end TEXT,

            status TEXT NOT NULL DEFAULT 'Draft'
                CHECK(status IN (
                    'Draft',
                    'Slot Creation',
                    'Booking Open',
                    'Closed',
                    'Completed'
                )),

            created_at TEXT DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (course_id)
            REFERENCES courses(id)
        )
    """)

        # 9. Examination Rubrics Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS rubrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            examination_id INTEGER NOT NULL,

            criterion_name TEXT NOT NULL,

            max_marks INTEGER NOT NULL,

            weightage REAL NOT NULL DEFAULT 0,

            description TEXT,

            FOREIGN KEY (examination_id)
            REFERENCES examinations(id)
        )
    """)

        # 10. Examiner Assignments Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS examiner_assignments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            examination_id INTEGER NOT NULL,

            examiner_id INTEGER NOT NULL,

            assigned_at TEXT DEFAULT CURRENT_TIMESTAMP,

            UNIQUE (examination_id, examiner_id),

            FOREIGN KEY (examination_id)
            REFERENCES examinations(id),

            FOREIGN KEY (examiner_id)
            REFERENCES examiners(id)
        )
    """)

        # 11. Examination Slots Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS slots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            examination_id INTEGER NOT NULL,

            examiner_id INTEGER NOT NULL,

            exam_date TEXT NOT NULL,

            start_time TEXT NOT NULL,

            end_time TEXT NOT NULL,

            capacity INTEGER NOT NULL
                CHECK(capacity > 0),

            available_seats INTEGER NOT NULL
                CHECK(
                    available_seats >= 0
                    AND available_seats <= capacity
                ),

            status TEXT NOT NULL DEFAULT 'Available'
                CHECK(status IN (
                    'Available',
                    'Full',
                    'Cancelled',
                    'Completed'
                )),

            created_at TEXT DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (examination_id)
            REFERENCES examinations(id),

            FOREIGN KEY (examiner_id)
            REFERENCES examiners(id)
        )
    """)
        # 12. Bookings Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS bookings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            student_id INTEGER NOT NULL,

            examination_id INTEGER NOT NULL,

            slot_id INTEGER NOT NULL,

            booking_date TEXT DEFAULT CURRENT_TIMESTAMP,

            status TEXT NOT NULL DEFAULT 'Booked'
                CHECK(status IN (
                    'Booked',
                    'Cancelled',
                    'Completed'
                )),

            FOREIGN KEY (student_id)
            REFERENCES students(id),

            FOREIGN KEY (examination_id)
            REFERENCES examinations(id),

            FOREIGN KEY (slot_id)
            REFERENCES slots(id)
        )
    """)

    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        idx_one_active_booking_per_exam
        ON bookings(student_id, examination_id)
        WHERE status = 'Booked'
    """)

        # 13. Evaluations Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS evaluations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            booking_id INTEGER NOT NULL UNIQUE,

            total_marks REAL NOT NULL,

            remarks TEXT,

            published INTEGER NOT NULL DEFAULT 0
                CHECK(published IN (0, 1)),

            evaluation_date TEXT DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (booking_id)
            REFERENCES bookings(id)
        )
    """)

        # 14. Evaluation Items Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS evaluation_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            evaluation_id INTEGER NOT NULL,

            rubric_id INTEGER NOT NULL,

            marks REAL NOT NULL
                CHECK(marks >= 0),

            UNIQUE (evaluation_id, rubric_id),

            FOREIGN KEY (evaluation_id)
            REFERENCES evaluations(id),

            FOREIGN KEY (rubric_id)
            REFERENCES rubrics(id)
        )
    """)

    cursor.execute("""
        UPDATE bookings
        SET status = 'Completed'
        WHERE status = 'Booked'
          AND id IN (SELECT booking_id FROM evaluations WHERE published = 1)
    """)

    conn.commit()

    cursor.execute("""
        SELECT name FROM sqlite_master
        WHERE type = 'table'
        AND name NOT LIKE 'sqlite_%'
        ORDER BY name
    """)

    print("Tables in database:", cursor.fetchall())

    conn.close()

    print("Database tables created successfully!")


def ensure_admin():
    """Create the default Admin if no Admin exists yet."""
    conn = sqlite3.connect(DATABASE_NAME, timeout=30)
    try:
        if conn.execute("SELECT 1 FROM users WHERE role = 'admin'").fetchone():
            return

        conn.execute("""
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, 'admin')
        """, (
            "admin",
            "admin@emp.local",
            generate_password_hash(os.environ.get("ADMIN_PASSWORD", "admin12345"))
        ))
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    create_tables()
    ensure_admin()
