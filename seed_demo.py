"""Create fictional demo data for local evaluation.

Usage:
    python seed_demo.py

This creates demo admin/examiner/student accounts, one course, one
examination with rubrics, and bookable slots. All names, IDs, and emails are
fictional. Demo passwords are printed at the end; never use this script on a
production database.
"""

import sqlite3
from datetime import date, timedelta

from werkzeug.security import generate_password_hash

from database import DATABASE_NAME, create_tables

DEMO_PASSWORD = "demo-password-123"


def _user(conn, username, email, role):
    row = conn.execute(
        "SELECT id FROM users WHERE username = ?", (username,)
    ).fetchone()
    if row:
        return row[0]
    cursor = conn.execute(
        "INSERT INTO users (username, email, password_hash, role)"
        " VALUES (?, ?, ?, ?)",
        (username, email, generate_password_hash(DEMO_PASSWORD), role),
    )
    return cursor.lastrowid


def seed():
    create_tables()
    conn = sqlite3.connect(DATABASE_NAME, timeout=30)
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        admin_id = _user(conn, "demo_admin", "admin@demo.invalid", "admin")
        examiner_user = _user(
            conn, "demo_examiner", "examiner@demo.invalid", "examiner"
        )
        student_user = _user(
            conn, "demo_student", "student@demo.invalid", "student"
        )

        conn.execute(
            "INSERT OR IGNORE INTO examiners"
            " (user_id, examiner_id, name, department, status)"
            " VALUES (?, 'DEMO-EX-1', 'Demo Examiner', 'Computer Science',"
            " 'approved')",
            (examiner_user,),
        )
        conn.execute(
            "INSERT OR IGNORE INTO students"
            " (user_id, student_id, name, department)"
            " VALUES (?, 'DEMO-ST-1', 'Demo Student', 'Computer Science')",
            (student_user,),
        )
        examiner_id = conn.execute(
            "SELECT id FROM examiners WHERE examiner_id = 'DEMO-EX-1'"
        ).fetchone()[0]

        conn.execute(
            "INSERT OR IGNORE INTO courses (course_code, course_name, description)"
            " VALUES ('DEMO101', 'Introduction to Programming',"
            " 'Fictional demo course')"
        )
        course_id = conn.execute(
            "SELECT id FROM courses WHERE course_code = 'DEMO101'"
        ).fetchone()[0]

        today = date.today()
        exam = conn.execute(
            "SELECT id FROM examinations WHERE examination_name = ?",
            ("Demo Viva Examination",),
        ).fetchone()
        if exam is None:
            cursor = conn.execute(
                "INSERT INTO examinations (course_id, examination_name,"
                " examination_type, duration_mins, max_marks,"
                " slot_creation_start, slot_creation_end,"
                " booking_start, booking_end, status)"
                " VALUES (?, 'Demo Viva Examination', 'Viva', 30, 100,"
                " ?, ?, ?, ?, 'Booking Open')",
                (
                    course_id,
                    (today - timedelta(days=7)).isoformat(),
                    (today + timedelta(days=30)).isoformat(),
                    (today - timedelta(days=1)).isoformat(),
                    (today + timedelta(days=30)).isoformat(),
                ),
            )
            exam_id = cursor.lastrowid
            for name, marks in (("Concepts", 50), ("Communication", 50)):
                conn.execute(
                    "INSERT INTO rubrics (examination_id, criterion_name,"
                    " max_marks, weightage) VALUES (?, ?, ?, ?)",
                    (exam_id, name, marks, marks),
                )
            conn.execute(
                "INSERT OR IGNORE INTO examiner_assignments"
                " (examination_id, examiner_id) VALUES (?, ?)",
                (exam_id, examiner_id),
            )
            for offset, start, end in ((7, "10:00", "10:30"), (7, "11:00", "11:30")):
                conn.execute(
                    "INSERT INTO slots (examination_id, examiner_id, exam_date,"
                    " start_time, end_time, capacity, available_seats, status)"
                    " VALUES (?, ?, ?, ?, ?, 5, 5, 'Available')",
                    (
                        exam_id,
                        examiner_id,
                        (today + timedelta(days=offset)).isoformat(),
                        start,
                        end,
                    ),
                )
        conn.commit()
    finally:
        conn.close()

    print("Demo data ready (fictional accounts only).")
    print("  Admin:    demo_admin")
    print("  Examiner: demo_examiner")
    print("  Student:  demo_student")
    print(f"  Password for all demo accounts: {DEMO_PASSWORD}")
    print("Never use demo accounts in production.")


if __name__ == "__main__":
    seed()
