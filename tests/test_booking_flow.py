import sqlite3
from datetime import date, timedelta

from werkzeug.security import generate_password_hash

from conftest import csrf_from
from database import DATABASE_NAME


def _setup_student_and_slot():
    conn = sqlite3.connect(DATABASE_NAME)
    try:
        conn.execute(
            "INSERT OR IGNORE INTO users (username, email, password_hash, role)"
            " VALUES ('flow_student', 'flow@demo.invalid', ?, 'student')",
            (generate_password_hash("flow-student-password"),),
        )
        user_id = conn.execute(
            "SELECT id FROM users WHERE username = 'flow_student'"
        ).fetchone()[0]
        conn.execute(
            "INSERT OR IGNORE INTO students (user_id, student_id, name)"
            " VALUES (?, 'FLOW-ST-1', 'Flow Student')",
            (user_id,),
        )
        conn.execute(
            "INSERT OR IGNORE INTO users (username, email, password_hash, role)"
            " VALUES ('flow_examiner', 'flowex@demo.invalid', ?, 'examiner')",
            (generate_password_hash("flow-examiner-password"),),
        )
        ex_user = conn.execute(
            "SELECT id FROM users WHERE username = 'flow_examiner'"
        ).fetchone()[0]
        conn.execute(
            "INSERT OR IGNORE INTO examiners"
            " (user_id, examiner_id, name, status)"
            " VALUES (?, 'FLOW-EX-1', 'Flow Examiner', 'approved')",
            (ex_user,),
        )
        examiner_id = conn.execute(
            "SELECT id FROM examiners WHERE examiner_id = 'FLOW-EX-1'"
        ).fetchone()[0]
        conn.execute(
            "INSERT OR IGNORE INTO courses (course_code, course_name)"
            " VALUES ('FLOW101', 'Flow Course')"
        )
        course_id = conn.execute(
            "SELECT id FROM courses WHERE course_code = 'FLOW101'"
        ).fetchone()[0]
        today = date.today()
        exam = conn.execute(
            "SELECT id FROM examinations WHERE examination_name = 'Flow Exam'"
        ).fetchone()
        if exam is None:
            cursor = conn.execute(
                "INSERT INTO examinations (course_id, examination_name,"
                " examination_type, duration_mins, max_marks,"
                " slot_creation_start, slot_creation_end, booking_start,"
                " booking_end, status) VALUES (?, 'Flow Exam', 'Viva', 30, 100,"
                " ?, ?, ?, ?, 'Booking Open')",
                (
                    course_id,
                    (today - timedelta(days=1)).isoformat(),
                    (today + timedelta(days=30)).isoformat(),
                    (today - timedelta(days=1)).isoformat(),
                    (today + timedelta(days=30)).isoformat(),
                ),
            )
            exam_id = cursor.lastrowid
            cursor = conn.execute(
                "INSERT INTO slots (examination_id, examiner_id, exam_date,"
                " start_time, end_time, capacity, available_seats, status)"
                " VALUES (?, ?, ?, '10:00', '10:30', 2, 2, 'Available')",
                (exam_id, examiner_id, (today + timedelta(days=7)).isoformat()),
            )
            slot_id = cursor.lastrowid
        else:
            slot_id = conn.execute(
                "SELECT id FROM slots WHERE examination_id = ?", (exam[0],)
            ).fetchone()[0]
        conn.commit()
        return slot_id
    finally:
        conn.close()


def _login(client, username, password):
    page = client.get("/login")
    token = csrf_from(page.get_data(as_text=True))
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": token},
    )


def test_student_can_book_and_cancel_slot(client):
    slot_id = _setup_student_and_slot()
    response = _login(client, "flow_student", "flow-student-password")
    assert response.status_code == 302

    page = client.get("/student/examinations")
    assert page.status_code == 200
    token = csrf_from(page.get_data(as_text=True))

    booked = client.post(
        f"/student/book/{slot_id}", data={"csrf_token": token}
    )
    assert booked.status_code == 302

    conn = sqlite3.connect(DATABASE_NAME)
    try:
        booking = conn.execute(
            "SELECT id, status FROM bookings WHERE slot_id = ?"
            " ORDER BY id DESC LIMIT 1",
            (slot_id,),
        ).fetchone()
        seats = conn.execute(
            "SELECT available_seats FROM slots WHERE id = ?", (slot_id,)
        ).fetchone()[0]
    finally:
        conn.close()
    assert booking is not None and booking[1] == "Booked"
    assert seats == 1

    page = client.get("/student/bookings")
    token = csrf_from(page.get_data(as_text=True))
    cancelled = client.post(
        f"/student/booking/cancel/{booking[0]}", data={"csrf_token": token}
    )
    assert cancelled.status_code == 302

    conn = sqlite3.connect(DATABASE_NAME)
    try:
        status = conn.execute(
            "SELECT status FROM bookings WHERE id = ?", (booking[0],)
        ).fetchone()[0]
        seats = conn.execute(
            "SELECT available_seats FROM slots WHERE id = ?", (slot_id,)
        ).fetchone()[0]
    finally:
        conn.close()
    assert status == "Cancelled"
    assert seats == 2


def test_student_cannot_access_admin_dashboard(client):
    _setup_student_and_slot()
    _login(client, "flow_student", "flow-student-password")
    response = client.get("/dashboard")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]
