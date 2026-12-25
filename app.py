from datetime import datetime
import math
import os
import secrets
import sqlite3

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    abort
)

from werkzeug.security import check_password_hash, generate_password_hash
from database import DATABASE_NAME, create_tables


app = Flask(__name__)

# Use a configured key in deployments. The random fallback keeps local installs
# secure and usable; sessions are reset when the process restarts without a key.
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get(
    "FLASK_COOKIE_SECURE", ""
).strip().lower() in {"1", "true", "yes"}


def _csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": _csrf_token}


@app.before_request
def csrf_protect():
    if request.method == "POST":
        expected = session.get("_csrf_token", "")
        supplied = (
            request.form.get("csrf_token", "")
            or request.headers.get("X-CSRFToken", "")
        )
        if not expected or not secrets.compare_digest(expected, supplied):
            abort(403)


create_tables()


def get_db_connection():

    conn = sqlite3.connect(DATABASE_NAME, timeout=30)

    conn.execute("PRAGMA foreign_keys = ON")

    conn.row_factory = sqlite3.Row

    return conn


@app.route("/")
def home():

    return redirect(url_for("login"))



@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username_or_email = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get("password", "")

        if not username_or_email or not password:
            flash(
                "Please enter username and password.",
                "danger"
            )
            return redirect(url_for("login"))

        conn = get_db_connection()

        user = conn.execute("""
            SELECT
                users.id,
                users.username,
                users.password_hash,
                users.role,
                examiners.status AS examiner_status
            FROM users
            LEFT JOIN examiners
            ON users.id = examiners.user_id
            WHERE users.username = ?
            OR users.email = ?
        """, (
            username_or_email,
            username_or_email
        )).fetchone()

        conn.close()

        if user and check_password_hash(
            user["password_hash"], password
        ):

            if (
                user["role"] == "examiner"
                and user["examiner_status"] != "approved"
            ):
                flash(
                    "Your Examiner account is pending Admin approval.",
                    "warning"
                )
                return redirect(url_for("login"))

            session.clear()

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]



            if user["role"] == "admin":
                return redirect(url_for("dashboard"))

            elif user["role"] == "examiner":
                return redirect(url_for("examiner_dashboard"))

            elif user["role"] == "student":
                return redirect(url_for("student_dashboard"))

            else:
                session.clear()
                flash("Invalid user role.", "danger")
                return redirect(url_for("login"))

        else:
            flash(
                "Invalid username/email or password.",
                "danger"
            )
            return redirect(url_for("login"))

    return render_template("login.html")








@app.route("/examiner/register", methods=["GET", "POST"])
def examiner_register():

    if request.method == "POST":

        examiner_id = request.form.get("examiner_id", "").strip()
        name = request.form.get("name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        phone = request.form.get("phone", "").strip()
        department = request.form.get("department", "").strip()

        if not all([examiner_id, name, username, email, password]):
            flash("Please fill all required fields.", "danger")
            return redirect(url_for("examiner_register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")
            return redirect(url_for("examiner_register"))

        password_hash = generate_password_hash(password)

        conn = get_db_connection()

        try:
            cursor = conn.execute("""
                INSERT INTO users (
                    username, email, password_hash, role
                )
                VALUES (?, ?, ?, ?)
            """, (
                username,
                email,
                password_hash,
                "examiner"
            ))

            user_id = cursor.lastrowid

            conn.execute("""
                INSERT INTO examiners (
                    user_id,
                    examiner_id,
                    name,
                    phone,
                    department,
                    status
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                user_id,
                examiner_id,
                name,
                phone,
                department,
                "pending"
            ))

            conn.commit()

            flash(
                "Examiner registration successful! Wait for Admin approval.",
                "success"
            )

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            conn.rollback()
            flash(
                "Username, email or Examiner ID already exists.",
                "danger"
            )

        finally:
            conn.close()

        return redirect(url_for("examiner_register"))

    return render_template("examiner_register.html")


@app.route("/student/register", methods=["GET", "POST"])
def student_register():

    if request.method == "POST":

        student_id = request.form.get("student_id", "").strip()
        name = request.form.get("name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        phone = request.form.get("phone", "").strip()
        department = request.form.get("department", "").strip()

        if not all([student_id, name, username, email, password]):
            flash("Please fill all required fields.", "danger")
            return redirect(url_for("student_register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")
            return redirect(url_for("student_register"))

        password_hash = generate_password_hash(password)

        conn = get_db_connection()

        try:
            cursor = conn.execute("""
                INSERT INTO users (
                    username, email, password_hash, role
                )
                VALUES (?, ?, ?, ?)
            """, (
                username,
                email,
                password_hash,
                "student"
            ))

            user_id = cursor.lastrowid

            conn.execute("""
                INSERT INTO students (
                    user_id,
                    student_id,
                    name,
                    phone,
                    department
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                user_id,
                student_id,
                name,
                phone,
                department
            ))

            conn.commit()

            flash(
                "Student registration successful! Please login.",
                "success"
            )

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            conn.rollback()
            flash(
                "Username, email or Student ID already exists.",
                "danger"
            )

        finally:
            conn.close()

        return redirect(url_for("student_register"))

    return render_template("student_register.html")







@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:

        flash("Please login first.", "warning")

        return redirect(url_for("login"))

    if session.get("role") != "admin":

        flash("You are not authorized to access this page.", "danger")

        return redirect(url_for("login"))

    conn = get_db_connection()

    total_courses = conn.execute(
        "SELECT COUNT(*) AS total FROM courses"
    ).fetchone()["total"]

    total_examinations = conn.execute(
        "SELECT COUNT(*) AS total FROM examinations"
    ).fetchone()["total"]

    total_examiners = conn.execute(
        "SELECT COUNT(*) AS total FROM examiners"
    ).fetchone()["total"]

    total_students = conn.execute(
        "SELECT COUNT(*) AS total FROM students"
    ).fetchone()["total"]

    total_slots = conn.execute(
        "SELECT COUNT(*) AS total FROM slots"
    ).fetchone()["total"]

    total_bookings = conn.execute(
        "SELECT COUNT(*) AS total FROM bookings"
    ).fetchone()["total"]

    conn.close()

    return render_template(
        "dashboard.html",
        total_courses=total_courses,
        total_examinations=total_examinations,
        total_examiners=total_examiners,
        total_students=total_students,
        total_slots=total_slots,
        total_bookings=total_bookings
    )


@app.route("/examiner/dashboard")
def examiner_dashboard():

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "examiner":
        flash("Access denied. Examiners only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    examiner = conn.execute("""
        SELECT *
        FROM examiners
        WHERE user_id = ?
        AND status = 'approved'
    """, (session["user_id"],)).fetchone()

    if examiner is None:
        conn.close()
        session.clear()
        flash(
            "Your Examiner account is not approved yet.",
            "warning"
        )
        return redirect(url_for("login"))

    assigned = conn.execute("""
        SELECT examinations.examination_name, examinations.examination_type,
               examinations.status, courses.course_code
        FROM examiner_assignments
        JOIN examinations ON examiner_assignments.examination_id = examinations.id
        JOIN courses ON examinations.course_id = courses.id
        WHERE examiner_assignments.examiner_id = ?
        ORDER BY examinations.id DESC
    """, (examiner["id"],)).fetchall()

    slot_count = conn.execute(
        "SELECT COUNT(*) FROM slots WHERE examiner_id = ?",
        (examiner["id"],)
    ).fetchone()[0]

    counts = conn.execute("""
        SELECT
            COUNT(*) AS booked,
            COALESCE(SUM(bookings.status = 'Booked'), 0) AS pending
        FROM bookings
        JOIN slots ON bookings.slot_id = slots.id
        WHERE slots.examiner_id = ?
          AND bookings.status != 'Cancelled'
    """, (examiner["id"],)).fetchone()

    conn.close()

    return render_template(
        "examiner_dashboard.html",
        examiner=examiner,
        assigned=assigned,
        slot_count=slot_count,
        booked_count=counts["booked"],
        pending_count=counts["pending"]
    )





@app.route("/student/dashboard")
def student_dashboard():

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "student":
        flash("Access denied. Students only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    student = conn.execute("""
        SELECT *
        FROM students
        WHERE user_id = ?
    """, (session["user_id"],)).fetchone()

    if student is None:
        conn.close()
        session.clear()
        flash("Student profile not found.", "danger")
        return redirect(url_for("login"))

    today = datetime.now().date().isoformat()

    open_slots = conn.execute("""
        SELECT examinations.examination_name, slots.exam_date,
               slots.start_time, slots.end_time, slots.available_seats
        FROM slots
        JOIN examinations ON slots.examination_id = examinations.id
        JOIN examiners ON slots.examiner_id = examiners.id
        WHERE examinations.status = 'Booking Open'
          AND examinations.booking_start <= ?
          AND examinations.booking_end >= ?
          AND slots.status = 'Available'
          AND slots.available_seats > 0
          AND slots.exam_date >= ?
          AND examiners.status = 'approved'
        ORDER BY slots.exam_date, slots.start_time
    """, (today, today, today)).fetchall()

    upcoming = conn.execute("""
        SELECT examinations.examination_name, slots.exam_date,
               slots.start_time, slots.end_time
        FROM bookings
        JOIN examinations ON bookings.examination_id = examinations.id
        JOIN slots ON bookings.slot_id = slots.id
        WHERE bookings.student_id = ?
          AND bookings.status = 'Booked'
          AND slots.exam_date >= ?
        ORDER BY slots.exam_date, slots.start_time
    """, (student["id"], today)).fetchall()

    booked_count = conn.execute(
        "SELECT COUNT(*) FROM bookings WHERE student_id = ? AND status = 'Booked'",
        (student["id"],)
    ).fetchone()[0]

    results = conn.execute("""
        SELECT examinations.examination_name, evaluations.total_marks,
               examinations.max_marks
        FROM evaluations
        JOIN bookings ON evaluations.booking_id = bookings.id
        JOIN examinations ON bookings.examination_id = examinations.id
        WHERE bookings.student_id = ?
          AND evaluations.published = 1
        ORDER BY evaluations.id DESC
    """, (student["id"],)).fetchall()

    conn.close()

    return render_template(
        "student_dashboard.html",
        student=student,
        open_slots=open_slots,
        available_exam_count=len({row["examination_name"] for row in open_slots}),
        upcoming=upcoming,
        booked_count=booked_count,
        results=results
    )


@app.route("/student/examinations")
def student_examinations():

    if "user_id" not in session or session.get("role") != "student":
        flash("Access denied. Students only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    student = conn.execute("""
        SELECT id
        FROM students
        WHERE user_id = ?
    """, (session["user_id"],)).fetchone()

    if student is None:
        conn.close()
        flash("Student profile not found.", "danger")
        return redirect(url_for("login"))

    today = datetime.now().date().isoformat()
    search_query = request.args.get("q", "").strip()
    exam_type = request.args.get("type", "").strip()
    exam_date = request.args.get("date", "").strip()

    available_slots = conn.execute("""
        SELECT
            examinations.id AS examination_id,
            examinations.examination_name,
            examinations.examination_type,
            examinations.duration_mins,
            examinations.max_marks,
            courses.course_code,
            slots.id AS slot_id,
            slots.exam_date,
            slots.start_time,
            slots.end_time,
            slots.available_seats,
            examiners.name AS examiner_name
        FROM examinations
        JOIN courses
            ON examinations.course_id = courses.id
        JOIN slots
            ON examinations.id = slots.examination_id
        JOIN examiners
            ON slots.examiner_id = examiners.id
        WHERE examinations.status = 'Booking Open'
  AND examinations.booking_start <= ?
  AND examinations.booking_end >= ?
  AND slots.status = 'Available'
  AND slots.available_seats > 0
  AND slots.exam_date >= ?
  AND examiners.status = 'approved'
  AND (? = '' OR examinations.examination_type = ?)
  AND (? = '' OR slots.exam_date = ?)
  AND (
      examinations.examination_name LIKE ?
      OR courses.course_code LIKE ?
  )   
        ORDER BY slots.exam_date, slots.start_time
    """, (
    today,
    today,
    today,
    exam_type,
    exam_type,
    exam_date,
    exam_date,
    f"%{search_query}%",
    f"%{search_query}%"
)).fetchall()

    conn.close()

    return render_template(
        "student_examinations.html",
        available_slots=available_slots
    )

@app.route("/student/book/<int:slot_id>", methods=["POST"])
def book_slot(slot_id):

    if "user_id" not in session or session.get("role") != "student":
        flash("Access denied. Students only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        student = conn.execute("""
            SELECT id
            FROM students
            WHERE user_id = ?
        """, (session["user_id"],)).fetchone()

        if student is None:
            conn.rollback()
            flash("Student profile not found.", "danger")
            return redirect(url_for("login"))

        today = datetime.now().date().isoformat()

        slot = conn.execute("""
            SELECT
                slots.id,
                slots.examination_id,
                slots.available_seats,
                slots.status AS slot_status,
                slots.exam_date,
                examiners.status AS examiner_status,
                examinations.status AS exam_status,
                examinations.booking_start,
                examinations.booking_end
            FROM slots
            JOIN examinations
                ON slots.examination_id = examinations.id
            JOIN examiners
                ON slots.examiner_id = examiners.id
            WHERE slots.id = ?
        """, (slot_id,)).fetchone()

        if slot is None:
            conn.rollback()
            flash("Slot not found.", "danger")
            return redirect(url_for("student_examinations"))

        if slot["exam_status"] != "Booking Open":
            conn.rollback()
            flash("Booking is not open for this examination.", "warning")
            return redirect(url_for("student_examinations"))

        if not slot["booking_start"] <= today <= slot["booking_end"]:
            conn.rollback()
            flash("Booking period has ended or not started.", "warning")
            return redirect(url_for("student_examinations"))

        if slot["slot_status"] != "Available" or slot["available_seats"] <= 0:
            conn.rollback()
            flash("This slot is full or unavailable.", "warning")
            return redirect(url_for("student_examinations"))

        if slot["exam_date"] < today or slot["examiner_status"] != "approved":
            conn.rollback()
            flash("This slot is no longer available.", "warning")
            return redirect(url_for("student_examinations"))

        existing_booking = conn.execute("""
            SELECT id
            FROM bookings
            WHERE student_id = ?
              AND examination_id = ?
              AND status IN ('Booked', 'Completed')
        """, (student["id"], slot["examination_id"])).fetchone()

        if existing_booking:
            conn.rollback()
            flash("You already have a booking for this examination.", "warning")
            return redirect(url_for("student_examinations"))

        result = conn.execute("""
            UPDATE slots
            SET available_seats = available_seats - 1,
                status = CASE
                    WHEN available_seats - 1 = 0 THEN 'Full'
                    ELSE 'Available'
                END
            WHERE id = ?
              AND status = 'Available'
              AND available_seats > 0
        """, (slot_id,))

        if result.rowcount != 1:
            conn.rollback()
            flash("This slot is no longer available.", "warning")
            return redirect(url_for("student_examinations"))

        conn.execute("""
            INSERT INTO bookings (
                student_id,
                examination_id,
                slot_id,
                status
            )
            VALUES (?, ?, ?, 'Booked')
        """, (
            student["id"],
            slot["examination_id"],
            slot_id
        ))

        conn.commit()
        flash("Examination slot booked successfully!", "success")

    except sqlite3.IntegrityError:
        conn.rollback()
        flash("You already have a booking for this examination.", "warning")

    finally:
        conn.close()

    return redirect(url_for("student_examinations"))



@app.route("/courses")
def courses():

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    course_list = conn.execute("""
        SELECT *
        FROM courses
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "courses.html",
        courses=course_list
    )


@app.route("/courses/add", methods=["POST"])
def add_course():

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    course_code = request.form.get(
        "course_code", ""
    ).strip().upper()

    course_name = request.form.get(
        "course_name", ""
    ).strip()

    description = request.form.get(
        "description", ""
    ).strip()

    status = request.form.get(
        "status", "active"
    ).strip()

    if not course_code or not course_name:
        flash("Course Code and Name are required.", "danger")
        return redirect(url_for("courses"))

    if status not in ("active", "inactive"):
        flash("Invalid course status.", "danger")
        return redirect(url_for("courses"))

    conn = get_db_connection()

    try:

        conn.execute("""
            INSERT INTO courses
            (course_code, course_name, description, status)
            VALUES (?, ?, ?, ?)
        """, (
            course_code,
            course_name,
            description,
            status
        ))

        conn.commit()

        flash("Course added successfully!", "success")

    except sqlite3.IntegrityError:

        conn.rollback()

        flash("This Course Code already exists!", "danger")

    finally:

        conn.close()

    return redirect(url_for("courses"))


@app.route("/courses/edit/<int:course_id>", methods=["GET", "POST"])
def edit_course(course_id):

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    course = conn.execute(
        "SELECT * FROM courses WHERE id = ?",
        (course_id,)
    ).fetchone()

    if course is None:
        conn.close()
        flash("Course not found.", "danger")
        return redirect(url_for("courses"))

    if request.method == "POST":

        course_code = request.form.get(
            "course_code", ""
        ).strip().upper()

        course_name = request.form.get(
            "course_name", ""
        ).strip()

        description = request.form.get(
            "description", ""
        ).strip()

        status = request.form.get(
            "status", "active"
        ).strip()

        if not course_code or not course_name:
            conn.close()
            flash("Course Code and Name are required.", "danger")
            return redirect(url_for("edit_course", course_id=course_id))

        if status not in ("active", "inactive"):
            conn.close()
            flash("Invalid course status.", "danger")
            return redirect(url_for("edit_course", course_id=course_id))

        try:

            conn.execute("""
                UPDATE courses
                SET course_code = ?,
                    course_name = ?,
                    description = ?,
                    status = ?
                WHERE id = ?
            """, (
                course_code,
                course_name,
                description,
                status,
                course_id
            ))

            conn.commit()

            flash("Course updated successfully!", "success")

        except sqlite3.IntegrityError:

            conn.rollback()

            flash("This Course Code already exists!", "danger")

        finally:
            conn.close()

        return redirect(url_for("courses"))

    conn.close()

    return render_template(
        "edit_course.html",
        course=course
    )


@app.route("/courses/delete/<int:course_id>", methods=["POST"])
def delete_course(course_id):

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    try:

        result = conn.execute(
            "DELETE FROM courses WHERE id = ?",
            (course_id,)
        )

        if result.rowcount == 0:
            conn.rollback()
            flash("Course not found.", "warning")

        else:
            conn.commit()
            flash("Course deleted successfully!", "success")

    except sqlite3.IntegrityError:

        conn.rollback()

        flash(
            "Cannot delete this course because an examination is linked to it. Deactivate it instead.",
            "warning"
        )

    finally:
        conn.close()

    return redirect(url_for("courses"))


@app.route("/examinations")
def examinations():

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    courses = conn.execute("""
        SELECT id, course_code, course_name
        FROM courses
        WHERE status = 'active'
        ORDER BY course_code
    """).fetchall()

    examination_list = conn.execute("""
        SELECT
            examinations.*,
            courses.course_code,
            courses.course_name
        FROM examinations
        JOIN courses
        ON examinations.course_id = courses.id
        ORDER BY examinations.id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "examinations.html",
        courses=courses,
        examinations=examination_list
    )


@app.route("/examinations/add", methods=["POST"])
def add_examination():

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    course_id_text = request.form.get(
        "course_id", ""
    ).strip()

    examination_name = request.form.get(
        "examination_name", ""
    ).strip()

    examination_type = request.form.get(
        "examination_type", ""
    ).strip()

    duration_text = request.form.get(
        "duration_mins", ""
    ).strip()

    max_marks_text = request.form.get(
        "max_marks", ""
    ).strip()

    slot_creation_start = request.form.get(
        "slot_creation_start", ""
    ).strip()

    slot_creation_end = request.form.get(
        "slot_creation_end", ""
    ).strip()

    booking_start = request.form.get(
        "booking_start", ""
    ).strip()

    booking_end = request.form.get(
        "booking_end", ""
    ).strip()

    status = request.form.get(
        "status", "Draft"
    ).strip()

    if not all([
        course_id_text,
        examination_name,
        examination_type,
        duration_text,
        max_marks_text,
        slot_creation_start,
        slot_creation_end,
        booking_start,
        booking_end
    ]):
        flash("Please fill all required fields.", "danger")
        return redirect(url_for("examinations"))

    try:
        course_id = int(course_id_text)
        duration_mins = int(duration_text)
        max_marks = int(max_marks_text)

    except ValueError:
        flash("Please enter valid numbers.", "danger")
        return redirect(url_for("examinations"))

    allowed_types = (
        "Viva",
        "Practical",
        "Project Demo",
        "Assessment"
    )

    if examination_type not in allowed_types:
        flash("Invalid examination type.", "danger")
        return redirect(url_for("examinations"))

    allowed_statuses = (
        "Draft",
        "Slot Creation",
        "Booking Open",
        "Closed",
        "Completed"
    )

    if status not in allowed_statuses:
        flash("Invalid examination status.", "danger")
        return redirect(url_for("examinations"))

    if duration_mins <= 0 or max_marks <= 0:
        flash("Duration and marks must be greater than zero.", "danger")
        return redirect(url_for("examinations"))

    try:
        slot_start_date = datetime.strptime(
            slot_creation_start, "%Y-%m-%d"
        ).date()

        slot_end_date = datetime.strptime(
            slot_creation_end, "%Y-%m-%d"
        ).date()

        booking_start_date = datetime.strptime(
            booking_start, "%Y-%m-%d"
        ).date()

        booking_end_date = datetime.strptime(
            booking_end, "%Y-%m-%d"
        ).date()

    except ValueError:
        flash("Please enter valid dates.", "danger")
        return redirect(url_for("examinations"))

    if slot_start_date > slot_end_date:
        flash("Slot creation start date must be before or equal to end date.", "danger")
        return redirect(url_for("examinations"))

    if booking_start_date > booking_end_date:
        flash("Booking start date must be before or equal to end date.", "danger")
        return redirect(url_for("examinations"))

    conn = get_db_connection()

    try:

        course = conn.execute("""
            SELECT id
            FROM courses
            WHERE id = ? AND status = 'active'
        """, (course_id,)).fetchone()

        if course is None:

            flash("Please select a valid active course.", "danger")

            return redirect(url_for("examinations"))

        conn.execute("""
            INSERT INTO examinations (
                course_id,
                examination_name,
                examination_type,
                duration_mins,
                max_marks,
                slot_creation_start,
                slot_creation_end,
                booking_start,
                booking_end,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            course_id,
            examination_name,
            examination_type,
            duration_mins,
            max_marks,
            slot_creation_start,
            slot_creation_end,
            booking_start,
            booking_end,
            status
        ))

        conn.commit()

        flash("Examination created successfully!", "success")

    except sqlite3.IntegrityError:

        conn.rollback()

        flash("Unable to create examination. Please check the details.", "danger")

    finally:

        conn.close()

    return redirect(url_for("examinations"))


@app.route("/examinations/edit/<int:exam_id>", methods=["GET", "POST"])
def edit_examination(exam_id):

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    exam = conn.execute(
        "SELECT * FROM examinations WHERE id = ?",
        (exam_id,)
    ).fetchone()

    if exam is None:
        conn.close()
        flash("Examination not found.", "danger")
        return redirect(url_for("examinations"))

    if request.method == "GET":

        courses = conn.execute("""
            SELECT id, course_code, course_name
            FROM courses
            WHERE status = 'active' OR id = ?
            ORDER BY course_code
        """, (exam["course_id"],)).fetchall()

        conn.close()

        return render_template(
            "edit_examination.html",
            exam=exam,
            courses=courses
        )

    course_id_text = request.form.get("course_id", "").strip()
    examination_name = request.form.get("examination_name", "").strip()
    examination_type = request.form.get("examination_type", "").strip()
    duration_text = request.form.get("duration_mins", "").strip()
    max_marks_text = request.form.get("max_marks", "").strip()

    slot_creation_start = request.form.get("slot_creation_start", "").strip()
    slot_creation_end = request.form.get("slot_creation_end", "").strip()
    booking_start = request.form.get("booking_start", "").strip()
    booking_end = request.form.get("booking_end", "").strip()

    status = request.form.get("status", "").strip()

    if not all([
        course_id_text,
        examination_name,
        examination_type,
        duration_text,
        max_marks_text,
        slot_creation_start,
        slot_creation_end,
        booking_start,
        booking_end
    ]):
        conn.close()
        flash("Please fill all required fields.", "danger")
        return redirect(url_for("edit_examination", exam_id=exam_id))

    try:
        course_id = int(course_id_text)
        duration_mins = int(duration_text)
        max_marks = int(max_marks_text)

    except ValueError:
        conn.close()
        flash("Invalid numeric values.", "danger")
        return redirect(url_for("edit_examination", exam_id=exam_id))

    allowed_types = (
        "Viva", "Practical", "Project Demo", "Assessment"
    )

    if examination_type not in allowed_types:
        conn.close()
        flash("Invalid examination type.", "danger")
        return redirect(url_for("edit_examination", exam_id=exam_id))

    allowed_statuses = (
        "Draft", "Slot Creation", "Booking Open", "Closed", "Completed"
    )

    if status not in allowed_statuses:
        conn.close()
        flash("Invalid examination status.", "danger")
        return redirect(url_for("edit_examination", exam_id=exam_id))

    if duration_mins <= 0 or max_marks <= 0:
        conn.close()
        flash("Duration and marks must be greater than zero.", "danger")
        return redirect(url_for("edit_examination", exam_id=exam_id))

    try:
        slot_start = datetime.strptime(
            slot_creation_start, "%Y-%m-%d"
        ).date()

        slot_end = datetime.strptime(
            slot_creation_end, "%Y-%m-%d"
        ).date()

        booking_start_date = datetime.strptime(
            booking_start, "%Y-%m-%d"
        ).date()

        booking_end_date = datetime.strptime(
            booking_end, "%Y-%m-%d"
        ).date()

    except ValueError:
        conn.close()
        flash("Invalid date format.", "danger")
        return redirect(url_for("edit_examination", exam_id=exam_id))

    if slot_start > slot_end or booking_start_date > booking_end_date:
        conn.close()
        flash("Invalid examination timeline.", "danger")
        return redirect(url_for("edit_examination", exam_id=exam_id))

    course = conn.execute("""
        SELECT id, status
        FROM courses
        WHERE id = ?
    """, (course_id,)).fetchone()

    if (
        course is None
        or (
            course["status"] != "active"
            and course_id != exam["course_id"]
        )
    ):
        conn.close()
        flash("Please select a valid active course.", "danger")
        return redirect(url_for("edit_examination", exam_id=exam_id))

    try:

        conn.execute("""
            UPDATE examinations
            SET course_id = ?,
                examination_name = ?,
                examination_type = ?,
                duration_mins = ?,
                max_marks = ?,
                slot_creation_start = ?,
                slot_creation_end = ?,
                booking_start = ?,
                booking_end = ?,
                status = ?
            WHERE id = ?
        """, (
            course_id,
            examination_name,
            examination_type,
            duration_mins,
            max_marks,
            slot_creation_start,
            slot_creation_end,
            booking_start,
            booking_end,
            status,
            exam_id
        ))

        conn.commit()

        flash("Examination updated successfully!", "success")

    except sqlite3.IntegrityError:

        conn.rollback()

        flash("Unable to update examination.", "danger")

    finally:
        conn.close()

    return redirect(url_for("examinations"))


@app.route("/examinations/delete/<int:exam_id>", methods=["POST"])
def delete_examination(exam_id):

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    try:

        result = conn.execute(
            "DELETE FROM examinations WHERE id = ?",
            (exam_id,)
        )

        if result.rowcount == 0:

            conn.rollback()
            flash("Examination not found.", "warning")

        else:

            conn.commit()
            flash("Examination deleted successfully!", "success")

    except sqlite3.IntegrityError:

        conn.rollback()

        flash(
            "Cannot delete this examination because related records exist. Close it instead.",
            "warning"
        )

    finally:
        conn.close()

    return redirect(url_for("examinations"))


@app.route("/rubrics")
def rubrics():

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    examinations = conn.execute("""
        SELECT id, examination_name
        FROM examinations
        ORDER BY id DESC
    """).fetchall()

    rubric_list = conn.execute("""
        SELECT
            rubrics.*,
            examinations.examination_name
        FROM rubrics
        JOIN examinations
        ON rubrics.examination_id = examinations.id
        ORDER BY rubrics.id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "rubrics.html",
        examinations=examinations,
        rubrics=rubric_list
    )


@app.route("/rubrics/add", methods=["POST"])
def add_rubric():

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    examination_id_text = request.form.get(
        "examination_id", ""
    ).strip()

    criterion_name = request.form.get(
        "criterion_name", ""
    ).strip()

    max_marks_text = request.form.get(
        "max_marks", ""
    ).strip()

    weightage_text = request.form.get(
        "weightage", ""
    ).strip()

    description = request.form.get(
        "description", ""
    ).strip()

    if not all([
        examination_id_text,
        criterion_name,
        max_marks_text,
        weightage_text
    ]):
        flash("Please fill all required fields.", "danger")
        return redirect(url_for("rubrics"))

    try:

        examination_id = int(examination_id_text)

        max_marks = int(max_marks_text)

        weightage = float(weightage_text)

    except ValueError:

        flash("Please enter valid numeric values.", "danger")
        return redirect(url_for("rubrics"))

    if max_marks <= 0:

        flash("Maximum marks must be greater than zero.", "danger")
        return redirect(url_for("rubrics"))

    if weightage < 0 or weightage > 100:

        flash("Weightage must be between 0 and 100.", "danger")
        return redirect(url_for("rubrics"))

    conn = get_db_connection()

    try:

        exam = conn.execute("""
            SELECT id, max_marks
            FROM examinations
            WHERE id = ?
        """, (examination_id,)).fetchone()

        if exam is None:

            flash("Please select a valid examination.", "danger")
            return redirect(url_for("rubrics"))

        existing_max_marks = conn.execute("""
            SELECT COALESCE(SUM(max_marks), 0)
            FROM rubrics
            WHERE examination_id = ?
        """, (examination_id,)).fetchone()[0]
        if existing_max_marks + max_marks > exam["max_marks"]:
            flash("Rubric maximum marks cannot exceed the examination maximum.", "danger")
            return redirect(url_for("rubrics"))

        conn.execute("""
            INSERT INTO rubrics (
                examination_id,
                criterion_name,
                max_marks,
                weightage,
                description
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            examination_id,
            criterion_name,
            max_marks,
            weightage,
            description
        ))

        conn.commit()

        flash("Rubric added successfully!", "success")

    except sqlite3.IntegrityError:

        conn.rollback()

        flash("Unable to add rubric. Please check the details.", "danger")

    finally:

        conn.close()

    return redirect(url_for("rubrics"))


@app.route("/rubrics/edit/<int:rubric_id>", methods=["GET", "POST"])
def edit_rubric(rubric_id):

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    rubric = conn.execute(
        "SELECT * FROM rubrics WHERE id = ?",
        (rubric_id,)
    ).fetchone()

    if rubric is None:
        conn.close()
        flash("Rubric not found.", "danger")
        return redirect(url_for("rubrics"))

    if request.method == "GET":

        examinations = conn.execute("""
            SELECT id, examination_name
            FROM examinations
            ORDER BY id DESC
        """).fetchall()

        conn.close()

        return render_template(
            "edit_rubric.html",
            rubric=rubric,
            examinations=examinations
        )

    examination_id_text = request.form.get(
        "examination_id", ""
    ).strip()

    criterion_name = request.form.get(
        "criterion_name", ""
    ).strip()

    max_marks_text = request.form.get(
        "max_marks", ""
    ).strip()

    weightage_text = request.form.get(
        "weightage", ""
    ).strip()

    description = request.form.get(
        "description", ""
    ).strip()

    if not all([
        examination_id_text,
        criterion_name,
        max_marks_text,
        weightage_text
    ]):
        conn.close()
        flash("Please fill all required fields.", "danger")
        return redirect(url_for("edit_rubric", rubric_id=rubric_id))

    try:
        examination_id = int(examination_id_text)
        max_marks = int(max_marks_text)
        weightage = float(weightage_text)

    except ValueError:
        conn.close()
        flash("Please enter valid numeric values.", "danger")
        return redirect(url_for("edit_rubric", rubric_id=rubric_id))

    if max_marks <= 0:
        conn.close()
        flash("Maximum marks must be greater than zero.", "danger")
        return redirect(url_for("edit_rubric", rubric_id=rubric_id))

    if weightage < 0 or weightage > 100:
        conn.close()
        flash("Weightage must be between 0 and 100.", "danger")
        return redirect(url_for("edit_rubric", rubric_id=rubric_id))

    exam = conn.execute(
        "SELECT id, max_marks FROM examinations WHERE id = ?",
        (examination_id,)
    ).fetchone()

    if exam is None:
        conn.close()
        flash("Please select a valid examination.", "danger")
        return redirect(url_for("edit_rubric", rubric_id=rubric_id))

    other_rubric_marks = conn.execute("""
        SELECT COALESCE(SUM(max_marks), 0)
        FROM rubrics
        WHERE examination_id = ? AND id != ?
    """, (examination_id, rubric_id)).fetchone()[0]
    if other_rubric_marks + max_marks > exam["max_marks"]:
        conn.close()
        flash("Rubric maximum marks cannot exceed the examination maximum.", "danger")
        return redirect(url_for("edit_rubric", rubric_id=rubric_id))

    existing_items = conn.execute("""
        SELECT COUNT(*)
        FROM evaluation_items
        WHERE rubric_id = ?
    """, (rubric_id,)).fetchone()[0]

    if (
        existing_items > 0
        and examination_id != rubric["examination_id"]
    ):
        conn.close()
        flash(
            "An evaluated rubric cannot be moved to another examination.",
            "warning"
        )
        return redirect(url_for("edit_rubric", rubric_id=rubric_id))

    try:
        conn.execute("""
            UPDATE rubrics
            SET examination_id = ?,
                criterion_name = ?,
                max_marks = ?,
                weightage = ?,
                description = ?
            WHERE id = ?
        """, (
            examination_id,
            criterion_name,
            max_marks,
            weightage,
            description,
            rubric_id
        ))

        conn.commit()
        flash("Rubric updated successfully!", "success")

    except sqlite3.IntegrityError:
        conn.rollback()
        flash("Unable to update rubric.", "danger")

    finally:
        conn.close()

    return redirect(url_for("rubrics"))


@app.route("/rubrics/delete/<int:rubric_id>", methods=["POST"])
def delete_rubric(rubric_id):

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    try:
        result = conn.execute(
            "DELETE FROM rubrics WHERE id = ?",
            (rubric_id,)
        )

        if result.rowcount == 0:
            conn.rollback()
            flash("Rubric not found.", "warning")

        else:
            conn.commit()
            flash("Rubric deleted successfully!", "success")

    except sqlite3.IntegrityError:
        conn.rollback()
        flash(
            "Cannot delete this rubric because evaluation records are linked to it.",
            "warning"
        )

    finally:
        conn.close()

    return redirect(url_for("rubrics"))

@app.route("/admin/examiners")
def examiner_management():

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    examiner_list = conn.execute("""
        SELECT
            examiners.id,
            examiners.examiner_id,
            examiners.name,
            examiners.phone,
            examiners.department,
            examiners.status,
            users.username,
            users.email
        FROM examiners
        JOIN users
        ON examiners.user_id = users.id
        ORDER BY examiners.id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "examiner_management.html",
        examiners=examiner_list
    )



@app.route("/admin/examiner/approve/<int:examiner_id>", methods=["POST"])
def approve_examiner(examiner_id):

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))


    conn = get_db_connection()

    conn.execute("""
        UPDATE examiners
        SET status = 'approved'
        WHERE id = ?
    """, (examiner_id,))

    conn.commit()
    conn.close()

    flash("Examiner approved successfully.", "success")
    return redirect(url_for("examiner_management"))


@app.route("/admin/examiner/deactivate/<int:examiner_id>", methods=["POST"])
def deactivate_examiner(examiner_id):

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))


    conn = get_db_connection()

    conn.execute("""
        UPDATE examiners
        SET status = 'inactive'
        WHERE id = ?
    """, (examiner_id,))

    conn.commit()
    conn.close()

    flash("Examiner deactivated successfully.", "success")
    return redirect(url_for("examiner_management"))


@app.route("/admin/assignments")
def examiner_assignments():

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    examinations = conn.execute("""
        SELECT id, examination_name
        FROM examinations
        ORDER BY id DESC
    """).fetchall()

    examiners = conn.execute("""
        SELECT id, examiner_id, name
        FROM examiners
        WHERE status = 'approved'
        ORDER BY name
    """).fetchall()

    assignments = conn.execute("""
        SELECT
            examiner_assignments.id,
            examinations.examination_name,
            examiners.examiner_id AS examiner_code,
            examiners.name AS examiner_name,
            examiner_assignments.assigned_at
        FROM examiner_assignments
        JOIN examinations
            ON examiner_assignments.examination_id = examinations.id
        JOIN examiners
            ON examiner_assignments.examiner_id = examiners.id
        ORDER BY examiner_assignments.id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "examiner_assignments.html",
        examinations=examinations,
        examiners=examiners,
        assignments=assignments
    )


@app.route("/admin/assign-examiner", methods=["POST"])
def assign_examiner():

    if "user_id" not in session:
        flash("Please login first.", "warning")
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    examination_id = request.form.get("examination_id", "").strip()
    examiner_id = request.form.get("examiner_id", "").strip()

    if not examination_id or not examiner_id:
        flash("Please select an examination and examiner.", "danger")
        return redirect(url_for("examiner_assignments"))

    try:
        examination_id = int(examination_id)
        examiner_id = int(examiner_id)
    except ValueError:
        flash("Invalid selection.", "danger")
        return redirect(url_for("examiner_assignments"))

    conn = get_db_connection()

    examiner = conn.execute("""
        SELECT id
        FROM examiners
        WHERE id = ? AND status = 'approved'
    """, (examiner_id,)).fetchone()

    examination = conn.execute("""
        SELECT id
        FROM examinations
        WHERE id = ?
    """, (examination_id,)).fetchone()

    if examiner is None or examination is None:
        conn.close()
        flash("Invalid examination or unapproved examiner.", "danger")
        return redirect(url_for("examiner_assignments"))

    try:
        conn.execute("""
            INSERT INTO examiner_assignments
            (examination_id, examiner_id)
            VALUES (?, ?)
        """, (examination_id, examiner_id))

        conn.commit()
        flash("Examiner assigned successfully.", "success")

    except sqlite3.IntegrityError:
        conn.rollback()
        flash("This examiner is already assigned to this examination.", "warning")

    finally:
        conn.close()

    return redirect(url_for("examiner_assignments"))
@app.route("/admin/timeline", methods=["GET", "POST"])
def admin_timeline():
    if "user_id" not in session or session.get("role") != "admin":
        flash("Access denied. Admins only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    if request.method == "POST":
        exam_id = request.form.get("examination_id")
        slot_start = request.form.get("slot_creation_start")
        slot_end = request.form.get("slot_creation_end")
        booking_start = request.form.get("booking_start")
        booking_end = request.form.get("booking_end")
        status = request.form.get("status")

        allowed_statuses = [
            "Draft", "Slot Creation", "Booking Open",
            "Closed", "Completed"
        ]

        if status not in allowed_statuses:
            flash("Invalid examination status.", "danger")
        elif not all([exam_id, slot_start, slot_end, booking_start, booking_end]):
            flash("Please fill all timeline fields.", "danger")
        else:
            try:
                exam_id = int(exam_id)
                slot_start_date = datetime.strptime(slot_start, "%Y-%m-%d").date()
                slot_end_date = datetime.strptime(slot_end, "%Y-%m-%d").date()
                booking_start_date = datetime.strptime(booking_start, "%Y-%m-%d").date()
                booking_end_date = datetime.strptime(booking_end, "%Y-%m-%d").date()
            except (TypeError, ValueError):
                flash("Choose a valid examination and enter valid dates.", "danger")
            else:
                if slot_start_date > slot_end_date or booking_start_date > booking_end_date:
                    flash("Each end date must be on or after its start date.", "danger")
                else:
                    result = conn.execute("""
                        UPDATE examinations
                        SET slot_creation_start = ?,
                            slot_creation_end = ?,
                            booking_start = ?,
                            booking_end = ?,
                            status = ?
                        WHERE id = ?
                    """, (
                        slot_start, slot_end,
                        booking_start, booking_end,
                        status, exam_id
                    ))
                    if result.rowcount:
                        conn.commit()
                        flash("Examination timeline updated successfully.", "success")
                    else:
                        flash("Examination not found.", "warning")

    examinations = conn.execute("""
        SELECT id, examination_name, status,
               slot_creation_start, slot_creation_end,
               booking_start, booking_end
        FROM examinations
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "admin_timeline.html",
        examinations=examinations
    )




@app.route("/examiner/slots")
def examiner_slots():

    if "user_id" not in session or session.get("role") != "examiner":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    examiner = conn.execute("""
        SELECT id
        FROM examiners
        WHERE user_id = ? AND status = 'approved'
    """, (session["user_id"],)).fetchone()

    if examiner is None:
        conn.close()
        flash("Examiner account is not approved.", "warning")
        return redirect(url_for("login"))

    examinations = conn.execute("""
        SELECT examinations.id, examinations.examination_name
        FROM examinations
        JOIN examiner_assignments
            ON examinations.id = examiner_assignments.examination_id
        WHERE examiner_assignments.examiner_id = ?
          AND examinations.status = 'Slot Creation'
        ORDER BY examinations.examination_name
    """, (examiner["id"],)).fetchall()

    slots = conn.execute("""
        SELECT
            slots.*,
            examinations.examination_name,
            (
                SELECT COUNT(*)
                FROM bookings
                WHERE bookings.slot_id = slots.id
                  AND bookings.status = 'Booked'
            ) AS booked_count
        FROM slots
        JOIN examinations
            ON slots.examination_id = examinations.id
        WHERE slots.examiner_id = ?
        ORDER BY slots.exam_date, slots.start_time
    """, (examiner["id"],)).fetchall()

    conn.close()

    return render_template(
        "examiner_slots.html",
        examinations=examinations,
        slots=slots
    )


@app.route("/examiner/slots/create", methods=["POST"])
def create_slot():

    if "user_id" not in session or session.get("role") != "examiner":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    examination_id = request.form.get("examination_id", "").strip()
    exam_date = request.form.get("exam_date", "").strip()
    start_time = request.form.get("start_time", "").strip()
    end_time = request.form.get("end_time", "").strip()
    capacity_text = request.form.get("capacity", "").strip()

    if not all([
        examination_id, exam_date, start_time,
        end_time, capacity_text
    ]):
        flash("Please fill all required fields.", "danger")
        return redirect(url_for("examiner_slots"))

    try:
        examination_id = int(examination_id)
        capacity = int(capacity_text)

        selected_date = datetime.strptime(
            exam_date, "%Y-%m-%d"
        ).date()

        start = datetime.strptime(
            start_time, "%H:%M"
        )

        end = datetime.strptime(
            end_time, "%H:%M"
        )

    except ValueError:
        flash("Please enter valid date, time and capacity.", "danger")
        return redirect(url_for("examiner_slots"))

    if capacity <= 0 or end <= start:
        flash("Capacity must be positive and end time must be after start time.", "danger")
        return redirect(url_for("examiner_slots"))

    conn = get_db_connection()

    examiner = conn.execute("""
        SELECT id
        FROM examiners
        WHERE user_id = ? AND status = 'approved'
    """, (session["user_id"],)).fetchone()

    if examiner is None:
        conn.close()
        flash("Examiner account is not approved.", "warning")
        return redirect(url_for("login"))

    exam = conn.execute("""
        SELECT examinations.id,
               examinations.slot_creation_start,
               examinations.slot_creation_end
        FROM examinations
        JOIN examiner_assignments
            ON examinations.id = examiner_assignments.examination_id
        WHERE examinations.id = ?
          AND examiner_assignments.examiner_id = ?
          AND examinations.status = 'Slot Creation'
    """, (examination_id, examiner["id"])).fetchone()

    if exam is None:
        conn.close()
        flash("This examination is not assigned to you or slot creation is closed.", "danger")
        return redirect(url_for("examiner_slots"))

    try:
        window_start = datetime.strptime(
            exam["slot_creation_start"], "%Y-%m-%d"
        ).date()

        window_end = datetime.strptime(
            exam["slot_creation_end"], "%Y-%m-%d"
        ).date()

    except (ValueError, TypeError):
        conn.close()
        flash("Examination slot creation dates are invalid.", "danger")
        return redirect(url_for("examiner_slots"))

    today = datetime.now().date()

    if not window_start <= today <= window_end:
        conn.close()
        flash("Slot creation period is not open today.", "danger")
        return redirect(url_for("examiner_slots"))

    if selected_date < today:
        conn.close()
        flash("Exam date cannot be in the past.", "danger")
        return redirect(url_for("examiner_slots"))

    overlap = conn.execute("""
        SELECT id
        FROM slots
        WHERE examiner_id = ?
          AND exam_date = ?
          AND status != 'Cancelled'
          AND start_time < ?
          AND end_time > ?
    """, (
        examiner["id"], exam_date, end_time, start_time
    )).fetchone()

    if overlap:
        conn.close()
        flash("This slot overlaps with another slot.", "danger")
        return redirect(url_for("examiner_slots"))

    try:
        conn.execute("""
            INSERT INTO slots (
                examination_id,
                examiner_id,
                exam_date,
                start_time,
                end_time,
                capacity,
                available_seats,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 'Available')
        """, (
            examination_id,
            examiner["id"],
            exam_date,
            start_time,
            end_time,
            capacity,
            capacity
        ))

        conn.commit()
        flash("Examination slot created successfully.", "success")

    except sqlite3.IntegrityError:
        conn.rollback()
        flash("Unable to create slot. Please check the details.", "danger")

    finally:
        conn.close()

    return redirect(url_for("examiner_slots"))


@app.route("/examiner/slots/edit/<int:slot_id>", methods=["GET", "POST"])
def edit_slot(slot_id):

    if "user_id" not in session or session.get("role") != "examiner":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    examiner = conn.execute("""
        SELECT id FROM examiners
        WHERE user_id = ? AND status = 'approved'
    """, (session["user_id"],)).fetchone()

    if examiner is None:
        conn.close()
        flash("Examiner account is not approved.", "warning")
        return redirect(url_for("login"))

    slot = conn.execute("""
        SELECT slots.*, examinations.examination_name,
               examinations.slot_creation_start,
               examinations.slot_creation_end,
               examinations.status AS exam_status,
               (
                   SELECT COUNT(*)
                   FROM bookings
                   WHERE bookings.slot_id = slots.id
                     AND bookings.status = 'Booked'
               ) AS booked_count
        FROM slots
        JOIN examinations
            ON slots.examination_id = examinations.id
        WHERE slots.id = ? AND slots.examiner_id = ?
    """, (slot_id, examiner["id"])).fetchone()

    if slot is None:
        conn.close()
        flash("Slot not found.", "danger")
        return redirect(url_for("examiner_slots"))

    if slot["booked_count"] > 0 or slot["status"] != "Available":
        conn.close()
        flash("Only available, unbooked slots can be edited.", "warning")
        return redirect(url_for("examiner_slots"))

    if slot["exam_status"] != "Slot Creation":
        conn.close()
        flash("Slot creation period is closed.", "warning")
        return redirect(url_for("examiner_slots"))

    if request.method == "GET":
        conn.close()
        return render_template("edit_slot.html", slot=slot)

    exam_date = request.form.get("exam_date", "").strip()
    start_time = request.form.get("start_time", "").strip()
    end_time = request.form.get("end_time", "").strip()
    capacity_text = request.form.get("capacity", "").strip()

    try:
        selected_date = datetime.strptime(
            exam_date, "%Y-%m-%d"
        ).date()

        start = datetime.strptime(start_time, "%H:%M")
        end = datetime.strptime(end_time, "%H:%M")
        capacity = int(capacity_text)

        window_start = datetime.strptime(
            slot["slot_creation_start"], "%Y-%m-%d"
        ).date()

        window_end = datetime.strptime(
            slot["slot_creation_end"], "%Y-%m-%d"
        ).date()

    except (ValueError, TypeError):
        conn.close()
        flash("Please enter valid date, time and capacity.", "danger")
        return redirect(url_for("edit_slot", slot_id=slot_id))

    if capacity <= 0 or end <= start:
        conn.close()
        flash("Invalid capacity or time range.", "danger")
        return redirect(url_for("edit_slot", slot_id=slot_id))

    today = datetime.now().date()

    if not window_start <= today <= window_end:
        conn.close()
        flash("Slot creation period is not open today.", "danger")
        return redirect(url_for("edit_slot", slot_id=slot_id))

    if selected_date < today:
        conn.close()
        flash("Exam date cannot be in the past.", "danger")
        return redirect(url_for("edit_slot", slot_id=slot_id))

    overlap = conn.execute("""
        SELECT id
        FROM slots
        WHERE examiner_id = ?
          AND exam_date = ?
          AND id != ?
          AND status != 'Cancelled'
          AND start_time < ?
          AND end_time > ?
    """, (
        examiner["id"], exam_date, slot_id, end_time, start_time
    )).fetchone()

    if overlap:
        conn.close()
        flash("This slot overlaps with another slot.", "danger")
        return redirect(url_for("edit_slot", slot_id=slot_id))

    conn.execute("""
        UPDATE slots
        SET exam_date = ?,
            start_time = ?,
            end_time = ?,
            capacity = ?,
            available_seats = ?,
            status = 'Available'
        WHERE id = ? AND examiner_id = ?
    """, (
        exam_date,
        start_time,
        end_time,
        capacity,
        capacity,
        slot_id,
        examiner["id"]
    ))

    conn.commit()
    conn.close()

    flash("Slot updated successfully.", "success")
    return redirect(url_for("examiner_slots"))


@app.route("/examiner/slots/delete/<int:slot_id>", methods=["POST"])
def delete_slot(slot_id):

    if "user_id" not in session or session.get("role") != "examiner":
        flash("Access denied.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    examiner = conn.execute("""
        SELECT id
        FROM examiners
        WHERE user_id = ? AND status = 'approved'
    """, (session["user_id"],)).fetchone()

    if examiner is None:
        conn.close()
        flash("Examiner account is not approved.", "warning")
        return redirect(url_for("login"))

    slot = conn.execute("""
        SELECT slots.id, examinations.status AS exam_status
        FROM slots
        JOIN examinations ON slots.examination_id = examinations.id
        WHERE slots.id = ? AND slots.examiner_id = ?
    """, (slot_id, examiner["id"])).fetchone()

    if slot is None:
        conn.close()
        flash("Slot not found.", "danger")
        return redirect(url_for("examiner_slots"))

    if slot["exam_status"] != "Slot Creation":
        conn.close()
        flash("Slots can be removed only during slot creation.", "warning")
        return redirect(url_for("examiner_slots"))

    booking = conn.execute("""
        SELECT id
        FROM bookings
        WHERE slot_id = ?
    """, (slot_id,)).fetchone()

    if booking:
        conn.close()
        flash("This slot has booking records and cannot be deleted.", "warning")
        return redirect(url_for("examiner_slots"))

    conn.execute("""
        DELETE FROM slots
        WHERE id = ? AND examiner_id = ?
    """, (slot_id, examiner["id"]))

    conn.commit()
    conn.close()

    flash("Slot deleted successfully.", "success")
    return redirect(url_for("examiner_slots"))






@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    flash("You have been logged out.", "success")

    return redirect(url_for("login"))

@app.route("/student/results")
def student_results():

    if "user_id" not in session or session.get("role") != "student":
        flash("Access denied. Students only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    student = conn.execute("""
        SELECT id
        FROM students
        WHERE user_id = ?
    """, (session["user_id"],)).fetchone()

    if student is None:
        conn.close()
        flash("Student profile not found.", "danger")
        return redirect(url_for("login"))

    results = conn.execute("""
        SELECT
            examinations.examination_name,
            courses.course_code,
            slots.exam_date,
            evaluations.total_marks,
            examinations.max_marks,
            evaluations.remarks,
            evaluations.evaluation_date
        FROM evaluations
        JOIN bookings
            ON evaluations.booking_id = bookings.id
        JOIN examinations
            ON bookings.examination_id = examinations.id
        JOIN courses
            ON examinations.course_id = courses.id
        JOIN slots
            ON bookings.slot_id = slots.id
        WHERE bookings.student_id = ?
          AND bookings.status != 'Cancelled'
          AND evaluations.published = 1
        ORDER BY evaluations.evaluation_date DESC
    """, (student["id"],)).fetchall()

    conn.close()

    return render_template(
        "student_results.html",
        results=results
    )



@app.route("/student/bookings")
def my_bookings():

    if "user_id" not in session or session.get("role") != "student":
        flash("Access denied. Students only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    student = conn.execute("""
        SELECT id
        FROM students
        WHERE user_id = ?
    """, (session["user_id"],)).fetchone()

    if student is None:
        conn.close()
        flash("Student profile not found.", "danger")
        return redirect(url_for("login"))

    bookings = conn.execute("""
        SELECT
            bookings.id AS booking_id,
            bookings.booking_date,
            bookings.status,
            examinations.examination_name,
            courses.course_code,
            slots.exam_date,
            slots.start_time,
            slots.end_time,
            examiners.name AS examiner_name,
            examinations.booking_end
        FROM bookings
        JOIN examinations
            ON bookings.examination_id = examinations.id
        JOIN courses
            ON examinations.course_id = courses.id
        JOIN slots
            ON bookings.slot_id = slots.id
        JOIN examiners
            ON slots.examiner_id = examiners.id
        WHERE bookings.student_id = ?
        ORDER BY bookings.id DESC
    """, (student["id"],)).fetchall()

    conn.close()



    return render_template(
        "my_bookings.html",
        bookings=bookings,
        today=datetime.now().date().isoformat()
    )


  
@app.route("/student/booking/cancel/<int:booking_id>", methods=["POST"])
def cancel_booking(booking_id):

    if "user_id" not in session or session.get("role") != "student":
        flash("Access denied. Students only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        student = conn.execute("""
            SELECT id
            FROM students
            WHERE user_id = ?
        """, (session["user_id"],)).fetchone()

        if student is None:
            conn.rollback()
            flash("Student profile not found.", "danger")
            return redirect(url_for("login"))

        booking = conn.execute("""
            SELECT
                bookings.id,
                bookings.slot_id,
                bookings.status,
                examinations.booking_end
            FROM bookings
            JOIN examinations
                ON bookings.examination_id = examinations.id
            WHERE bookings.id = ?
              AND bookings.student_id = ?
        """, (booking_id, student["id"])).fetchone()

        if booking is None:
            conn.rollback()
            flash("Booking not found.", "danger")

        elif booking["status"] != "Booked":
            conn.rollback()
            flash("This booking cannot be cancelled.", "warning")

        elif booking["booking_end"] < datetime.now().date().isoformat():
            conn.rollback()
            flash("Cancellation deadline has passed.", "danger")

        else:
            conn.execute("""
                UPDATE bookings
                SET status = 'Cancelled'
                WHERE id = ?
            """, (booking_id,))

            conn.execute("""
                UPDATE slots
                SET available_seats = available_seats + 1,
                    status = 'Available'
                WHERE id = ?
            """, (booking["slot_id"],))

            conn.commit()
            flash("Booking cancelled successfully.", "success")

    except Exception:
        conn.rollback()
        flash("Unable to cancel booking.", "danger")

    finally:
        conn.close()

    return redirect(url_for("my_bookings"))


@app.route("/examiner/students")
def examiner_students():

    if "user_id" not in session or session.get("role") != "examiner":
        flash("Access denied. Examiners only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    examiner = conn.execute("""
        SELECT id
        FROM examiners
        WHERE user_id = ? AND status = 'approved'
    """, (session["user_id"],)).fetchone()

    if examiner is None:
        conn.close()
        flash("Examiner account is not approved.", "warning")
        return redirect(url_for("login"))

    students = conn.execute("""
        SELECT
            bookings.id AS booking_id,
            students.student_id,
            students.name AS student_name,
            courses.course_code,
            examinations.examination_name,
            slots.exam_date,
            slots.start_time,
            slots.end_time,
            bookings.status,
            evaluations.published,
            evaluations.total_marks
        FROM bookings
        LEFT JOIN evaluations
            ON evaluations.booking_id = bookings.id
        JOIN students
            ON bookings.student_id = students.id
        JOIN examinations
            ON bookings.examination_id = examinations.id
        JOIN courses
            ON examinations.course_id = courses.id
        JOIN slots
            ON bookings.slot_id = slots.id
        WHERE slots.examiner_id = ?
          AND bookings.status IN ('Booked', 'Completed')
        ORDER BY slots.exam_date, slots.start_time
    """, (examiner["id"],)).fetchall()

    conn.close()

    return render_template(
        "examiner_students.html",
        students=students
    )

@app.route("/examiner/evaluate/<int:booking_id>")
def examiner_evaluate(booking_id):

    if "user_id" not in session or session.get("role") != "examiner":
        flash("Access denied. Examiners only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    examiner = conn.execute("""
        SELECT id
        FROM examiners
        WHERE user_id = ? AND status = 'approved'
    """, (session["user_id"],)).fetchone()

    if examiner is None:
        conn.close()
        return redirect(url_for("login"))

    booking = conn.execute("""
        SELECT
            bookings.id AS booking_id,
            students.student_id,
            students.name AS student_name,
            examinations.id AS examination_id,
            examinations.examination_name,
            examinations.max_marks,
            courses.course_code
        FROM bookings
        JOIN students
            ON bookings.student_id = students.id
        JOIN examinations
            ON bookings.examination_id = examinations.id
        JOIN courses
            ON examinations.course_id = courses.id
        JOIN slots
            ON bookings.slot_id = slots.id
        JOIN examiner_assignments
            ON examinations.id = examiner_assignments.examination_id
        WHERE bookings.id = ?
          AND bookings.status = 'Booked'
          AND slots.examiner_id = ?
          AND examiner_assignments.examiner_id = ?
    """, (
        booking_id,
        examiner["id"],
        examiner["id"]
    )).fetchone()

    if booking is None:
        conn.close()
        flash("Booking not found or not assigned to you.", "danger")
        return redirect(url_for("examiner_students"))

    rubrics = conn.execute("""
        SELECT *
        FROM rubrics
        WHERE examination_id = ?
        ORDER BY id
    """, (booking["examination_id"],)).fetchall()

    conn.close()

    return render_template(
        "examiner_evaluate.html",
        booking=booking,
        rubrics=rubrics
    )


@app.route("/examiner/evaluate/<int:booking_id>", methods=["POST"])
def save_evaluation(booking_id):
    if "user_id" not in session or session.get("role") != "examiner":
        return redirect(url_for("login"))

    conn = get_db_connection()

    examiner = conn.execute("""
        SELECT id FROM examiners
        WHERE user_id = ? AND status = 'approved'
    """, (session["user_id"],)).fetchone()

    if examiner is None:
        conn.close()
        return redirect(url_for("login"))

    booking = conn.execute("""
        SELECT bookings.id,
               examinations.id AS examination_id,
               examinations.max_marks
        FROM bookings
        JOIN examinations
            ON bookings.examination_id = examinations.id
        JOIN slots ON bookings.slot_id = slots.id
        JOIN examiner_assignments
            ON examinations.id = examiner_assignments.examination_id
        WHERE bookings.id = ?
          AND bookings.status = 'Booked'
          AND slots.examiner_id = ?
          AND examiner_assignments.examiner_id = ?
    """, (booking_id, examiner["id"], examiner["id"])).fetchone()

    if booking is None:
        conn.close()
        flash("Booking not found or not assigned to you.", "danger")
        return redirect(url_for("examiner_students"))

    rubrics = conn.execute("""
        SELECT id, max_marks
        FROM rubrics
        WHERE examination_id = ?
    """, (booking["examination_id"],)).fetchall()

    if not rubrics:
        conn.close()
        flash("Create at least one rubric before entering an evaluation.", "warning")
        return redirect(url_for("examiner_students"))

    total_marks = 0
    marks_data = []

    try:
        for rubric in rubrics:
            marks = float(request.form.get(
                f"marks_{rubric['id']}", ""
            ))

            if not math.isfinite(marks) or marks < 0 or marks > rubric["max_marks"]:
                raise ValueError

            total_marks += marks
            marks_data.append((rubric["id"], marks))

        if total_marks > booking["max_marks"]:
            raise ValueError

    except (ValueError, TypeError):
        conn.close()
        flash("Please enter valid marks for every rubric.", "danger")
        return redirect(url_for(
            "examiner_evaluate", booking_id=booking_id
        ))

    remarks = request.form.get("remarks", "").strip()

    existing = conn.execute("""
        SELECT id, published
        FROM evaluations
        WHERE booking_id = ?
    """, (booking_id,)).fetchone()

    if existing and existing["published"] == 1:
        conn.close()
        flash("Published evaluation cannot be edited.", "danger")
        return redirect(url_for("examiner_students"))

    if existing:
        evaluation_id = existing["id"]

        conn.execute("""
            UPDATE evaluations
            SET total_marks = ?, remarks = ?
            WHERE id = ?
        """, (total_marks, remarks, evaluation_id))

        conn.execute("""
            DELETE FROM evaluation_items
            WHERE evaluation_id = ?
        """, (evaluation_id,))

    else:
        cursor = conn.execute("""
            INSERT INTO evaluations
            (booking_id, total_marks, remarks, published)
            VALUES (?, ?, ?, 0)
        """, (booking_id, total_marks, remarks))

        evaluation_id = cursor.lastrowid

    for rubric_id, marks in marks_data:
        conn.execute("""
            INSERT INTO evaluation_items
            (evaluation_id, rubric_id, marks)
            VALUES (?, ?, ?)
        """, (evaluation_id, rubric_id, marks))

    conn.commit()
    conn.close()

    flash("Evaluation saved as draft.", "success")
    return redirect(url_for("examiner_students"))


@app.route("/examiner/publish/<int:booking_id>", methods=["POST"])
def publish_result(booking_id):
    if "user_id" not in session or session.get("role") != "examiner":
        return redirect(url_for("login"))

    conn = get_db_connection()

    examiner = conn.execute("""
        SELECT id FROM examiners
        WHERE user_id = ? AND status = 'approved'
    """, (session["user_id"],)).fetchone()

    if examiner is None:
        conn.close()
        return redirect(url_for("login"))

    evaluation = conn.execute("""
        SELECT evaluations.id
        FROM evaluations
        JOIN bookings ON evaluations.booking_id = bookings.id
        JOIN slots ON bookings.slot_id = slots.id
        JOIN examiner_assignments
            ON bookings.examination_id = examiner_assignments.examination_id
        WHERE bookings.id = ?
          AND slots.examiner_id = ?
          AND examiner_assignments.examiner_id = ?
          AND evaluations.published = 0
    """, (booking_id, examiner["id"], examiner["id"])).fetchone()

    if evaluation is None:
        conn.close()
        flash("Draft evaluation not found.", "warning")
        return redirect(url_for("examiner_students"))

    rubric_count = conn.execute("""
        SELECT COUNT(*)
        FROM evaluation_items
        WHERE evaluation_id = ?
    """, (evaluation["id"],)).fetchone()[0]
    if rubric_count == 0:
        conn.close()
        flash("The evaluation has no rubric marks and cannot be published.", "warning")
        return redirect(url_for("examiner_students"))

    conn.execute("""
        UPDATE evaluations
        SET published = 1
        WHERE id = ?
    """, (evaluation["id"],))

    conn.execute(
        "UPDATE bookings SET status = 'Completed' WHERE id = ?",
        (booking_id,)
    )

    conn.execute("""
        UPDATE slots
        SET status = 'Completed'
        WHERE id = (SELECT slot_id FROM bookings WHERE id = ?)
          AND exam_date <= ?
          AND NOT EXISTS (
              SELECT 1 FROM bookings
              WHERE bookings.slot_id = slots.id
                AND bookings.status = 'Booked'
          )
    """, (booking_id, datetime.now().date().isoformat()))

    conn.commit()
    conn.close()

    flash("Result published successfully.", "success")
    return redirect(url_for("examiner_students"))


@app.route("/admin/bookings")
def admin_bookings():
    if "user_id" not in session or session.get("role") != "admin":
        flash("Access denied. Admins only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    bookings = conn.execute("""
        SELECT
            bookings.id AS booking_id,
            students.student_id,
            students.name AS student_name,
            courses.course_code,
            examinations.examination_name,
            slots.exam_date,
            slots.start_time,
            slots.end_time,
            examiners.name AS examiner_name,
            bookings.status
        FROM bookings
        JOIN students ON bookings.student_id = students.id
        JOIN examinations ON bookings.examination_id = examinations.id
        JOIN courses ON examinations.course_id = courses.id
        JOIN slots ON bookings.slot_id = slots.id
        JOIN examiners ON slots.examiner_id = examiners.id
        ORDER BY slots.exam_date DESC, slots.start_time
    """).fetchall()

    conn.close()

    return render_template(
        "admin_bookings.html",
        bookings=bookings
    )

@app.route("/admin/booking/reschedule/<int:booking_id>", methods=["GET", "POST"])
def admin_reschedule_booking(booking_id):
    if "user_id" not in session or session.get("role") != "admin":
        flash("Access denied. Admins only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()

    booking = conn.execute("""
        SELECT
            bookings.id,
            bookings.examination_id,
            bookings.slot_id,
            bookings.status,
            students.name AS student_name,
            examinations.examination_name,
            slots.exam_date
        FROM bookings
        JOIN students ON bookings.student_id = students.id
        JOIN examinations ON bookings.examination_id = examinations.id
        JOIN slots ON bookings.slot_id = slots.id
        WHERE bookings.id = ?
    """, (booking_id,)).fetchone()

    if booking is None or booking["status"] != "Booked":
        conn.close()
        flash("Booking not found or cannot be rescheduled.", "warning")
        return redirect(url_for("admin_bookings"))

    if request.method == "POST":
        new_slot_id = request.form.get("slot_id", type=int)

        if not new_slot_id:
            conn.close()
            flash("Please select a valid slot.", "warning")
            return redirect(url_for("admin_reschedule_booking",
                                    booking_id=booking_id))

        try:
            conn.execute("BEGIN IMMEDIATE")

            current_booking = conn.execute("""
                SELECT slot_id, examination_id, status
                FROM bookings
                WHERE id = ?
            """, (booking_id,)).fetchone()

            new_slot = conn.execute("""
                SELECT id, available_seats, status
                FROM slots
                WHERE id = ?
                  AND examination_id = ?
            """, (new_slot_id, booking["examination_id"])).fetchone()

            if current_booking is None or current_booking["status"] != "Booked":
                raise ValueError("Booking is no longer available.")

            if new_slot is None or new_slot["available_seats"] <= 0:
                raise ValueError("Selected slot has no available seats.")

            if new_slot["status"] != "Available":
                raise ValueError("Selected slot is not available.")

            if new_slot_id == current_booking["slot_id"]:
                raise ValueError("This is already the current slot.")

            conn.execute("""
                UPDATE bookings
                SET slot_id = ?
                WHERE id = ?
            """, (new_slot_id, booking_id))

            conn.execute("""
                UPDATE slots
                SET available_seats = available_seats + 1,
                    status = 'Available'
                WHERE id = ?
            """, (current_booking["slot_id"],))

            conn.execute("""
                UPDATE slots
                SET available_seats = available_seats - 1,
                    status = CASE
                        WHEN available_seats - 1 = 0 THEN 'Full'
                        ELSE 'Available'
                    END
                WHERE id = ?
            """, (new_slot_id,))

            conn.commit()
            flash("Booking rescheduled successfully.", "success")

        except (ValueError, Exception) as error:
            conn.rollback()
            flash(str(error), "danger")

        finally:
            conn.close()

        return redirect(url_for("admin_bookings"))

    available_slots = conn.execute("""
        SELECT
            slots.id,
            slots.exam_date,
            slots.start_time,
            slots.end_time,
            slots.available_seats,
            examiners.name AS examiner_name
        FROM slots
        JOIN examiners ON slots.examiner_id = examiners.id
        WHERE slots.examination_id = ?
          AND slots.id != ?
          AND slots.available_seats > 0
          AND slots.status = 'Available'
          AND examiners.status = 'approved'
        ORDER BY slots.exam_date, slots.start_time
    """, (booking["examination_id"], booking["slot_id"])).fetchall()

    conn.close()

    return render_template(
        "admin_reschedule.html",
        booking=booking,
        available_slots=available_slots
    )


@app.route("/admin/records")
def admin_records():
    if "user_id" not in session or session.get("role") != "admin":
        flash("Access denied. Admins only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()
    search_query = request.args.get("q", "").strip()
    search = f"%{search_query}%"

    students = conn.execute("""
        SELECT student_id, name
        FROM students
        WHERE student_id LIKE ? OR name LIKE ?
        ORDER BY name
    """, (search, search)).fetchall()

    examiners = conn.execute("""
        SELECT examiner_id, name, status
        FROM examiners
        WHERE examiner_id LIKE ? OR name LIKE ? OR status LIKE ?
        ORDER BY name
    """, (search, search, search)).fetchall()

    examinations = conn.execute("""
        SELECT id, examination_name, examination_type, status
        FROM examinations
        WHERE CAST(id AS TEXT) = ?
           OR examination_name LIKE ?
           OR examination_type LIKE ?
           OR status LIKE ?
        ORDER BY id DESC
    """, (search_query, search, search, search)).fetchall()

    slots = conn.execute("""
        SELECT
            slots.id AS slot_id,
            examinations.examination_name,
            slots.exam_date,
            slots.start_time,
            slots.end_time,
            examiners.name AS examiner_name,
            slots.capacity,
            slots.available_seats,
            slots.status
        FROM slots
        JOIN examinations ON slots.examination_id = examinations.id
        JOIN examiners ON slots.examiner_id = examiners.id
        WHERE examinations.examination_name LIKE ?
           OR examiners.name LIKE ?
           OR slots.exam_date LIKE ?
        ORDER BY slots.exam_date DESC
    """, (search, search, search)).fetchall()

    bookings = conn.execute("""
        SELECT
            bookings.id AS booking_id,
            students.student_id,
            students.name AS student_name,
            examinations.examination_name,
            slots.exam_date,
            slots.start_time,
            slots.end_time,
            examiners.name AS examiner_name,
            bookings.status
        FROM bookings
        JOIN students ON bookings.student_id = students.id
        JOIN examinations ON bookings.examination_id = examinations.id
        JOIN slots ON bookings.slot_id = slots.id
        JOIN examiners ON slots.examiner_id = examiners.id
        WHERE CAST(bookings.id AS TEXT) = ?
           OR students.student_id LIKE ?
           OR students.name LIKE ?
           OR examinations.examination_name LIKE ?
           OR examiners.name LIKE ?
        ORDER BY bookings.id DESC
    """, (search_query, search, search, search, search)).fetchall()

    conn.close()

    return render_template(
        "admin_records.html",
        students=students,
        examiners=examiners,
        examinations=examinations,
        slots=slots,
        bookings=bookings
    )

@app.route("/admin/examiners/add", methods=["POST"])
def add_examiner():
    if "user_id" not in session or session.get("role") != "admin":
        flash("Access denied. Admins only.", "danger")
        return redirect(url_for("login"))

    fields = ("examiner_id", "name", "username", "email", "phone", "department")
    data = {field: request.form.get(field, "").strip() for field in fields}
    password = request.form.get("password", "")

    if not all([data["examiner_id"], data["name"], data["username"], data["email"]]):
        flash("Please fill all required fields.", "danger")
        return redirect(url_for("examiner_management"))

    if len(password) < 8:
        flash("Password must contain at least 8 characters.", "danger")
        return redirect(url_for("examiner_management"))

    conn = get_db_connection()
    try:
        cursor = conn.execute("""
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, 'examiner')
        """, (data["username"], data["email"], generate_password_hash(password)))

        conn.execute("""
            INSERT INTO examiners
            (user_id, examiner_id, name, phone, department, status)
            VALUES (?, ?, ?, ?, ?, 'approved')
        """, (cursor.lastrowid, data["examiner_id"], data["name"],
              data["phone"], data["department"]))

        conn.commit()
        flash("Examiner added successfully.", "success")
    except sqlite3.IntegrityError:
        conn.rollback()
        flash("Username, email or Examiner ID already exists.", "danger")
    finally:
        conn.close()

    return redirect(url_for("examiner_management"))


@app.route("/admin/slot/<int:slot_id>/change-examiner", methods=["GET", "POST"])
def change_slot_examiner(slot_id):
    if "user_id" not in session or session.get("role") != "admin":
        flash("Access denied. Admins only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()
    try:
        slot = conn.execute("""
            SELECT slots.*, examinations.examination_name,
                   examiners.name AS examiner_name
            FROM slots
            JOIN examinations ON slots.examination_id = examinations.id
            JOIN examiners ON slots.examiner_id = examiners.id
            WHERE slots.id = ?
        """, (slot_id,)).fetchone()

        if slot is None:
            flash("Slot not found.", "danger")
            return redirect(url_for("admin_records"))

        published = conn.execute(
            "SELECT 1 FROM bookings WHERE slot_id = ? AND status = 'Completed'",
            (slot_id,)
        ).fetchone()

        if published or slot["status"] in ("Completed", "Cancelled"):
            flash("Examiner cannot be changed for a completed or cancelled slot.", "warning")
            return redirect(url_for("admin_records"))

        if request.method == "POST":
            new_id = request.form.get("examiner_id", type=int)

            new_examiner = conn.execute(
                "SELECT id FROM examiners WHERE id = ? AND status = 'approved'",
                (new_id,)
            ).fetchone()

            if new_examiner is None or new_id == slot["examiner_id"]:
                flash("Select a different approved examiner.", "danger")
                return redirect(url_for("change_slot_examiner", slot_id=slot_id))

            overlap = conn.execute("""
                SELECT 1 FROM slots
                WHERE examiner_id = ?
                  AND exam_date = ?
                  AND status != 'Cancelled'
                  AND start_time < ?
                  AND end_time > ?
            """, (new_id, slot["exam_date"], slot["end_time"],
                  slot["start_time"])).fetchone()

            if overlap:
                flash("That examiner already has a slot at this time.", "danger")
                return redirect(url_for("change_slot_examiner", slot_id=slot_id))

            conn.execute("""
                INSERT OR IGNORE INTO examiner_assignments
                (examination_id, examiner_id)
                VALUES (?, ?)
            """, (slot["examination_id"], new_id))

            conn.execute(
                "UPDATE slots SET examiner_id = ? WHERE id = ?",
                (new_id, slot_id)
            )
            conn.commit()
            flash("Examiner changed successfully.", "success")
            return redirect(url_for("admin_records"))

        examiners = conn.execute("""
            SELECT id, examiner_id, name FROM examiners
            WHERE status = 'approved' AND id != ?
            ORDER BY name
        """, (slot["examiner_id"],)).fetchall()

        return render_template(
            "change_examiner.html", slot=slot, examiners=examiners
        )
    finally:
        conn.close()


@app.route("/student/profile", methods=["GET", "POST"])
def student_profile():
    if "user_id" not in session or session.get("role") != "student":
        flash("Access denied. Students only.", "danger")
        return redirect(url_for("login"))

    conn = get_db_connection()
    try:
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip()
            phone = request.form.get("phone", "").strip()
            department = request.form.get("department", "").strip()

            if not name or "@" not in email:
                flash("Name and a valid email are required.", "danger")
                return redirect(url_for("student_profile"))

            try:
                conn.execute(
                    "UPDATE users SET email = ? WHERE id = ?",
                    (email, session["user_id"])
                )
                conn.execute("""
                    UPDATE students
                    SET name = ?, phone = ?, department = ?
                    WHERE user_id = ?
                """, (name, phone, department, session["user_id"]))
                conn.commit()
                flash("Profile updated successfully.", "success")
            except sqlite3.IntegrityError:
                conn.rollback()
                flash("This email is already in use.", "danger")

            return redirect(url_for("student_profile"))

        student = conn.execute("""
            SELECT students.*, users.email
            FROM students
            JOIN users ON students.user_id = users.id
            WHERE users.id = ?
        """, (session["user_id"],)).fetchone()

        return render_template("student_profile.html", student=student)
    finally:
        conn.close()


if __name__ == "__main__":
    debug_enabled = os.environ.get("FLASK_DEBUG", "").strip().lower() in {"1", "true", "yes"}
    app.run(debug=debug_enabled, port=int(os.environ.get("PORT", "5000")))
