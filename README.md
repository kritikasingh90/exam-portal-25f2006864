# Examination Management Portal

[![Tests](https://github.com/kritikasingh90/exam-portal-25f2006864/actions/workflows/tests.yml/badge.svg)](https://github.com/kritikasingh90/exam-portal-25f2006864/actions/workflows/tests.yml)

An independent, open-source web portal for running viva, practical, and
project-demo examinations: examiner approvals and assignments, appointment
slots, student bookings, rubric-based evaluation, and published results.

> This is an independent open-source project. It is not affiliated with or
> endorsed by any university or institution.

A Flask and SQLite portal for managing examinations, examiner approvals and assignments, appointment slots, student bookings, evaluations, and published results.

## Features

- Separate admin, examiner, and student areas with role checks.
- Student and examiner registration, with admin approval required for examiners.
- Course and examination management, including booking and slot creation dates.
- Rubrics, examiner assignments, slot capacity, and student booking management.
- Booking cancellation and admin rescheduling.
- Examiner evaluation, result publication, and student result viewing.
- Admin search and record views.

## Technology

- Python 3.9 or newer
- Flask 3.1
- SQLite (built into Python)
- HTML, CSS, Bootstrap, and Jinja2

## Install and run

From the project folder, create and activate a virtual environment if desired, then install dependencies:

```bash
python -m venv .venv
```

On Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

On macOS or Linux:

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Initialize the database and create the first admin account:

```bash
python database.py
python create_admin.py
```

The schema setup is safe to rerun and does not delete existing records. By default, all scripts use `emp.db` beside the Python files. Set `EMP_DATABASE` to use another SQLite file; this is useful for a test or staging database.

Set a persistent secret key before starting the app. Generate one with:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Set the resulting value as `FLASK_SECRET_KEY` in your environment. For example, in Windows PowerShell:

```powershell
$env:FLASK_SECRET_KEY = "paste-the-generated-value-here"
python app.py
```

There is no default admin account: the admin you create with `create_admin.py` (minimum 12-character password) is the first admin. For HTTPS deployments also set `FLASK_COOKIE_SECURE=1`.

The app starts with debug mode off. For local debugging only, set `FLASK_DEBUG=1`. Open <http://127.0.0.1:5000> and sign in with the admin account you created. Admins approve examiner registrations; students can register and sign in directly.

## Project structure

```text
app.py                 Flask routes and application setup
database.py            SQLite schema creation and shared database path
create_admin.py        Interactive first-admin setup
requirements.txt       Python dependencies
README.md              Setup and project notes
templates/             Jinja2 pages for each role and feature
static/                Static assets, when present
emp.db                 Local application data, created by database.py
tests/                 Automated tests (python -m pytest -q)
```

Keep `emp.db` private because it can contain account and examination records. It is not needed in a fresh source-code installation; `database.py` creates a new database.

## Try the demo (fictional data)

```bash
python seed_demo.py
python app.py
```

This creates fictional demo accounts (`demo_admin`, `demo_examiner`,
`demo_student`) with a demo course, examination, rubrics, and bookable slots.
The script prints the demo password. Never use demo accounts in production.

## Roles

- **Admin:** manages courses, examinations, rubrics, examiner approvals and assignments, timelines, records, bookings, and rescheduling.
- **Examiner:** registers for approval, manages assigned examination slots, evaluates students booked into their slots, and publishes results.
- **Student:** registers, books and cancels eligible examination slots, views booking history, and sees published results.


```
### Project Setup Notes
- Database: SQLite
- Framework: Flask
- Run command: python app.py

```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). For security reports, see [SECURITY.md](SECURITY.md).

## License

This project is licensed under the [MIT License](LICENSE).
