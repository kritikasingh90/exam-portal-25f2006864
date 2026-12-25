# Security Policy

## Supported versions

Only the latest release on the `main` branch receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately using GitHub's
**Security → Report a vulnerability** feature on this repository, instead of
opening a public issue.

Include:

- A description of the issue and its impact
- Steps to reproduce (with fictional data only)
- Affected version/commit

Please do not include real student/examiner data, passwords, secret keys, or
database files in a report.

## Deployment security notes

- There is no default admin account. Create the first admin with
  `python create_admin.py` and use a strong, unique password.
- Set a persistent `FLASK_SECRET_KEY` in the environment.
- Serve over HTTPS and set `FLASK_COOKIE_SECURE=1`.
- Keep `emp.db` private and backed up; it contains account and examination
  records.
- Never enable `FLASK_DEBUG` in production.
