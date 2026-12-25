# Changelog

All notable changes to this project are documented here.

## Unreleased

### Security

- Removed the automatically created default admin account. The first admin
  must now be created explicitly with `python create_admin.py`.
- Added CSRF protection to all POST forms.
- Logout now requires a POST request.
- Added optional `FLASK_COOKIE_SECURE=1` for HTTPS deployments.

### Added

- Automated security tests (`tests/`) and GitHub Actions CI.
- CONTRIBUTING, SECURITY, and CODE_OF_CONDUCT documents.
