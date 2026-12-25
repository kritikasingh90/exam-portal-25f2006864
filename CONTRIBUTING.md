# Contributing

Thanks for helping improve the Examination Management Portal.

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt -r requirements-dev.txt
python database.py
python create_admin.py           # create your own first admin (12+ character password)
python app.py
```

There is **no default admin account**. Never commit a database file, `.env`
file, password, or real student/examiner data.

## Before opening a pull request

1. Create a branch from `main`.
2. Keep changes focused; explain *why* in the PR description.
3. Add or update tests for behaviour you change.
4. Run the test suite:

   ```bash
   python -m pytest -q
   ```

5. Use only fictional sample data in tests, screenshots, and issues.

## Reporting bugs

Use the bug report issue form. Include steps to reproduce, expected vs actual
behaviour, and your Python/Flask versions. Do not include real personal data,
passwords, or database files.

## Security issues

Please do not open a public issue for a vulnerability. See
[SECURITY.md](SECURITY.md).
