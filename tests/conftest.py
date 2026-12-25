import os
import re
import tempfile

# Must be set before importing the app/database modules.
_fd, _db_path = tempfile.mkstemp(suffix=".db")
os.close(_fd)
os.unlink(_db_path)
os.environ["EMP_DATABASE"] = _db_path
os.environ["FLASK_SECRET_KEY"] = "test-secret-key"

import pytest  # noqa: E402

import app as app_module  # noqa: E402


@pytest.fixture()
def client():
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as test_client:
        yield test_client


def csrf_from(html):
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "CSRF token not found in page"
    return match.group(1)
