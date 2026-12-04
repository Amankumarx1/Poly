"""Pytest configuration isolating test runs from workspace dev databases unless Postgres CI mode is enabled."""

import os
import shutil
import tempfile
import pytest


# Configure isolated temp runtime dir BEFORE importing app/poly modules
_TEST_TMP_DIR = tempfile.mkdtemp(prefix="poly_pytest_")
os.environ.setdefault("POLY_DATA_DIR", _TEST_TMP_DIR)
os.environ.setdefault("ALLOW_ENV_SECRET_KEY", "1")
os.environ.setdefault("FLASK_SECRET_KEY", "test_secret_key_" + ("a" * 56))
os.environ.setdefault("ADMIN_EMAILS", "admin@poly.test")
os.environ.setdefault("PUBLIC_MODE", "false")
os.environ.setdefault("FORCE_HTTPS", "false")
os.environ.setdefault("SESSION_COOKIE_SECURE", "false")

if os.environ.get("POLY_TEST_USE_POSTGRES") != "1":
    os.environ["DATABASE_URL"] = ""
    os.environ["POSTGRES_URL"] = ""
    os.environ["DB_BACKEND"] = "sqlite"


@pytest.fixture(scope="session")
def app_module():
    import app as app_mod

    app_mod.app.config["TESTING"] = True
    return app_mod


@pytest.fixture(scope="session")
def flask_app(app_module):
    return app_module.app


@pytest.fixture()
def client(flask_app):
    return flask_app.test_client()


@pytest.fixture(scope="session", autouse=True)
def _cleanup_test_tmp():
    yield
    shutil.rmtree(_TEST_TMP_DIR, ignore_errors=True)
