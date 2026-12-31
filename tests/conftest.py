import os

from dotenv import load_dotenv

# Must run before any app import, so the app connects to the test database.
# The tests drop every table, so getting this wrong would wipe real data.
load_dotenv()
os.environ["DATABASE_URL"] = os.environ["TEST_DATABASE_URL"]

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import models  # registers the tables on Base
from app.database import Base, SessionLocal, engine
from app.limiter import limiter
from app.main import app
from app.models import AuditLog

@pytest.fixture(autouse=True)
def clean_database():
    limiter.reset()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield

@pytest.fixture
def client():
    test_client = TestClient(app, base_url="https://localhost:8000")
    test_client.event_hooks = {"response": [make_response_logger()]}
    return test_client

def make_response_logger():
    """Build a hook that prints each response and its new audit log rows."""
    last_id = 0

    def log_response(response):
        nonlocal last_id

        response.read()
        request = response.request
        print(f"\n{request.method} {request.url.path} -> {response.status_code}")
        print(response.text)

        with SessionLocal() as db:
            query = select(AuditLog).where(AuditLog.id > last_id).order_by(AuditLog.id)
            for row in db.scalars(query):
                print(
                    f"audit_log: {row.event_type}, "
                    f"success={row.success}, detail={row.detail}"
                )
                last_id = row.id

    return log_response