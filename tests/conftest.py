import json

import pytest
from fastapi.testclient import TestClient

from cybershield.api.app import create_app
from cybershield.bootstrap import bootstrap
from cybershield.config import Settings

PASSWORD = "Test@Pass-2026"


@pytest.fixture(scope="session")
def settings(tmp_path_factory):
    s = Settings(
        data_dir=tmp_path_factory.mktemp("cybershield"),
        secret_key="test-secret-key-0123456789-abcdefghijklmnopqrstuvwxyz",
        demo_password=PASSWORD,
        synth_days=45, synth_complaints_per_day=45.0, synth_syndicates=10, synth_legit_accounts=300,
        holdout_days=10, seed_alert_hours=24.0, dispatch_async=False, demo_stream_interval_s=3600,
    )
    return s


@pytest.fixture(scope="session")
def boot(settings):
    return bootstrap(settings, log=lambda *a: None)


@pytest.fixture(scope="session")
def client(settings, boot):
    app = create_app(settings, auto_bootstrap=False, background=False)
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def creds(settings, boot):
    return json.loads((settings.data_dir / "demo_credentials.json").read_text())


def login(client, username, password=PASSWORD):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


@pytest.fixture(scope="session")
def admin(client):
    return login(client, "admin")
