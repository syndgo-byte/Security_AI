import os

from starlette.testclient import TestClient

from security.api import app


def test_hub_only_blocks_foreign_host_and_missing_key():
    bare = TestClient(app, headers={"x-hub-key": ""})
    assert bare.get("/health").status_code == 200
    assert bare.get("/health", headers={"host": "evil.example"}).status_code == 400
    assert bare.post("/kernel/rollback?sandbox=true").status_code == 401
    assert bare.get("/patches").status_code == 401
    assert bare.post("/kernel/rollback?sandbox=true", headers={"x-hub-key": "wrong"}).status_code == 401
    ok = TestClient(app, headers={"x-hub-key": os.environ["SECURITY_HUB_KEY"]})
    assert ok.get("/patches").status_code == 200
