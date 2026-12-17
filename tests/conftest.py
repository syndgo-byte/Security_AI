import pytest

from security import kisa


@pytest.fixture(autouse=True)
def _no_kisa_network(monkeypatch):
    """KISA 공지 데이터는 테스트마다 직접 넣는다 — 네트워크·캐시 안 씀."""
    monkeypatch.setattr(kisa, "load", lambda refresh=False: {"advisories": [], "cve_meta": {}})


import os  # noqa: E402

os.environ.setdefault("SECURITY_HUB_KEY", "test-hub-key-0123456789abcdef")
os.environ.setdefault("SECURITY_ALLOWED_HOSTS", "testserver")


@pytest.fixture(autouse=True)
def _hub_key_header(monkeypatch):
    """테스트 클라이언트는 허브처럼 X-Hub-Key 를 붙인다 (관문 자체는 test_hub_only 가 검사)."""
    from starlette.testclient import TestClient
    init = TestClient.__init__

    def patched(self, *a, headers=None, **kw):
        init(self, *a, headers={"x-hub-key": os.environ["SECURITY_HUB_KEY"], **(headers or {})}, **kw)
    monkeypatch.setattr(TestClient, "__init__", patched)
