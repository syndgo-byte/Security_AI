import pytest

from security import kisa


@pytest.fixture(autouse=True)
def _no_kisa_network(monkeypatch):
    """KISA 공지 데이터는 테스트마다 직접 넣는다 — 네트워크·캐시 안 씀."""
    monkeypatch.setattr(kisa, "load", lambda refresh=False: {"advisories": [], "cve_meta": {}})
