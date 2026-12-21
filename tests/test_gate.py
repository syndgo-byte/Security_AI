import datetime as dt
import io
import json

import pytest

from security.ai import gate


@pytest.fixture(autouse=True)
def tmp_gate(tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "GATE", tmp_path / "ai_gate.json")


def test_closed_by_default_and_sends_nothing(monkeypatch):
    monkeypatch.setattr(gate._OPENER, "open", lambda *a, **k: pytest.fail("닫혀 있는데 보냄"))
    assert gate.state()["open"] is False
    assert gate.opinions([{"name": "x"}]) == 0


@pytest.mark.parametrize("url", ["http://8.8.8.8:11434", "ftp://10.0.0.5", "http://example.com", "10.0.0.5:11434"])
def test_rejects_non_private(url):
    with pytest.raises(ValueError):
        gate.open_gate(url, "m")


def test_expires(monkeypatch):
    gate.open_gate("http://10.0.0.5:11434", "m", 5)
    assert gate.state()["open"]
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=6)
    monkeypatch.setattr(gate, "_now", lambda: later)
    assert not gate.state()["open"]


def test_opinions_are_data_only(monkeypatch):
    gate.open_gate("http://127.0.0.1:11434", "m")
    sent = {}
    reply = {"items": [{"i": 0, "verdict": "고칠 것", "reason": "x" * 999}, {"i": 1, "verdict": "rm -rf", "reason": "y"}, {"i": 9, "verdict": "고칠 것"}]}

    def fake(req, timeout):
        sent["body"] = json.loads(req.data)
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(reply)}}]}).encode())
    monkeypatch.setattr(gate._OPENER, "open", fake)
    todo = [{"name": n, "svc": "s", "v": "mid", "why": "w", "locs": [{"where": "a.py:1", "code": "SECRET"}]} for n in ("A", "B")]
    assert gate.opinions(todo) == 2
    assert "SECRET" not in json.dumps(sent["body"])  # 코드 원문 안 보냄
    assert todo[0]["ai"]["verdict"] == "고칠 것" and len(todo[0]["ai"]["reason"]) == 300
    assert todo[1]["ai"]["verdict"] == "모름"
