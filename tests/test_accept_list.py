import json

from security.engine import accepted
from security.findings import Finding


def f(rule, file, ev):
    return Finding("S", "sast", rule, "high", "t", file, 1, "d", ev)


def test_accept_list_needs_reason_and_matches_rule_file_evidence(tmp_path):
    (tmp_path / ".security-accept.json").write_text(json.dumps([
        {"rule": "R1", "file": "app.py", "match": "labor_rates", "reason": "공용 기준표"},
        {"rule": "R2", "file": "app.py"},  # 사유 없음 → 무시
    ]), encoding="utf-8")
    items = [f("R1", "app.py", "SELECT * FROM labor_rates"), f("R1", "app.py", "SELECT * FROM users"),
             f("R1", "x.py", "labor_rates"), f("R2", "app.py", "a")]
    left = accepted(tmp_path, items)
    assert [x.evidence for x in left] == ["SELECT * FROM users", "labor_rates", "a"]


def test_no_accept_file_keeps_everything(tmp_path):
    items = [f("R1", "app.py", "a")]
    assert accepted(tmp_path, items) == items
