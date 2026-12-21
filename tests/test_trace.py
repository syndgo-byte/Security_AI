import json

from security import trace

REG = {"apis": {"s|GET|/admin/users": {"id": "API-001", "gid": "G01", "method": "GET", "path": "/admin/users", "file": "a.py", "line": 3, "auth": True},
                "s|GET|/items": {"id": "API-002", "gid": "G02", "method": "GET", "path": "/items", "file": "a.py", "line": 9, "auth": None}},
       "groups": {"s|관리자용": {"gid": "G01", "kind": "관리자용"}, "s|공개": {"gid": "G02", "kind": "공개"}}}


def test_summarize_flags(tmp_path):
    log = tmp_path / "api_trace.log"
    lines = [{"t": "1", "ip": "10.0.0.5", "api": "API-001", "user": "7", "st": 200, "out": 5000},
             {"t": "2", "ip": "10.0.0.5", "api": "API-001", "user": "7", "st": 200, "out": 5000},
             {"t": "3", "ip": "8.8.8.8", "api": "API-001", "user": "", "st": 200, "out": 10},
             {"t": "4", "ip": "8.8.8.8", "api": "API-미등록", "user": "", "st": 404, "out": 0},
             {"t": "5", "ip": "8.8.8.8", "api": "API-002", "user": "", "st": 200, "out": 99}]
    log.write_text("\n".join(map(json.dumps, lines)) + "\n깨진 줄\n", encoding="utf-8")
    rows = trace.summarize(trace.read(log), REG)
    assert len(rows) == 4
    top = rows[0]
    assert top[0] == "위험" and top[2] == "API-001" and "로그인 없이" in top[1] and "바깥 IP" in top[1]
    mine = next(r for r in rows if r[5] == "7")
    assert mine[0] == "" and mine[7] == 2 and mine[9] == 10000 and mine[11] == "a.py:3"
    assert next(r for r in rows if r[2] == "API-미등록")[0] == "확인 필요"
    assert next(r for r in rows if r[2] == "API-002")[0] == ""   # 공개 API 는 계정 없어도 정상
