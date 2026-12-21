"""API 번호표: 번호는 안 바뀌고, 없어진 번호는 다시 안 쓰고, 내부 포트는 코드 포트와 안 겹친다."""
from security import apireg


def _info(paths, ports=(18100,)):
    return {"svc": {"api": [{"method": m, "path": p, "file": "a.py", "line": 1} for m, p in paths],
                    "ports": [{"port": x} for x in ports]}}


def test_stable_ids(tmp_path):
    reg = tmp_path / "r.json"
    a = _info([("GET", "/items"), ("DELETE", "/admin/items/{i}")])
    apireg.assign(a, reg)
    assert [x["id"] for x in a["svc"]["api"]] == ["API-001", "API-002"]
    assert a["svc"]["api"][0]["iport"] == 18101  # 18100 은 코드가 쓰는 포트라 건너뜀
    assert a["svc"]["api"][0]["gid"] != a["svc"]["api"][1]["gid"]

    b = _info([("POST", "/items/new"), ("DELETE", "/admin/items/{i}")])  # /items 사라짐, 새 기능 추가
    r = apireg.assign(b, reg)
    assert [x["id"] for x in b["svc"]["api"]] == ["API-003", "API-002"]
    assert r["apis"]["svc|GET|/items"]["gone"]
    assert b["svc"]["api"][0]["gid"] == a["svc"]["api"][0]["gid"]  # 같은 묶음(/items)은 같은 내부 포트


def test_other_service_untouched(tmp_path):
    reg = tmp_path / "r.json"
    apireg.assign(_info([("GET", "/x")]), reg)
    r = apireg.assign({"other": {"api": [], "ports": []}}, reg)
    assert not r["apis"]["svc|GET|/x"]["gone"]


def test_proxy_conf(tmp_path):
    import re
    from security import proxyconf
    info = _info([("GET", "/items/{i}"), ("DELETE", "/admin/items/{i}"), ("ANY", "/x")], ports=(8000,))
    reg = apireg.assign(info, tmp_path / "r.json")
    front, stream = proxyconf.nginx(reg, "svc", 8000, "10.0.0.5")
    rx = proxyconf.path_rx("GET", "/items/{i}").strip('"~')
    assert re.match(rx, "GET /items/42") and not re.match(rx, "GET /items/42/x")
    assert "API-002;" in front and "proxy_hide_header X-User-Id" in front and "http://10.0.0.5:$api_port_svc" in front
    assert front.index("/admin/items") < front.index("/items/[^/]+$\"")  # 긴 주소가 먼저
    assert "listen 18100; proxy_pass 127.0.0.1:8000;" in stream and stream.count("listen") == 2  # 관리자용 · 공개
