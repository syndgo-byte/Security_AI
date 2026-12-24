import gzip
import json
import zipfile

import pytest

from security import offline
from security.scanners import deps

VULN = {"id": "PYSEC-1", "aliases": ["CVE-2024-1"], "summary": "bad",
        "affected": [{"package": {"name": "Flask", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.2.5"}]}]}]}


def test_index_and_affected(tmp_path):
    z = tmp_path / "all.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("PYSEC-1.json", json.dumps(VULN))
    idx = offline.index_osv(z, "PyPI")
    v = idx["flask"][0]
    assert offline.affected(v, "flask", "2.0.1", deps._vkey)
    assert not offline.affected(v, "flask", "2.2.5", deps._vkey)
    assert not offline.affected(v, "flask", "3.0", deps._vkey)


def _pack(tmp_path, tamper=False):
    stage = tmp_path / "s"
    stage.mkdir()
    with gzip.open(stage / "osv_PyPI.json.gz", "wt", encoding="utf-8") as f:
        json.dump({"flask": [VULN]}, f)
    files = {"osv_PyPI.json.gz": offline._sha(stage / "osv_PyPI.json.gz")}
    if tamper:
        files["osv_PyPI.json.gz"] = "0" * 64
    out = tmp_path / "pack.zip"
    with zipfile.ZipFile(out, "w") as z:
        z.write(stage / "osv_PyPI.json.gz", "osv_PyPI.json.gz")
        z.writestr("manifest.json", json.dumps({"made": "2026-12-21 10:00", "files": files}))
    return out


def test_apply_rejects_tampered(tmp_path):
    with pytest.raises(ValueError):
        offline.apply(str(_pack(tmp_path, tamper=True)), tmp_path / "data")
    assert not (tmp_path / "data" / "osv").exists()


def test_offline_deps_use_local_index(tmp_path, monkeypatch):
    data = tmp_path / "data"
    offline.apply(str(_pack(tmp_path)), data)
    assert offline.status(data)["made"] == "2026-12-21 10:00"
    monkeypatch.setattr(offline, "DATA", data)
    monkeypatch.setattr(offline, "_CACHE", {})
    svc = tmp_path / "svc"
    svc.mkdir()
    (svc / "requirements.txt").write_text("flask==2.0.1\n", encoding="utf-8")
    fs = deps.scan("x", svc, offline=True)
    assert any(f.rule == "DEPS-CVE" and "CVE-2024-1" in f.detail for f in fs)


def test_inventory_ports_and_unknown(tmp_path):
    from security import inventory
    svc = tmp_path / "svc"
    svc.mkdir()
    (svc / "main.py").write_text('from fastapi import FastAPI\napp = FastAPI()\n@app.post("/x")\ndef x(): pass\n'
                                 'uvicorn.run(app, host="0.0.0.0", port=8123)\n', encoding="utf-8")
    (svc / "docker-compose.yml").write_text('services:\n  a:\n    ports:\n      - "9000:80"\n', encoding="utf-8")
    inv = inventory.collect({"svc": svc}, live={8123: ["0.0.0.0"], 5555: ["127.0.0.1"]})
    ports = {p["port"]: p for p in inv["services"]["svc"]["ports"]}
    assert ports[8123]["live"] == ["0.0.0.0"] and ports[8123]["all"]
    assert ports[9000]["live"] is None
    assert list(inv["unknown"]) == [5555]
    assert any(a["path"] == "/x" and not a["auth"] for a in inv["services"]["svc"]["api"])
    assert "출처 모름" in inventory.render(inv)


def test_inventory_carries_api_ids(tmp_path, monkeypatch):
    from security import apireg, inventory
    svc = tmp_path / "svc"
    svc.mkdir()
    (svc / "main.py").write_text('from fastapi import FastAPI\napp = FastAPI()\n@app.get("/admin/x")\ndef x(): pass\n'
                                 '@app.get("/y")\ndef y(): pass\n', encoding="utf-8")
    monkeypatch.setattr(apireg, "REG", tmp_path / "reg.json")
    from security.zipaudit import extract_api
    apireg.assign({"svc": {"api": extract_api(svc)[0][:1], "ports": []}}, apireg.REG)  # /admin/x 만 진단됨
    api = {a["path"]: a for a in inventory.collect({"svc": svc}, live={})["services"]["svc"]["api"]}
    assert api["/admin/x"]["id"] == "API-001" and api["/admin/x"]["kind"] == "관리자용" and api["/admin/x"]["iport"] == apireg.PORT_BASE
    assert api["/y"]["id"] is None and api["/y"]["kind"] == "공개"
