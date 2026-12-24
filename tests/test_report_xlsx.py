"""단계별 진단(Job) → 엑셀 보고서: 시트 구성 · 공격 대상 후보 표시 · 폴더 입력은 읽기만."""
from pathlib import Path

import pytest

from security import report_xlsx as rx, zipaudit

openpyxl = pytest.importorskip("openpyxl")


def _src(tmp: Path) -> Path:
    d = tmp / "svc"
    d.mkdir()
    (d / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
    (d / "app.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/items')\ndef items(): return []\n\n"
        "@app.delete('/admin/items/{i}')\ndef rm(i): pass\n\nimport uvicorn\nuvicorn.run(app, port=8100)\n", encoding="utf-8")
    return d


def test_rows_and_candidates(tmp_path):
    j = zipaudit.Job(_src(tmp_path))
    j.structure()
    rows = {r[3]: r for r in rx.api_rows(j.info)}
    assert rows["/admin/items/{i}"][2] == "삭제" and rows["/admin/items/{i}"][5] == "관리자용" and rows["/admin/items/{i}"][8] == "후보"
    assert rows["/items"][8] == ""
    assert [r[1] for r in rx.method_rows(j.info)] == ["GET", "DELETE"]
    assert rx.ports(j.info["svc"]) == ":8100"
    assert j.tmp is None  # 폴더는 풀지 않고 그 자리에서 읽기만


def test_write_sheets(tmp_path):
    j = zipaudit.Job(_src(tmp_path))
    j.structure()
    o = rx.write(j, tmp_path / "r.xlsx", {"1": "맞음"})
    wb = openpyxl.load_workbook(o)
    assert wb.sheetnames == ["요약", "수정할 것", "API 명세", "메서드 명세", "포트 명세", "시스템 구조", "정적 분석 세부", "동적 분석 세부"]
    assert wb["API 명세"].max_row == 3
    assert any(c.value == "맞음" for row in wb["요약"].iter_rows() for c in row)


def test_names_open_write_sbom(tmp_path):
    from security.checklist import OPEN_WRITE
    assert zipaudit.api_name(['@app.get("/a")', "def a():", '    """목록 조회."""'], 0, 2) == "목록 조회"
    assert zipaudit.api_name(['@app.get("/a")', "def list_a():", "    return 1"], 0, 2) == "list_a"
    assert OPEN_WRITE.search("/partner/login") and OPEN_WRITE.search("/auth/password/reset") and not OPEN_WRITE.search("/admin/users")
    d = _src(tmp_path)
    assert rx.sbom_rows(d, [], True)[0][:2] == ["확인 필요", "fastapi"]  # 버전 없는 부품


def test_gui_run_one_program_report(tmp_path):
    from security import gui
    html, xlsx = gui.run(_src(tmp_path), [], True, say=lambda *_: None, out=tmp_path, reg=tmp_path / "reg.json")
    t = html.read_text(encoding="utf-8")
    assert "API-001" in t and '"sbom"' in t and '"groups"' in t
    wb = openpyxl.load_workbook(xlsx)
    assert {"법령", "부품(SBOM)"} <= set(wb.sheetnames)


def test_static_page_no_script_tabs():
    from security import static_export as se
    dom = ('<div class="top"><div class="wrap"><span id="pick"></span><span class="fs"><button>가</button></span>'
           '<nav class="tabs" id="tabs"><button type="button" role="tab" id="t-sum" aria-selected="true">요약</button>'
           '<button type="button" role="tab" id="t-trace" aria-selected="false">사고 추적</button></nav></div></div>'
           '<main class="wrap" id="rep"><section class="tab" id="p-sum"><button type="button" class="rx" data-go="api">②</button></section>'
           '<section class="tab" id="p-trace" hidden>x</section></main>')
    s = se._page(dom, 1, ["a", "b"])
    assert '<a role="tab" href="#r1-p-sum">요약</a>' in s and 'href="#r1-p-api"' in s
    assert "p-trace" not in s and "가</button>" not in s and 'href="#r0-p-sum"' in s  # 사고 추적 · 글자 버튼 빠짐, 대상 링크


def test_gui_run_with_host_pkgs(tmp_path, monkeypatch):
    from security import gui, offline
    from tests.test_hostpkgs import DEB_TXT, _pack, _v
    d = tmp_path / "d"
    d.mkdir()
    _pack(d, monkeypatch, "Debian", {"openssl": [_v("DSA-1", "Debian:12", "openssl", "3.0.13-1~deb12u1", ["CVE-2024-1"])]}, kev=["CVE-2024-1"])
    (tmp_path / "pkgs.txt").write_text(DEB_TXT, encoding="utf-8")
    html, xlsx = gui.run(_src(tmp_path), [], True, say=lambda *_: None, out=tmp_path, reg=tmp_path / "reg.json", host=tmp_path / "pkgs.txt")
    t = html.read_text(encoding="utf-8")
    assert '"host"' in t and "DSA-1" in t
    if 'id="nojs"' in t:  # Edge 로 스크립트를 돌린 판: 서버 부품 탭이 실제로 그려졌나
        assert 'id="r0-p-host"' in t  # 스크립트가 끝까지 돌아 탭이 실제로 그려졌나
    ws = openpyxl.load_workbook(xlsx)["서버 부품"]
    assert ws.cell(2, 3).value == "libssl3" and ws.cell(2, 2).value == "예"
    offline._CACHE.clear()
