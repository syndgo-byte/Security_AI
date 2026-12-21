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
