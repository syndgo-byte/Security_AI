"""진단서(JS 로 그리는 HTML) → 스크립트 없는 한 파일. 카톡 · 메일 미리보기처럼 스크립트가 안 도는 곳에서 보려고.

Edge(헤드리스)로 화면을 그린 뒤 그 결과 HTML 을 떠서 붙인다. 여러 진단서는 :target 으로 페이지를 나눈다 (통합 + 서비스별).
"""
from __future__ import annotations

import html
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import zipaudit

EDGES = [r"C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", r"C:/Program Files/Microsoft/Edge/Application/msedge.exe"]
WR = ("POST", "PUT", "PATCH", "DELETE")


def edge() -> str | None:
    return next((p for p in EDGES if Path(p).is_file()), None)


def _dump(page: Path, work: Path) -> str:
    # shortcut: Windows Edge 만 지원 (msedge 를 직접 부르면 stdout 이 비어서 PowerShell 경유), 리눅스 폐쇄망이면 chromium 경로 추가
    out = work / "dom.html"
    ps = (f"[Console]::OutputEncoding=[Text.Encoding]::UTF8; & '{edge()}' --headless=new --disable-gpu --user-data-dir='{work / 'prof'}' "
          f"--virtual-time-budget=4000 --dump-dom '{page.as_uri()}' | Out-File -Encoding utf8 '{out}'")
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=180)
    return out.read_text(encoding="utf-8-sig") if out.is_file() else ""


def build(results: list[dict], out: Path, title: str = "소스 코드 보안 진단서") -> Path:
    if not edge():
        raise RuntimeError("Edge 가 없어 스크립트 없는 판을 만들 수 없음 (일반 진단서는 그대로 쓰면 됨)")
    work = Path(tempfile.mkdtemp(prefix="static-"))
    names = [r["zip"].rsplit(".", 1)[0] for r in results]
    nav = lambda cur: '<nav class="pnav">' + "".join(
        f'<a href="#{h}"' + (' class="on"' if k == cur else "") + f">{html.escape(t)}</a>"
        for k, (h, t) in enumerate([("ov", "통합")] + [(f"r{j}", n) for j, n in enumerate(names)])) + "</nav>"
    parts, rows, css = [], [], ""
    try:
        for i, (n, r) in enumerate(zip(names, results)):
            page = work / f"one_{i}.html"
            page.write_text(zipaudit.render(r), encoding="utf-8")
            dom = _dump(page, work)
            m = re.search(r'<div id="rep"[^>]*>(.*)</div>\s*<script', dom, re.S)
            if not m or "\ufffd" in m.group(1)[:5000]:
                raise RuntimeError(f"화면을 그리지 못함: {n}")
            css = css or re.search(r"<style>(.*?)</style>", dom, re.S).group(1).replace("#s-map", 'section[id$="-s-map"]').replace("#map", 'svg[id$="-map"]').replace("#todo", 'div[id$="-todo"]')
            rep = re.sub(r"<script.*?</script>", "", m.group(1), flags=re.S).replace('id="', f'id="r{i}-').replace('href="#', f'href="#r{i}-')
            rep = rep.replace("<h1>소스 코드 보안 진단서</h1>", f"<h1>{i + 1}. {html.escape(n)}</h1>")
            parts.append(f'<div class="pg" id="r{i}">{nav(i + 1)}{rep}</div>')
            c = {"bad": 0, "mid": 0, "ok": 0, "na": 0}
            for x in r.get("sast", []):
                for cell in x["cells"]:
                    c[cell["v"]] += 1
            api = [a for s in r["services"].values() for a in s["api"]]
            nu = sum(1 for a in api if a["method"] in WR and a.get("auth") != "인증 흔적")
            rows.append(f'<tr><td><a href="#r{i}">{html.escape(n)}</a></td><td><b class="cb">{c["bad"]}</b></td><td><b class="cm">{c["mid"]}</b></td>'
                        f'<td>{c["ok"]}</td><td>{len(api)}</td><td>{nu}</td></tr>')
    finally:
        shutil.rmtree(work, ignore_errors=True)
    top = (f'<div class="ov" id="ov">{nav(0)}<header><div class="wrap"><h1>{html.escape(title)} — {len(results)}개</h1>'
           '<div class="meta">숫자는 코드 점검 항목 수. 위쪽 메뉴나 이름을 누르면 그 진단서 페이지로 넘어갑니다.</div>'
           '<table class="sum"><thead><tr><th>대상</th><th>위험</th><th>확인 필요</th><th>문제없음</th><th>기능(API)</th><th>로그인 확인 없이 바꾸는 기능</th></tr></thead>'
           f'<tbody>{"".join(rows)}</tbody></table></div></header></div>')
    extra = """.pg{display:none}.pg:target,.pg:has(:target){display:block}body:has(.pg:target,.pg :target) .ov{display:none}
.pnav{position:sticky;top:0;z-index:9;display:flex;flex-wrap:wrap;gap:6px;padding:10px 16px;background:var(--bg);border-bottom:1px solid var(--line)}
.pnav a{padding:7px 14px;border:1px solid var(--line);border-radius:8px;color:var(--ink);text-decoration:none;font-weight:600}.pnav a.on{border-color:var(--acc);color:var(--acc)}
.sum{margin-top:14px}.sum td,.sum th{text-align:center}.sum td:first-child,.sum th:first-child{text-align:left}.sum a{color:var(--acc);font-weight:600}
.cb{color:var(--bad)}.cm{color:var(--mid)}
@media(max-width:700px){.sum,.sum tbody,.sum tr,.sum td{display:revert}.sum thead{display:table-header-group}.sum tr{background:none!important;border:0!important}.sum td,.sum th{padding:6px 4px;font-size:13px}}"""
    out.write_text(f'<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
                   f'<title>{html.escape(title)}</title><style>{css}{extra}</style></head><body>{top}{"".join(parts)}</body></html>', encoding="utf-8")
    return out
