"""진단서(JS 로 그리는 HTML)에 스크립트 없이도 보이는 판을 함께 넣는다. 카톡 · 메일 · 핸드폰 미리보기처럼 스크립트가 안 도는 곳용.

Edge(헤드리스)로 화면을 그린 결과를 떠서 같은 파일 안에 넣는다. 스크립트가 돌면 그 판을 지우고 원래 화면을 그린다 (파일 하나).
탭 · 대상 전환은 :target 으로. 맞음/틀림 · 필터 · 코드 펼치기 · 사고 추적은 스크립트가 도는 PC 에서만.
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
TAB_RX = re.compile(r'<button type="button" role="tab" id="r\d+-t-(\w+)"[^>]*>(.*?)</button>', re.S)


def edge() -> str | None:
    return next((p for p in EDGES if Path(p).is_file()), None)


def _dump(page: Path, work: Path) -> str:
    # shortcut: Windows Edge 만 지원 (msedge 를 직접 부르면 stdout 이 비어서 PowerShell 경유), 리눅스 폐쇄망이면 chromium 경로 추가
    out = work / "dom.html"
    ps = (f"[Console]::OutputEncoding=[Text.Encoding]::UTF8; & '{edge()}' --headless=new --disable-gpu --user-data-dir='{work / 'prof'}' "
          f"--virtual-time-budget=5000 --dump-dom '{page.as_uri()}' | Out-File -Encoding utf8 '{out}'")
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=180)
    return out.read_text(encoding="utf-8-sig") if out.is_file() else ""


def _page(dom: str, i: int, names: list[str]) -> str:
    """그려진 화면 하나 → 스크립트 없는 페이지 (id 앞에 r{i}-)."""
    m = re.search(r'(<div class="top">.*?</main>)', dom, re.S)
    if not m or "\ufffd" in m.group(1)[:5000]:
        raise RuntimeError(f"화면을 그리지 못함: {names[i]}")
    s = m.group(1).replace('id="', f'id="r{i}-').replace('href="#', f'href="#r{i}-')
    s = TAB_RX.sub(lambda t: f'<a role="tab" href="#r{i}-p-{t[1]}">{t[2]}</a>', s)
    s = re.sub(r'<button type="button" class="(rx|go[^"]*)" data-go="(\w+)">(.*?)</button>', rf'<a class="\1" href="#r{i}-p-\2">\3</a>', s, flags=re.S)
    s = re.sub(r'(<section class="tab"[^>]*?) hidden', r"\1", s)
    s = re.sub(r'<a role="tab" href="#r\d+-p-trace">.*?</a>|<section class="tab"[^>]*id="r\d+-p-trace".*?</section>', "", s, flags=re.S)
    s = re.sub(r'<span class="fs">.*?</span>', "", s, count=1, flags=re.S)
    if len(names) > 1:  # 대상 고르기: select 대신 링크
        pick = "".join(f'<a href="#r{k}-p-sum"' + (' class="on"' if k == i else "") + f">{html.escape(n)}</a>" for k, n in enumerate(names))
        s = s.replace(f'<span id="r{i}-pick">', f'<span class="pk">{pick}', 1)
    return f'<div class="pg" id="r{i}">{s}</div>'


def static_block(results: list[dict]) -> str:
    """스크립트 없이 보이는 판 (<div id="nojs">…). Edge 가 없거나 못 그리면 RuntimeError."""
    if not edge():
        raise RuntimeError("Edge 가 없어 스크립트 없는 판을 만들 수 없음")
    work = Path(tempfile.mkdtemp(prefix="static-"))
    names = [r["zip"].rsplit(".", 1)[0] for r in results]
    try:
        pages = []
        for i, r in enumerate(results):
            p = work / f"one_{i}.html"
            p.write_text(zipaudit.render(r), encoding="utf-8")
            pages.append(_page(_dump(p, work), i, names))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    on = ",".join(f'.pg:has(#r{i}-p-{k}:target) a[href="#r{i}-p-{k}"]' for i in range(len(results))
                  for k in ("sum", "map", "api", "todo", "chk", "law", "sbom"))
    css = ("body.nojs>.top,body.nojs>#rep{display:none}#nojs .pg,#nojs section.tab{display:none}"
           "#nojs .pg:has(:target),#nojs:not(:has(:target)) #r0{display:block}"
           "#nojs section.tab:target,#nojs .pg:not(:has(section.tab:target)) section[id$='-p-sum']{display:block}"
           "#nojs section.tab{scroll-margin-top:100vh}#nojs .top{position:static}#nojs .ck,#nojs .rx::before{display:none}"
           "#nojs nav.tabs{overflow-x:auto;flex-wrap:nowrap}#nojs a[role=tab]{white-space:nowrap;text-decoration:none;color:var(--muted);padding:10px 14px;border-bottom:2px solid transparent}"
           "#nojs .pg:not(:has(section.tab:target)) a[href$='-p-sum'][role=tab]," + on + "{color:var(--ink);border-bottom-color:var(--acc)}"
           "#nojs .pk a{margin-left:8px;padding:3px 9px;border:1px solid var(--line);border-radius:6px;color:var(--ink);text-decoration:none;font-size:13px}#nojs .pk a.on{border-color:var(--acc);color:var(--acc)}"
           "#nojs .box{overflow-x:auto}")
    return f'<style>{css}</style><div id="nojs">{"".join(pages)}</div>'


def embed(page: str, results: list[dict]) -> str:
    """JS 진단서 HTML 에 스크립트 없는 판을 넣는다. 스크립트가 돌면 첫 줄에서 지운다."""
    page = page.replace("<body>", f'<body class="nojs">{static_block(results)}', 1)
    return page.replace("<script>", "<script>document.getElementById('nojs')?.remove();document.body.classList.remove('nojs');", 1)


def build(results: list[dict], out: Path, title: str = "소스 코드 보안 진단서") -> Path:
    out.write_text(embed(zipaudit.render(results if len(results) > 1 else results[0]), results), encoding="utf-8")
    return out
