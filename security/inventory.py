"""자산 목록 (Hub 필수) — 서비스별 API · 포트 · 외부로 나가는 주소.

포트는 둘 다 본다: 코드·설정에 적힌 포트(정적) × 이 PC 에서 실제로 LISTEN 중인 포트(netstat, 읽기 전용).
코드에만 있으면 '닫힘', 열려 있는데 어느 코드에도 없으면 '출처 모름' 으로 표시한다.
"""
from __future__ import annotations

import html
import re
import subprocess
from pathlib import Path

from .walk import iter_files

PORT_RX = re.compile(r"""(?:--port[ =]|\bport\s*[=:]\s*["']?|\.listen\(\s*|^\s*-\s*["']?(?:[\d.]+:(?=\d+:))?(?=\d+:\d))(\d{2,5})\b""", re.I)
# shortcut: compose 는 '- "호스트:컨테이너"' 줄만 본다 (긴 문법 target/published 는 못 봄)
BIND_ALL = re.compile(r"0\.0\.0\.0|::(?!\w)")
EXT = (".py", ".js", ".ts", ".mjs", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".sh", ".ps1", ".bat", ".example", "Dockerfile")


def code_ports(root: Path) -> list[dict]:
    out, seen = [], set()
    for path, rel in iter_files(root, EXT):
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for i, s in enumerate(lines, 1):
            for m in PORT_RX.finditer(s):
                port = int(m.group(1))
                if not 1 <= port <= 65535 or (port, rel) in seen:
                    continue
                seen.add((port, rel))
                out.append({"port": port, "file": rel, "line": i, "all": bool(BIND_ALL.search(s)), "text": s.strip()[:160]})
    return out


def listening() -> dict[int, list[str]]:
    """이 PC 의 LISTEN 포트 → 바인딩 주소. netstat 은 Windows · Linux 공통으로 있다."""
    try:
        txt = subprocess.run(["netstat", "-an"], capture_output=True, text=True, timeout=20, errors="ignore").stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    out: dict[int, list[str]] = {}
    for ln in txt.splitlines():
        p = ln.split()
        if len(p) < 4 or not p[0].lower().startswith("tcp") or "LISTEN" not in ln.upper():
            continue
        local = next((x for x in p[1:] if ":" in x or "." in x and x.rsplit(".", 1)[-1].isdigit()), "")
        addr, _, port = local.rpartition(":") if ":" in local else local.rpartition(".")
        if port.isdigit():
            out.setdefault(int(port), []).append(addr)
    return out


def collect(targets: dict[str, Path], live: dict[int, list[str]] | None = None) -> dict:
    from .zipaudit import extract_api
    from . import apireg
    reg = apireg.load(apireg.REG)  # 진단기가 매긴 API 번호(API-001)와 묶음 내부 포트. 아직 진단 안 한 API 는 번호 없음
    gport = {g["gid"]: g["port"] for g in reg["groups"].values()}
    live = listening() if live is None else live
    svcs, known = {}, set()
    for name, root in targets.items():
        api, hosts, langs = extract_api(root)
        ports = code_ports(root)
        for p in ports:
            known.add(p["port"])
            p["live"] = live.get(p["port"])
        rows = []
        for a in api:
            e = reg["apis"].get(f"{name}|{a['method']}|{a['path']}", {})
            rows.append({"method": a["method"], "path": a["path"], "auth": a.get("auth") == "인증 흔적",
                         "file": a["file"], "line": a["line"], "kind": apireg.kind(a),
                         "id": e.get("id"), "gid": e.get("gid"), "iport": gport.get(e.get("gid"))})
        svcs[name] = {"api": rows,
                      "ports": ports, "outbound": hosts, "langs": langs}
    return {"services": svcs, "unknown": {p: a for p, a in sorted(live.items()) if p not in known and p < 49152}}   # 49152 이상은 OS 임시 포트


def _e(s) -> str:
    return html.escape(str(s if s is not None else ""))


def render(inv: dict) -> str:
    """JS 없는 HTML — 폰 · 카톡 · 노안 확대에서도 보이게 표 대신 줄글 카드."""
    rows = []
    for name, s in inv["services"].items():
        noauth = [a for a in s["api"] if a["method"] in ("POST", "PUT", "PATCH", "DELETE") and not a.get("auth")]
        ports = "".join(
            f'<li><b>{p["port"]}</b> <span class="{"on" if p["live"] else "off"}">{"열림 " + _e(", ".join(p["live"])) if p["live"] else "닫힘"}</span>'
            f'{" <span class=w>모든 주소 바인딩</span>" if p["all"] or any(a in ("0.0.0.0", "[::]", "*") for a in p["live"] or []) else ""}'
            f'<small>{_e(p["file"])}:{p["line"]}</small></li>' for p in s["ports"]) or "<li>코드에 적힌 포트 없음</li>"
        apis = "".join(f'<li>{"<b>" + _e(a["id"]) + "</b> " if a.get("id") else ""}<code>{_e(a["method"])}</code> {_e(a["path"])} '
                       f'<span class="{"on" if a.get("auth") else "w"}">{"인증" if a.get("auth") else "인증 흔적 없음"}</span>'
                       f'<small>{_e(a["file"])}:{a["line"]}</small></li>' for a in s["api"]) or "<li>찾은 API 없음</li>"
        outs = "".join(f"<li>{_e(h)}</li>" for h in s["outbound"]) or "<li>없음</li>"
        rows.append(f'<section><h2>{_e(name)}</h2><p class=k>API {len(s["api"])} · 무인증 쓰기 {len(noauth)} · 포트 {len(s["ports"])}'
                    f' · 외부 주소 {len(s["outbound"])}</p><h3>포트</h3><ul>{ports}</ul>'
                    f'<details><summary>API {len(s["api"])}개</summary><ul>{apis}</ul></details>'
                    f'<details><summary>외부로 나가는 주소</summary><ul>{outs}</ul></details></section>')
    unk = "".join(f'<li><b>{p}</b> {_e(", ".join(a))}</li>' for p, a in inv["unknown"].items())
    return f"""<!DOCTYPE html><html lang=ko><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>자산 목록</title><style>
:root{{--bg:#141517;--pn:#1b1c20;--ln:#2c2e34;--ink:#d9dbe0;--mu:#7d828d;--ac:#7aa2c7;--w:#d9a35b}}
html{{-webkit-text-size-adjust:100%;text-size-adjust:100%}}body{{margin:0;background:var(--bg);color:var(--ink);font:17px/1.6 system-ui,"Malgun Gothic",sans-serif;padding:16px;max-width:960px;margin:auto}}
h1{{font-size:1.4em}}h2{{margin:0;color:var(--ac);font-size:1.25em}}h3{{font-size:1em;color:var(--mu);margin:12px 0 4px}}
section{{background:var(--pn);border:1px solid var(--ln);border-radius:10px;padding:14px 16px;margin:14px 0}}
ul{{margin:0;padding-left:1.1em}}li{{margin:4px 0;overflow-wrap:anywhere}}small{{display:block;color:var(--mu);font-size:.85em}}
.k{{color:var(--mu);margin:4px 0}}.on{{color:var(--ac)}}.off{{color:var(--mu)}}.w{{color:var(--w)}}code{{color:var(--ac)}}
summary{{cursor:pointer;padding:6px 0;color:var(--ink)}}</style></head><body>
<h1>자산 목록 — API · 포트</h1><p class=k>포트: 코드에 적힌 것 × 이 PC 에서 실제 열린 것. '닫힘' = 코드에만 있음.</p>
{''.join(rows)}<section><h2>출처 모름 (열려 있지만 어느 코드에도 없음)</h2><ul>{unk or "<li>없음</li>"}</ul></section></body></html>"""


STORE_RX = [("SQLite", re.compile(r"\bsqlite3\b|aiosqlite|sqlite:///")), ("PostgreSQL", re.compile(r"psycopg|asyncpg|postgres(?:ql)?://")),
            ("MySQL", re.compile(r"pymysql|mysqlclient|mysql(?:\+\w+)?://|mysql2")), ("Redis", re.compile(r"\bredis\b", re.I)),
            ("MongoDB", re.compile(r"pymongo|mongodb(?:\+srv)?://|mongoose")), ("Oracle", re.compile(r"cx_Oracle|oracledb"))]


def stores(root: Path) -> list[dict]:
    """코드가 쓰는 DB · 캐시 종류 (처음 나온 위치 하나씩)."""
    out: dict[str, dict] = {}
    for path, rel in iter_files(root, (".py", ".js", ".ts", ".mjs", ".toml", ".yml", ".yaml", ".example")):
        try:
            txt = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for kind, rx in STORE_RX:
            if kind not in out and (m := rx.search(txt)):
                out[kind] = {"kind": kind, "file": rel, "line": txt.count("\n", 0, m.start()) + 1}
    return list(out.values())
