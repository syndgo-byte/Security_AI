"""압축 파일(소스 코드 묶음) 정적 진단(SAST) + 선택: 동적 진단(DAST) → 진단서 HTML 한 장.

python -m security audit-zip 코드.zip [-o 진단서.html] [--offline] [--url 이름=http://10.0.0.5:8000 ...]
- --url 을 주면 이미 실행 중인 서비스에 읽기 요청만 보내 실제 응답과 맞춰 본다 (dast.py).
- 압축 안의 코드는 **읽기만** 한다. 설치·실행·import 하지 않는다 (백도어·악성 코드 대비).
- 판정: 법령·KISA 조항표(ops/compliance) × 기존 진단기 6종(sast·secrets·config·hardening·legal·deps) 발견.
- 테스트를 돌릴 수 없으니 '양호' = "해당 규칙으로 찾은 것 없음" 이다 (장치가 있다는 증명은 아님).
"""
from __future__ import annotations

import datetime
import json
import re
import shutil
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath

from . import apireg, inventory, checklist, dast, engine, ossscan, proxyconf, report_xlsx
from .walk import iter_files

MAX_TOTAL = 500 * 1024 * 1024  # 압축 해제 총량 (압축 폭탄 방지)
MAX_FILES = 50_000
DO_METHOD = re.compile(r"def\s+do_(GET|POST|PUT|PATCH|DELETE)\s*\(")
PATH_CMP = re.compile(r"\b\w*path\s*(?:==|in\b|\.startswith\s*\()\s*(.*)")
GATE = re.compile(r"=\s*\w*(get_user|current_user|session_user|verify_token)\w*\s*\(")
GLOBAL_AUTH = re.compile(r"@\w+\.middleware\(\s*[\"']http|\.before_request\b|add_middleware\(\s*\w*(Auth|Login)")
PUBLIC_RX = re.compile(r"(?i)\b\w*public\w*\s*=\s*[{(\[]([^})\]]*)", re.S)
DEP_FILES = ("requirements.txt", "pyproject.toml", "package.json", "pom.xml", "build.gradle", "go.mod", "Gemfile", "composer.json")
LANG = {".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".java": "Java",
        ".kt": "Kotlin", ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".html": "HTML", ".vue": "Vue", ".sql": "SQL"}
SEV_RANK = {"critical": 3, "high": 3, "medium": 2, "low": 1}

# 라우트 선언 (정적 추출): FastAPI/Flask · Express · Spring · Django
ROUTE_RES = [
    re.compile(r"@(\w+)\.(get|post|put|patch|delete)\(\s*['\"]([^'\"]*)"),                      # FastAPI · Flask 2
    re.compile(r"@(\w+)\.(?:api_)?route\(\s*['\"]([^'\"]+)['\"](?:.*methods\s*=\s*\[([^\]]*)\])?"),  # Flask · FastAPI api_route
    re.compile(r"\b(?:app|router|server)\.(get|post|put|patch|delete)\(\s*['\"`]([^'\"`]+)"),     # Express · Koa
    re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*)?['\"]([^'\"]*)"),  # Spring
    re.compile(r"\b(?:re_)?path\(\s*r?['\"]([^'\"]*)['\"]\s*,"),                                  # Django urls
]
OUT_RE = re.compile(r"https?://([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})")
ROUTER_PREFIX = re.compile(r"^(\w+)\s*=\s*APIRouter\([^)]*prefix\s*=\s*['\"]([^'\"]+)", re.M)
INCLUDE_PREFIX = re.compile(r"include_router\(\s*(\w+)\.\w+[^)]*prefix\s*=\s*['\"]([^'\"]+)")
DEF_RX = re.compile(r"\b(?:def|function)\s+(\w+)")
DEP_ALIAS = re.compile(r"^([A-Za-z_][\w, ]*?)\s*=\s*(.*\b(?:Depends|require\w*|auth\w*|login_required)\(.*)$", re.M)
def global_auth(text: str) -> bool:
    """파일 전체에 걸린 로그인 미들웨어인지. 미들웨어 본문 안에 401 · 로그인 이동이 있어야 인정 (CSRF · 헤더 미들웨어는 아님)."""
    for m in GLOBAL_AUTH.finditer(text):
        if m.group(1):
            return True  # add_middleware(AuthX…)
        body = re.split(r"\n(?=[@\w])", text[m.end():], maxsplit=2)  # [데코레이터 줄 나머지, def + 들여쓴 본문, 나머지]
        if len(body) > 1 and re.search(r"\b401\b|Redirect\w*\([^)]*login", body[1], re.I):
            return True
    return False


AUTH_HINT = re.compile(r"Depends\(\s*\w*(auth|user|login|admin|require)\w*|=\s*(?:\w+\.)?require\w*\(|login_required|@Secured|@PreAuthorize|isAuthenticated|requireAuth", re.I)


def safe_extract(zpath: Path, dest: Path) -> int:
    """zip slip · 절대 경로 · 심볼릭 링크 · 압축 폭탄을 막고 푼다. 푼 파일 수를 돌려준다."""
    total = n = 0
    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            name = info.filename.replace("\\", "/")
            parts = PurePosixPath(name).parts
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in parts:
                raise ValueError(f"위험한 경로: {info.filename}")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                continue  # 심볼릭 링크는 풀지 않음
            if info.is_dir():
                continue
            total += info.file_size
            n += 1
            if total > MAX_TOTAL or n > MAX_FILES:
                raise ValueError("압축이 너무 큼 (해제 500MB · 5만 파일 한도)")
            out = dest.joinpath(*parts)
            out.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(out, "wb") as dst:
                shutil.copyfileobj(src, dst)
    return n


def find_services(root: Path, top: str = "") -> dict[str, Path]:
    """의존성 파일이 있는 폴더 = 서비스. 겹치면 가장 바깥 것. 없으면 전체를 하나로."""
    found = sorted({p.parent for p, _ in iter_files(root, DEP_FILES)}, key=lambda p: len(p.parts))
    roots: list[Path] = []
    for d in found:
        if not any(d == r or r in d.parents for r in roots):
            roots.append(d)
    if not roots:
        return {top or root.name or "code": root}
    names = Counter()
    out = {}
    for d in roots:
        nm = d.name if d != root else (top or root.name or "code")
        names[nm] += 1
        out[nm if names[nm] == 1 else f"{nm}-{names[nm]}"] = d
    return out


def api_name(lines: list[str], i: int, end: int) -> str:
    """API 이름: 함수 설명(docstring) 첫 줄, 없으면 함수 이름."""
    for k in range(i, min(len(lines), end + 1)):
        if m := DEF_RX.search(lines[k]):
            doc = lines[end].strip() if end < len(lines) else ""
            if doc[:3] in ('"""', "'''") and doc.strip("\"' ."):
                return doc.strip("\"' ").rstrip(".")[:40]
            return m.group(1)
    return ""


def extract_api(root: Path) -> tuple[list[dict], list[str], dict]:
    api, hosts, langs = [], Counter(), Counter()
    # shortcut: include_router 접두사는 모듈 파일 이름으로만 맞춘다, 같은 이름 모듈이 여러 개면 틀릴 수 있음
    inc = {m: px for p, _ in iter_files(root, (".py",)) for m, px in INCLUDE_PREFIX.findall(p.read_text(encoding="utf-8", errors="replace"))}
    for p, rel in iter_files(root):
        if p.suffix.lower() in LANG:
            langs[LANG[p.suffix.lower()]] += 1
        if p.suffix.lower() not in (".py", ".js", ".ts", ".mjs", ".java", ".kt"):
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        pre = dict(ROUTER_PREFIX.findall(text))
        alias = [n.strip() for a, d in DEP_ALIAS.findall(text) if re.search(r"Depends|require|auth|login", d, re.I) for n in a.split(",") if n.strip()]
        auth_rx = re.compile(AUTH_HINT.pattern + (r"|=\s*(" + "|".join(alias) + r")\b" if alias else ""), re.I)
        is_test = any(x.startswith("test") for x in PurePosixPath(rel).parts)
        # 파일 전체에 걸린 로그인 미들웨어(FastAPI middleware · Flask before_request) — PUBLIC* 목록에 든 경로만 예외
        glob_auth = global_auth(text)
        public = [x for blk in PUBLIC_RX.findall(text) for x in re.findall(r"[\"']([^\"']+)[\"']", blk)]
        do_m = ""
        for i, l in enumerate(lines):
            if m := DO_METHOD.search(l):  # http.server: def do_GET 안의 path == '/x' · in ('/a', '/b') 비교
                do_m, gate = m.group(1), False
            elif do_m and GATE.search(l) and "401" in "".join(lines[i: i + 4]):
                gate = True  # 메서드 중간의 토큰 확인 + 401 반환 — 이후 분기는 모두 보호됨
            elif do_m and (m := PATH_CMP.search(l)):
                near = "\n".join(lines[max(0, i - 2): i + 4]) + ("\nlogin_required" if gate else "")
                for path in dict.fromkeys(x for x in re.findall(r"['\"](/[^'\"]*)['\"]", m.group(1))):
                    api.append({"method": do_m, "path": path, "file": rel, "line": i + 1,
                                "auth": "인증 흔적" if auth_rx.search(near) else "확인 안 됨"})
            if not is_test:
                hosts.update(h for h in OUT_RE.findall(l) if not re.match(r"(localhost|127\.|example\.|www\.w3\.org)", h))
            for rx in ROUTE_RES:
                m = rx.search(l)
                if not m:
                    continue
                g = m.groups()
                if rx is ROUTE_RES[0]:
                    meths, path = [g[1]], (inc.get(p.stem, "") + pre.get(g[0], "") + g[2]) or "/"
                elif rx is ROUTE_RES[1]:
                    meths = re.findall(r"[A-Za-z]+", g[2] or "GET") or ["GET"]
                    path = inc.get(p.stem, "") + pre.get(g[0], "") + g[1]
                elif rx is ROUTE_RES[4]:
                    meths, path = ["ANY"], "/" + g[0].lstrip("^").rstrip("$")
                else:
                    meths = [g[0].upper().replace("REQUEST", "ANY")]
                    path = g[1] or "/"
                end = i + 4
                if p.suffix == ".py":  # 인자가 여러 줄인 def 는 머리(…):) 끝까지 본다
                    end = next((k + 1 for k in range(i + 1, min(len(lines), i + 12)) if lines[k].rstrip().endswith(":")), end)
                near = "\n".join(lines[max(0, i - 2): max(i + 4, end)])
                name = api_name(lines, i, end)
                for mt in meths:
                    api.append({"method": mt.upper(), "path": path, "file": rel, "line": i + 1, "name": name,
                                "auth": "인증 흔적" if auth_rx.search(near) or (glob_auth and not any(path == x or (x.endswith("/") and path.startswith(x)) for x in public))
                                else "확인 안 됨"})
                break
    return api, [h for h, _ in hosts.most_common(12)], dict(langs.most_common())


def snippet(root: Path, rel: str, line: int, ctx: int = 2) -> str:
    try:
        ls = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    a, b = max(0, line - 1 - ctx), min(len(ls), line + ctx)
    return "\n".join(f"{n + 1:>5}  {ls[n][:240]}" for n in range(a, b))


COMMENT = ("#", "//", "*", '"""', "'''", "<!--")


def find_guards(root: Path) -> dict[str, dict]:
    """양호 근거: 항목별 보호 코드 위치 (최대 3곳 + 총 개수). 읽기만 한다."""
    pats = {k: (re.compile(rx, re.I | re.M), ext) for k, (rx, ext, _) in checklist.GUARD.items()}
    out = {k: {"n": 0, "locs": []} for k in pats}
    for path, rel in iter_files(root):
        names = [k for k, (_, ext) in pats.items() if path.suffix.lower() in ext or path.name in ext]
        if not names:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        for k in names:
            seen = set()
            for m in pats[k][0].finditer(text):
                ln = text.count("\n", 0, m.start()) + 1
                src = lines[ln - 1].strip() if ln <= len(lines) else ""
                # 주석 · 설명 문자열은 보호 코드가 아님
                if ln in seen or src.startswith(COMMENT):
                    continue
                seen.add(ln)
                g = out[k]
                g["n"] += 1
                if len(g["locs"]) < 3:
                    g["locs"].append({"file": rel, "line": ln, "code": snippet(root, rel, ln, 1)})
    return out


def load_clauses():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "compliance"))
    from ops_compliance.clauses import CLAUSES, LAWS  # noqa: E402
    return CLAUSES, LAWS


def _cell(rules: list[str], fs: list[dict], empty: str) -> list:
    hit = [f for f in fs if f["rule"] in rules]
    if not rules:
        return ["na", empty, []]
    if not hit:
        return ["ok", f"규칙 {len(rules)}개로 찾은 것 없음", []]
    top = max(SEV_RANK.get(f["severity"], 1) for f in hit)
    return ["bad" if top >= 3 else "mid", " · ".join(dict.fromkeys(f["title"] for f in hit))[:160], hit[:8]]


def judge(clauses, laws, per: dict[str, list[dict]], dper: dict[str, dict] | None = None) -> list[dict]:
    """칸 = [판정, 요약, 발견] (SAST). DAST 를 돌린 서비스는 뒤에 [판정, 요약, 발견, 불일치] 를 더 붙인다."""
    rows = []
    for c in clauses:
        drules = dast.rules_for(c)
        srules = [r for r in c["rules"] if r not in drules]
        cells = []
        for svc, fs in per.items():
            cell = _cell(srules, fs, "자동 판정 규칙 없음 (수동 확인)" if not drules else "코드로 볼 규칙 없음")
            d = (dper or {}).get(svc)
            if d is not None:
                dc = ["na", d["error"], []] if d["error"] else _cell(drules, d["findings"], "실제 응답으로 볼 규칙 없음")
                cell += dc + [cell[0] == "ok" and dc[0] in ("bad", "mid")]
            cells.append(cell)
        rows.append({"law": c["law"], "article": c["article"], "title": c.get("title", ""), "rules": srules, "drules": drules,
                     "basis": laws[c["law"]]["basis"], "cells": cells})
    return rows


def map_urls(urls: list[str], names: list[str]) -> dict[str, str]:
    """'이름=주소' 또는 서비스가 하나일 때 '주소'."""
    out = {}
    for u in urls or []:
        name, _, url = u.partition("=") if re.match(r"^[\w.\-]+=https?://", u) else ("", "", u)
        if not re.match(r"^https?://", url):
            raise ValueError(f"주소는 http:// 또는 https:// 로 시작해야 함: {u}")
        if not name:
            if len(names) != 1:
                raise ValueError(f"서비스가 여러 개라 '이름=주소' 로 지정해야 함 (서비스: {', '.join(names)})")
            name = names[0]
        if name not in names:
            raise ValueError(f"없는 서비스 이름: {name} (서비스: {', '.join(names)})")
        out[name] = url
    return out


class Job:
    """진단 한 건을 단계별로: 구조(API·포트) → 정적 분석 → 동적 분석. 압축은 임시 폴더에 풀고, 폴더는 그 자리에서 읽기만."""

    def __init__(self, src: Path):
        self.src, self.tmp = Path(src), None
        if self.src.is_dir():
            base, self.files = self.src, sum(1 for _ in iter_files(self.src))
        else:
            self.tmp = Path(tempfile.mkdtemp(prefix="zipaudit-"))
            self.files = safe_extract(self.src, self.tmp)
            kids = list(self.tmp.iterdir())  # 최상위 폴더 하나로 감싼 압축은 그 안을 기준으로
            base = kids[0] if len(kids) == 1 and kids[0].is_dir() else self.tmp
        self.base = base
        self.svcs = find_services(base, base.name if base != self.tmp else self.src.stem)
        self.info, self.per, self.sast, self.dper = {}, {}, [], {}

    def structure(self) -> dict:
        base = self.base
        for name, root in self.svcs.items():
            api, hosts, langs = extract_api(root)
            for a in api:
                a["code"] = snippet(root, a["file"], a["line"], 3)
            self.info[name] = {"dir": root.relative_to(base).as_posix().replace(".", "(최상위)", 1) if root == base else root.relative_to(base).as_posix(), "api": api, "outbound": hosts, "langs": langs,
                               "deps": [p.name for p in root.iterdir() if p.name in DEP_FILES], "guards": find_guards(root),
                               "ports": inventory.code_ports(root), "stores": inventory.stores(root)}
        return self.info

    def static(self, offline: bool = True) -> list[dict]:
        for name, root in self.svcs.items():
            fs = [f.to_dict() for f in engine.scan_service(name, root, offline)]
            tf, tnotes = ossscan.run(name, root)
            fs += tf
            for f in fs:
                f["code"] = snippet(root, f["file"], f["line"]) if f.get("line") else ""
            self.per[name] = fs
            self.info[name]["tools"] = tnotes
        self.sast = checklist.sast_items(self.per, self.info)
        return self.sast

    def dynamic(self, urls: dict[str, str], passive: bool = False) -> dict:
        self.dper = {n: dast.run(n, u, self.info[n]["api"], passive) for n, u in urls.items()}
        return self.dper

    def todo(self) -> list[dict]:
        return checklist.todo(self.sast, self.dper, list(self.per))

    def close(self):
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)


def audit(zpath: Path, offline: bool = False, urls: list[str] | None = None, passive: bool = False, reg: Path | None = None) -> dict:
    """reg 를 주면 API 번호표(apireg)에 번호를 매기고 저장한다 (진단기 창 · 명령줄). 테스트는 임시 경로."""
    j = Job(zpath)
    try:
        j.structure()
        j.static(offline)
        j.dynamic(map_urls(urls, list(j.svcs)), passive)
        return pack(j, offline, reg)
    finally:
        j.close()


def pack(j: Job, offline: bool, reg: Path | None = None) -> dict:
    """진단서 한 장에 들어갈 데이터. 압축을 풀어 둔 폴더가 남아 있을 때 부를 것 (부품 목록을 다시 읽음)."""
    clauses, laws = load_clauses()
    r = {"zip": j.src.name, "files": j.files, "offline": offline, "services": j.info, "findings": j.per,
         "dast": j.dper, "sast": j.sast, "todo": j.todo(), "diag": judge(clauses, laws, j.per, j.dper),
         "sbom": {n: report_xlsx.sbom_rows(root, j.per.get(n, []), offline) for n, root in j.svcs.items()},
         "groups": [], "proxy": {}, "reg": {},
         "when": datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9))).strftime("%Y-%m-%d %H:%M")}
    if reg:
        full = apireg.assign(j.info, reg)
        r["groups"] = [g for g in full["groups"].values() if g["svc"] in j.info]
        r["reg"] = {k: e for k, e in full["apis"].items() if e["svc"] in j.info}
        for n, s in j.info.items():
            try:
                r["proxy"][n] = proxyconf.nginx(full, n, s["ports"][0]["port"] if s["ports"] else 8000)
            except ValueError:
                pass  # API 가 없는 서비스
    return r


def render(result: dict | list) -> str:
    tpl = (Path(__file__).resolve().parent / "zipaudit_tpl.html").read_text(encoding="utf-8")
    data = json.dumps(result, ensure_ascii=False).replace("</", "<\\/")
    return tpl.replace("__DATA__", data)


def load_reports(paths: list[str]) -> list[dict]:
    """진단서 HTML 안에 든 결과 데이터를 꺼낸다 (다시 진단하지 않음)."""
    rs = []
    for p in paths:
        t = Path(p).read_text(encoding="utf-8")
        m = re.search(r"const (?:R|DATA)=", t)
        if not m:
            raise ValueError(f"진단서가 아님: {p}")
        d = json.JSONDecoder().raw_decode(t, m.end())[0]  # 뒤에 이어진 JS 는 무시
        rs += d if isinstance(d, list) else [d]
    return rs


def merge(paths: list[str], out: str) -> int:
    """진단서 HTML 여러 개 → 탭으로 고르는 한 파일."""
    try:
        rs = load_reports(paths)
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    Path(out).write_text(render(rs), encoding="utf-8")
    print(f"진단서 {len(rs)}개 → {out}")
    return 0


def main(zip_path: str, out: str | None, offline: bool, urls: list[str] | None = None, passive: bool = False, ai: bool = False, host_pkgs: str | None = None) -> int:
    z = Path(zip_path)
    if not zipfile.is_zipfile(z):
        print(f"zip 파일이 아님: {z}", file=sys.stderr)
        return 2
    try:
        r = audit(z, offline, urls, passive, apireg.REG)
        if host_pkgs:
            from . import hostpkgs
            r["host"] = hostpkgs.scan(Path(host_pkgs).read_text(encoding="utf-8", errors="replace"))
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 2
    if ai:
        from .ai import gate
        try:
            print(f"사내 AI 의견 {gate.opinions(r['todo'])}건" if gate.state().get("open") else "사내 AI 통로가 닫혀 있어 규칙 판정만")
        except Exception as e:  # AI 가 실패해도 규칙 판정 진단서는 낸다
            print(f"사내 AI 실패, 규칙 판정만: {e}", file=sys.stderr)
    o = Path(out) if out else z.with_name(z.stem + "_진단서.html")
    o.write_text(render(r), encoding="utf-8")
    bad = sum(1 for row in r["diag"] for c in row["cells"] if c[0] == "bad")
    diff = sum(1 for row in r["diag"] for c in row["cells"] if len(c) > 3 and c[6])
    dast_s = f" · 동적 {len(r['dast'])}곳 · 불일치 {diff}칸" if r["dast"] else ""
    print(f"진단서: {o} | 서비스 {len(r['services'])} · API {sum(len(s['api']) for s in r['services'].values())} · 취약 {bad}칸{dast_s}")
    return 0
