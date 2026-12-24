"""동적 진단(DAST) — 폐쇄망 안에서 이미 실행 중인 서비스에 GET 요청만 보낸다.

- 코드를 실행하지 않는다. 서비스는 담당자가 띄우고 주소만 --url 로 받는다. 요청은 받은 주소에만 보낸다.
- 쓰기 요청(POST·PUT·PATCH·DELETE) · 로그인 시도는 보내지 않는다.
- 기본으로 공격 문자열(따옴표 · 스크립트 표식 · ../)을 넣은 GET 을 보낸다. 데이터는 안 바뀌지만 로그에 공격 시도로 남는다.
  --passive 면 이 요청은 뺀다.
- 항목마다 보낸 요청과 받은 응답을 남겨 진단서에 근거로 보여준다.
"""
from __future__ import annotations

from collections import Counter

import re
from urllib.parse import quote, unquote, urljoin, urlsplit

from . import checklist
from .findings import Finding, Fix
from .scanners import web

MAX_REQ = 400  # 서비스 하나당 요청 한도
LEAK = re.compile(r"Traceback \(most recent call last\)|File \"[^\"]+\.py\", line \d+|at [\w.$]+\(\w+\.java:\d+\)"
                  r"|node_modules/|Werkzeug Debugger|Microsoft OLE DB", re.I)
DBERR = re.compile(r"SQLSTATE\[|sqlite3\.\w*Error|OperationalError|ProgrammingError|syntax error at or near|near \"[^\"]*\": syntax error"
                   r"|You have an error in your SQL syntax|ORA-\d{5}|unterminated quoted string|PSQLException|SQLSyntaxErrorException", re.I)
VAR = re.compile(r"\{[^}]+\}|<(?:\w+:)?\w+>|(?<=/):\w+|\(\?P<\w+>[^)]*\)")
XSS_MARK = "zqx7\"'><svg onload=zqx7>"
TRAV = [("..%2F" * 6 + "etc%2Fpasswd", re.compile(r"root:[^:\n]*:0:0:")),
        ("..%5C" * 6 + "windows%5Cwin.ini", re.compile(r"\[fonts\]|for 16-bit app support", re.I))]
ADMIN = ["admin", "admin/", "manager", "console", "actuator", "phpmyadmin/", "adminer.php"]
DIRS = ["static/", "uploads/", "files/", "media/"]
DOCS = [("docs", "swagger"), ("redoc", "redoc"), ("openapi.json", '"openapi"'), ("swagger-ui.html", "swagger"), ("v3/api-docs", '"openapi"')]
# 차용: dynamic-immunity (Apache-2.0, github.com/dkssudgo112/dynamic-immunity) immune/drill.py · immune/arena.py
# 막힌 공격 문자열을 모양만 바꾼 변형. 입력은 원문, 출력은 주소에 넣을 인코딩된 문자열
EVADE = {"2중 인코딩": lambda p: quote(quote(p, safe=""), safe=""),
         "대소문자 섞기": lambda p: quote("".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(p)), safe=""),
         "전각 문자": lambda p: quote("".join(chr(ord(c) + 0xFEE0) if c in "'\"<>/." else c for c in p), safe=""),
         "공백→/**/": lambda p: quote(re.sub(r"\s+", "/**/", p), safe=""),
         "....// 겹치기": lambda p: quote(p.replace("../", "....//").replace("..\\", "....\\\\"), safe=""),
         "%2e 점": lambda p: quote(p, safe="").replace(".", "%2e")}
# 같은 API 를 다르게 적은 주소. 라우터는 같은 곳으로 보내는데 인증 검사가 문자열 비교면 빠진다
SPELL = {"끝 /": lambda p: p + "/", "//": lambda p: p[:p.rfind("/")] + "/" + p[p.rfind("/"):],
         "/%2e/": lambda p: p[:p.rfind("/")] + "/%2e" + p[p.rfind("/"):], "대문자": lambda p: p[:p.rfind("/") + 1] + p[p.rfind("/") + 1:].upper(),
         ";v=1": lambda p: p + ";v=1", ".json": lambda p: p + ".json",
         "첫 글자 %인코딩": lambda p: p[:p.rfind("/") + 1] + "%{:02x}".format(ord(p[p.rfind("/") + 1])) + p[p.rfind("/") + 2:] if p[p.rfind("/") + 1:] else p}
FILTERED = (400, 403, 406, 418, 501)  # WAF · 입력 필터가 흔히 주는 차단 응답
SENS = [(".git/config", r"\[core\]", "WEB-EXPOSED-GIT"), ("backup.sql", r"(?i)\b(create table|insert into)\b", "DAST-EXPOSED-FILE"),
        ("db.sql", r"(?i)\b(create table|insert into)\b", "DAST-EXPOSED-FILE"), ("config.php.bak", r"<\?php", "DAST-EXPOSED-FILE"),
        ("actuator/env", r'"propertySources"', "DAST-EXPOSED-FILE"), ("server-status", r"Apache Server Status", "DAST-EXPOSED-FILE"),
        ("web.config", r"<configuration", "DAST-EXPOSED-FILE"), (".DS_Store", r"Bud1", "DAST-EXPOSED-FILE")]
RANK = {"na": 0, "ok": 0, "mid": 1, "bad": 2}
# DAST 전용 규칙 → 종합(법령) 조항. 조항 이름 · 내용에 이 낱말이 있으면 매핑. WEB-* 는 조항표에 이미 있음.
DAST_MAP = {"DAST-AUTH-OPEN": ("인증 없는", "부적절한 인가", "불충분한 인가"), "DAST-ERROR-LEAK": ("오류 메시지",),
            "DAST-SQLI": ("SQL",), "DAST-AUTH-BYPASS": ("인증 없는", "부적절한 인가", "불충분한 인가"),
            "DAST-FILTER-BYPASS": ("SQL", "크로스사이트", "스크립트", "경로 조작"), "DAST-XSS": ("크로스사이트", "스크립트"), "DAST-TRAV": ("경로 조작",), "DAST-ADMIN": ("관리자",)}


class Probe:
    def __init__(self, base: str):
        self.base, self.n, self.fallback = base, 0, None

    def get(self, path: str, headers: dict | None = None) -> dict:
        """요청 하나 → 기록(dict). 실패 · 한도 초과도 기록으로 돌려준다."""
        url = urljoin(self.base, path.lstrip("/"))
        rec = {"req": "GET /" + url[len(self.base):] if url.startswith(self.base) else "GET " + url, "url": url,
               "hdr_sent": headers or {}, "status": 0, "ctype": "", "len": 0, "body": "", "raw": "", "headers": {}}
        if self.n >= MAX_REQ:
            rec["note"] = "요청 한도 초과로 보내지 않음"
            return rec
        self.n += 1
        try:
            st, h, body, _ = web.fetch(url, headers, follow=False, limit=32768)
        except (OSError, ValueError) as e:  # ValueError: 주소에 못 쓰는 글자(http.client.InvalidURL)
            rec["note"] = f"연결 실패: {e}"[:120]
            return rec
        text = body.decode("utf-8", "replace")
        rec.update(status=int(st or 0), ctype=web._h(h, "content-type"), len=len(body), raw=text, headers=h,
                   body=re.sub(r"\s+", " ", text)[:300])
        return rec

    def same_as_fallback(self, rec: dict) -> bool:
        """SPA 처럼 모든 경로에 같은 화면을 주는 서버를 거른다."""
        f = self.fallback
        return f is not None and rec["status"] == f["status"] and rec["raw"][:2000] == f["raw"][:2000]


def fill(path: str, payload: str | None = None) -> str:
    """경로 변수: 첫 번째에 payload(없으면 1), 나머지는 1. Django 정규식 기호는 지운다."""
    first = [True]

    def r(_m):
        v = payload if payload is not None and first[0] else "1"
        first[0] = False
        return v
    return re.sub(r"[\^$]|\(\?:?|\)\??", "", VAR.sub(r, path))


def slim(rec: dict) -> dict:
    keep = ("set-cookie", "server", "x-powered-by", "content-security-policy", "x-frame-options", "x-content-type-options",
            "strict-transport-security", "access-control-allow-origin", "access-control-allow-credentials", "location")
    return {"req": rec["req"], "hdr_sent": rec["hdr_sent"], "status": rec["status"], "ctype": rec["ctype"].split(";")[0],
            "len": rec["len"], "body": rec["body"], "note": rec.get("note", ""),
            "headers": {k: ", ".join(v) for k, v in rec["headers"].items() if k in keep}}


def _verdict(st: int, rec: dict) -> str:
    if st in (401, 403):
        return "차단"
    if 300 <= st < 400:
        return "로그인 이동" if re.search(r"login|signin|auth|sso", ",".join(rec["headers"].get("location", [])), re.I) else "이동"
    if 200 <= st < 300:
        return "열림"
    return {0: rec.get("note") or "연결 실패", 404: "없음", 405: "메서드 불가", 422: "입력 필요"}.get(st, "서버 오류" if st >= 500 else str(st))


def run(svc: str, base: str, api: list[dict], passive: bool = False) -> dict:
    base = base if base.endswith("/") else base + "/"
    pr = Probe(base)
    home = pr.get("")
    if home["status"] == 0:
        for a in api:
            a["dast"] = "연결 실패"
        return {"url": base, "error": home.get("note", "연결 실패"), "items": [], "findings": [], "sent": pr.n, "passive": passive}
    pr.fallback = pr.get("__dast_probe_404__")
    R = {it[4]: {"v": "ok", "why": "", "reqs": [], "hits": [], "evs": []} for it in checklist.DAST}
    findings: list[dict] = []

    def log(key, rec):
        R[key]["reqs"].append(slim(rec))

    def hit(key, v, why, rec, rule=None, sev="medium", title=""):
        it = R[key]
        it["hits"].append(why)
        it["evs"].append({"why": why, "req": rec.get("req", ""), "status": rec.get("status"), "body": str(rec.get("body", ""))[:300]})
        if RANK[v] > RANK[it["v"]] or it["v"] in ("ok", "na"):
            it["v"] = v
        if rule:
            findings.append(_finding(svc, rule, sev, title or why, rec["url"], why, rec["req"]))

    # 1. 첫 화면 헤더 · 쿠키 · 버전 · TLS (기존 웹 점검 함수 재사용)
    for k in ("hdr", "cookie", "ver", "tls"):
        log(k, home)
    hf = web.check_headers(svc, base, home["headers"], home["raw"].encode())
    host = urlsplit(base).hostname or ""
    if base.startswith("https://"):
        hf += web.check_tls(svc, base)
    elif host not in web.LOCAL:
        hf.append(web._f(svc, "WEB-NO-HTTPS", "high", "HTTPS 미사용", base, "주고받는 내용 · 쿠키가 평문으로 오갑니다.", base, "HTTPS 적용"))
    group = {"WEB-HDR-CSP": "hdr", "WEB-HDR-FRAME": "hdr", "WEB-HDR-NOSNIFF": "hdr", "WEB-COOKIE": "cookie", "WEB-HDR-VERSION": "ver",
             "WEB-HDR-HSTS": "tls", "WEB-NO-HTTPS": "tls", "WEB-TLS-INVALID": "tls", "WEB-TLS-EXPIRY": "tls"}
    for f in hf:
        if k := group.get(f.rule):
            hit(k, "bad" if checklist.SEV.get(f.severity, 1) >= 3 else "mid", f"{f.title} — {f.evidence}"[:200], home)
            findings.append(dict(f.to_dict(), src="DAST"))
    if not base.startswith("https://") and host in web.LOCAL:
        R["tls"].update(v="na", why="로컬 주소(localhost)라 평문 여부는 판단하지 않음 — 실제 접속 주소로 다시 진단 필요")
    if not home["headers"].get("set-cookie") and not R["cookie"]["hits"]:
        R["cookie"].update(v="na", why="첫 화면이 쿠키를 주지 않아 판단 불가 (로그인 후 쿠키는 확인 안 함)")

    # 2. CORS
    rec = pr.get("", {"Origin": web.PROBE_ORIGIN})
    log("cors", rec)
    if ",".join(rec["headers"].get("access-control-allow-origin", [])) == web.PROBE_ORIGIN:
        cred = "true" in ",".join(rec["headers"].get("access-control-allow-credentials", [])).lower()
        hit("cors", "bad" if cred else "mid", f"보낸 Origin 을 그대로 허용{' + 인증정보 허용' if cred else ''}", rec,
            "WEB-CORS-CRED" if cred else "WEB-CORS-REFLECT", "high" if cred else "medium")

    # 3. 노출 파일 · 디렉터리 · 문서 · 관리자
    for path, rule, sev, title, real in web.EXPOSED[:2]:
        rec = pr.get(path)
        log("files", rec)
        if rec["status"] == 200 and real(rec["raw"].encode()):
            hit("files", "bad", f"{title}: {path}", rec, rule, sev, title)
    for path, rx, rule in SENS:
        rec = pr.get(path)
        log("files", rec)
        if rec["status"] == 200 and re.search(rx, rec["raw"][:4000]) and not pr.same_as_fallback(rec):
            hit("files", "bad", f"중요 파일 노출: /{path}", rec, rule, "high", "중요 파일 노출")
    for d in DIRS:
        rec = pr.get(d)
        log("files", rec)
        if rec["status"] == 200 and re.search(r"Index of /|Directory listing for", rec["raw"], re.I):
            hit("files", "bad", f"디렉터리 목록 노출: /{d}", rec, "WEB-EXPOSED-GIT", "high", "디렉터리 목록 노출")
    for path, mark in DOCS:
        rec = pr.get(path)
        log("docs", rec)
        if rec["status"] == 200 and mark in rec["raw"][:4000].lower() and not pr.same_as_fallback(rec):
            hit("docs", "mid", f"API 문서 열림: /{path}", rec, "WEB-EXPOSED-OPENAPI", "low", "API 문서 공개")
    for path in ADMIN:
        rec = pr.get(path)
        log("admin", rec)
        if rec["status"] == 200 and not pr.same_as_fallback(rec):
            login = re.search(r"type=[\"']?password", rec["raw"], re.I)
            hit("admin", "mid" if login else "bad", f"/{path} 가 로그인 없이 200{' (로그인 화면)' if login else ''}", rec,
                "DAST-ADMIN", "medium" if login else "high", "관리자 페이지 노출")

    # 4. 인증 · 인가 (SAST 가 찾은 GET API, 경로 변수는 1)
    gets, seen = [a for a in api if a["method"] in ("GET", "ANY")], {}
    for a in api:
        if a["method"] not in ("GET", "ANY"):
            a["dast"] = "보내지 않음 (쓰기 요청)"
    for a in gets:
        p = fill(a["path"])
        if p not in seen:
            seen[p] = pr.get(p)
        rec = seen[p]
        a["status"], a["dast"] = rec["status"], _verdict(rec["status"], rec)
        if a["auth"] == "인증 흔적":
            log("authn", rec)
            if a["dast"] == "열림":
                hit("authn", "bad", f"{a['path']} — 코드({a['file']}:{a['line']})엔 인증이 있는데 인증 없이 {rec['status']}", rec,
                    "DAST-AUTH-OPEN", "high", "코드엔 인증이 있는데 인증 없이 열림")
        elif a["dast"] == "열림" and "json" in rec["ctype"] and rec["len"] > 2 and not re.search(r"health|status|version|ping|ready|live", a["path"], re.I):
            log("authz", rec)
            hit("authz", "mid", f"{a['path']} — 인증 흔적 없이 JSON {rec['len']}바이트 반환 (공개 API 인지 확인)", rec)
    # 4-1. 경로 표기 우회: 막힌 API 를 다른 표기로
    shut = [a for a in gets if a.get("dast") in ("차단", "로그인 이동")][:10]
    for a in shut:
        p = fill(a["path"])
        for name, f in SPELL.items():
            if (q := f(p)) == p:
                continue
            rec = pr.get(q)
            log("pathbyp", rec)
            if 200 <= rec["status"] < 300 and not pr.same_as_fallback(rec):
                hit("pathbyp", "bad", f"{a['path']} 는 {seen[p]['status']} 로 막히는데 '{name}' 표기({q})로 {rec['status']}", rec,
                    "DAST-AUTH-BYPASS", "critical", "주소 표기만 바꾸면 인증 우회")
                break
    if not shut:
        R["pathbyp"].update(v="na", why="401 · 403 · 로그인 이동으로 막힌 GET API 가 없어 시험 대상 없음")
    if not R["authn"]["reqs"]:
        R["authn"].update(v="na", why="코드에서 인증 흔적이 있는 GET API 를 찾지 못해 시험 대상 없음")
    if not R["authz"]["reqs"]:
        R["authz"].update(v="ok", why="인증 흔적 없는 GET API 중 JSON 데이터를 주는 것이 없음")

    # 5. 공격 문자열 (기본 켬)
    targets = [a for a in gets if a["dast"] not in ("없음",) and a["status"]][:40]
    var_t = [a for a in targets if VAR.search(a["path"])]
    if passive:
        for k in ("sqli", "xss", "trav", "evade"):
            R[k].update(v="na", why="--passive 로 공격 문자열 요청을 보내지 않음")
    else:
        # shortcut: 쿼리 이름을 모르니 ?q= 만 넣는다, SAST 에서 함수 인자 이름을 뽑으면 더 정확해짐
        def tries(payload, enc=lambda x: quote(x, safe="")):
            for a in var_t:
                yield a, fill(a["path"], enc(payload))
            for a in targets[:20]:
                yield a, fill(a["path"]) + "?q=" + enc(payload)
        DET = {"sqli": lambda r: DBERR.search(r["raw"]), "trav": lambda r: any(rx.search(r["raw"]) for _, rx in TRAV),
               "xss": lambda r: "html" in r["ctype"] and re.search(r"<svg onload=zqx7>", r["raw"], re.I)}
        blocked = []  # (항목, API, 원문 공격 문자열, 경로 변수 자리인가)

        def note(key, a, p, raw, rec):
            if rec["status"] in FILTERED and len(blocked) < 12 and (key, a["path"]) not in {(b[0], b[1]["path"]) for b in blocked}:
                blocked.append((key, a, raw, "?q=" not in p))
        for a, p in tries("1'"):
            rec = pr.get(p)
            note("sqli", a, p, "1'", rec)
            log("sqli", rec)
            if m := DBERR.search(rec["raw"]):
                hit("sqli", "bad", f"{a['path']} 에 1' 를 넣자 DB 오류 노출: {m.group(0)}", rec, "DAST-SQLI", "high", "SQL 삽입 가능성 (DB 오류 노출)")
            elif rec["status"] >= 500 and seen.get(fill(a["path"]), {}).get("status", 0) < 500:
                hit("sqli", "mid", f"{a['path']} 에 1' 를 넣자 {rec['status']} 서버 오류 (정상 값은 오류 없음 — 확인 필요)", rec)
        for a, p in tries(XSS_MARK):
            rec = pr.get(p)
            note("xss", a, p, XSS_MARK, rec)
            log("xss", rec)
            if "html" in rec["ctype"] and "<svg onload=zqx7>" in rec["raw"]:
                hit("xss", "bad", f"{a['path']} — 넣은 <svg onload=…> 가 HTML 응답에 그대로 나옴", rec, "DAST-XSS", "high", "반사형 XSS")
        for a in var_t:
            for payload, rx in TRAV:
                rec = pr.get(fill(a["path"], payload))
                note("trav", a, "", unquote(payload), rec)
                log("trav", rec)
                if rx.search(rec["raw"]):
                    hit("trav", "bad", f"{a['path']} 경로 변수로 서버 파일 내용이 나옴", rec, "DAST-TRAV", "critical", "경로 추적 (파일 읽기)")
        # 5-1. 필터 우회: 막힌 요청만 변형해서 다시
        for key, a, raw, in_path in blocked:
            for name, enc in EVADE.items():
                if enc(raw) == quote(raw, safe=""):
                    continue
                rec = pr.get(fill(a["path"], enc(raw)) if in_path else fill(a["path"]) + "?q=" + enc(raw))
                log("evade", rec)
                if DET[key](rec):
                    hit("evade", "bad", f"{a['path']} — 원래 문자열은 막혔는데 '{name}' 변형은 통과 ({key})", rec,
                        "DAST-FILTER-BYPASS", "high", "입력 필터 우회")
                    break
        if not blocked:
            R["evade"].update(v="na", why="공격 문자열이 400 · 403 등으로 막힌 요청이 없어 변형 시험 안 함 (막히지 않은 건 위 항목에서 판정)")
        if not var_t:
            R["trav"].update(v="na", why="경로 변수가 있는 GET API 가 없어 시험 대상 없음")
        if not targets:
            for k in ("sqli", "xss"):
                R[k].update(v="na", why="응답하는 GET API 가 없어 시험 대상 없음")

    # 6. 오류 정보 노출: 없는 경로 응답 + 지금까지 받은 모든 응답
    log("leak", pr.fallback)
    for key, it in list(R.items()):
        for r in (it["reqs"][:1] if key == "leak" else it["reqs"]):
            if m := LEAK.search(r["body"]):
                if key != "leak":
                    R["leak"]["reqs"].append(r)
                hit("leak", "mid", f"{r['req']} 응답에 '{m.group(0)}'", dict(r, url=base), "DAST-ERROR-LEAK", "medium", "오류 응답에 내부 정보 노출")
                break

    if not R["leak"]["hits"]:
        R["leak"]["why"] = f"없는 경로 요청 1개와 다른 항목에서 받은 응답 {sum(len(it['reqs']) for it in R.values()) - 1}개에서 스택 트레이스 · 파일 경로 · DB 오류를 찾지 못함"
    items = []
    for cat, name, what, how, key, attack, fix in checklist.DAST:
        it = R[key]
        if it["hits"]:
            it["why"] = f"{len(it['hits'])}건: " + " · ".join(it["hits"][:4])
        elif not it["why"]:
            st = Counter(str(r.get("status") or "연결 실패") for r in it["reqs"])
            it["why"] = f"요청 {len(it['reqs'])}개를 보냈고 문제 응답 없음 (응답 상태 " + ", ".join(f"{k}×{n}" for k, n in st.most_common(5)) + ")"
        items.append({"cat": cat, "name": name, "what": what, "how": how, "attack": attack, "fix": fix, "key": key,
                      "v": it["v"], "why": it["why"][:400], "hits": it["hits"][:12], "evs": it["evs"][:6], "reqs": it["reqs"][:30], "nreq": len(it["reqs"])})
    return {"url": base, "error": "", "items": items, "findings": list({f["id"]: f for f in findings}.values()),
            "sent": pr.n, "passive": passive}


def _finding(svc, rule, sev, title, url, detail, ev) -> dict:
    d = Finding(svc, "dast", rule, sev, title, url, 0, detail, ev, Fix("수동 조치: 진단서 조치 참고")).to_dict()
    d["src"] = "DAST"
    return d


def rules_for(clause: dict) -> list[str]:
    """종합(법령) 조항의 동적 확인 규칙: 기존 WEB-* + 조항 이름에 맞는 DAST 전용 규칙."""
    text = clause["article"] + " " + clause.get("title", "")
    return [r for r in clause["rules"] if r.startswith("WEB-")] + [r for r, kw in DAST_MAP.items() if any(k in text for k in kw)]
