"""동적 진단(DAST) — 폐쇄망 안에서 이미 실행 중인 서비스에 읽기 요청(GET)만 보낸다.

- 코드를 실행하지 않는다. 서비스는 담당자가 띄우고 주소만 --url 로 받는다.
- 요청은 받은 주소에만 보낸다. 쓰기 요청(POST·PUT·PATCH·DELETE)·로그인 시도는 보내지 않는다.
- SAST 가 찾은 API 를 인증 없이 불러 코드 판정(인증 흔적)과 실제 응답을 맞춰 본다.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin

from .findings import Finding, Fix
from .scanners import web

MAX_PROBES = 200  # 서비스 하나당 API 호출 한도
# DAST 전용 규칙 → 조항(article 앞부분). 기존 WEB-* 규칙은 조항표에 이미 들어 있다.
DAST_MAP = {"DAST-AUTH-OPEN": ("2-1 ", "2-2 ", "WEB 불충분한 인가"), "DAST-ERROR-LEAK": ("4-1 ",)}
LEAK = re.compile(rb"Traceback \(most recent call last\)|File \"[^\"]+\.py\", line \d+|at [\w.$]+\(\w+\.java:\d+\)"
                  rb"|SQLSTATE\[|ORA-\d{5}|node_modules/|Microsoft OLE DB|Werkzeug Debugger", re.I)
PATH_VAR = re.compile(r"[{<]|/:\w|\(\?P|[\\^$*+]")


def _f(svc, rule, sev, title, url, detail, ev, how) -> dict:
    d = Finding(svc, "dast", rule, sev, title, url, 0, detail, ev, Fix("수동 조치: " + how)).to_dict()
    d["src"] = "DAST"
    return d


def verdict(status: int, loc: str) -> str:
    if status in (401, 403):
        return "차단"
    if 300 <= status < 400:
        return "로그인 이동" if re.search(r"login|signin|auth|sso", loc, re.I) else "이동"
    if 200 <= status < 300:
        return "열림"
    return {404: "없음", 405: "메서드 불가", 422: "입력 필요"}.get(status, "서버 오류" if status >= 500 else str(status))


def probe_api(svc: str, base: str, api: list[dict]) -> list[dict]:
    """api 항목에 dast(판정)·status 를 채우고 발견 목록을 돌려준다."""
    out, seen = [], {}
    for a in api:
        if a["method"] not in ("GET", "ANY"):
            a["dast"] = "보내지 않음 (쓰기 요청)"
            continue
        if PATH_VAR.search(a["path"]):
            a["dast"] = "보내지 않음 (경로 변수)"
            continue
        if a["path"] not in seen:
            if len(seen) >= MAX_PROBES:
                a["dast"] = "보내지 않음 (호출 한도)"
                continue
            url = urljoin(base, a["path"].lstrip("/"))
            try:
                st, h, body, _ = web.fetch(url, follow=False, limit=8192)
                seen[a["path"]] = (int(st or 0), verdict(int(st or 0), web._h(h, "location")), body, url)
            except OSError:
                seen[a["path"]] = (0, "연결 실패", b"", url)
        st, v, body, url = seen[a["path"]]
        a["status"], a["dast"] = st, v
        if v == "열림" and a["auth"] == "인증 흔적":
            out.append(_f(svc, "DAST-AUTH-OPEN", "high", "코드엔 인증이 있는데 인증 없이 열림", url,
                          f"인증 정보 없이 GET 했더니 {st}. 코드 {a['file']}:{a['line']} 의 인증 확인이 적용되지 않았을 수 있습니다.",
                          f"GET {a['path']} → {st}", "해당 경로에 인증 의존성 적용 여부 확인"))
        if m := LEAK.search(body):
            out.append(_f(svc, "DAST-ERROR-LEAK", "medium", "응답에 내부 오류 정보 노출", url,
                          "응답 본문에 스택 트레이스 · 파일 경로 · DB 오류가 보입니다.",
                          m.group(0).decode("utf-8", "replace"), "운영 모드에서 일반 오류 문구만 반환"))
    return list({f["id"]: f for f in out}.values())


def probe_site(svc: str, base: str) -> list[dict]:
    """보안 헤더 · TLS · CORS · 노출 경로 (기존 웹 점검) + /docs · 없는 경로 오류 응답. 연결 실패면 OSError."""
    out = [dict(f.to_dict(), src="DAST") for f in web.scan_site(svc, base)]
    for path, ok in (("docs", lambda b: b"swagger" in b.lower()), ("__dast_probe_404__", None)):
        url = urljoin(base, path)
        try:
            st, _, body, _ = web.fetch(url, follow=False, limit=8192)
        except OSError:
            continue
        if ok and st == 200 and ok(body):
            out.append(_f(svc, "WEB-EXPOSED-OPENAPI", "low", "API 문서 화면 공개 (/docs)", url,
                          "누구나 API 목록과 입력 형식을 볼 수 있습니다.", "/docs", "운영에서 docs_url=None 또는 접근 제한"))
        if ok is None and (m := LEAK.search(body)):
            out.append(_f(svc, "DAST-ERROR-LEAK", "medium", "오류 응답에 내부 정보 노출", url,
                          "없는 경로 요청의 응답에 스택 트레이스 · 파일 경로가 보입니다.",
                          m.group(0).decode("utf-8", "replace"), "운영 모드에서 일반 오류 문구만 반환"))
    return out


def run(svc: str, base: str, api: list[dict]) -> dict:
    base = base if base.endswith("/") else base + "/"
    try:
        fs = probe_site(svc, base)
    except OSError as e:
        for a in api:
            a["dast"] = "연결 실패"
        return {"url": base, "error": f"연결 실패: {e}"[:200], "findings": []}
    fs += probe_api(svc, base, api)
    sent = sum(1 for a in api if "status" in a)
    return {"url": base, "error": "", "findings": fs, "sent": sent}


def rules_for(clause: dict) -> list[str]:
    """조항의 동적 확인 규칙: 기존 WEB-* + DAST 전용 규칙."""
    return [r for r in clause["rules"] if r.startswith("WEB-")] + \
           [r for r, arts in DAST_MAP.items() if clause["article"].startswith(arts)]
