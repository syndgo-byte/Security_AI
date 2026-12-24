"""진단 항목표. SAST = KISA 소프트웨어 보안약점 진단가이드 분류, DAST = KISA 주요정보통신기반시설 웹 취약점 점검 항목.

판정 4단계: bad 취약 · mid 부분(확인 필요) · ok 양호(점검 범위 안에서 발견 없음) · na 판단 불가(점검할 대상·규칙 없음).
"""
from __future__ import annotations

import re

SEV = {"critical": 3, "high": 3, "medium": 2, "low": 1}
WRITE = ("POST", "PUT", "PATCH", "DELETE")
# 원래 로그인 전에 부르는 쓰기 (로그인 · 가입 · 비밀번호 재설정) — '로그인 없는 쓰기' 에서 뺀다
OPEN_WRITE = re.compile(r"(?i)/(log-?in|log-?out|sign-?in|sign-?up|register|token|password/(reset|forgot))\b")

# (분류, 항목, 점검 내용, 점검 방법, 규칙, 필요한 언어, 조치)
SAST = [
    ("입력데이터 검증 및 표현", "SQL 삽입", "외부 입력이 SQL 문에 그대로 붙는지",
     "f-string · % · + 로 만든 문자열을 execute() 에 넘기는 코드, DDL 동적 생성 검색",
     ["SAST-PY-SQLI", "SAST-PY-SQL-DYNAMIC", "SAST-PY-SQL-DDL"], "py", "바인딩 변수(? · :name) 로 바꾸고 문자열 조립 금지"),
    ("입력데이터 검증 및 표현", "코드 삽입", "외부 입력이 코드로 실행되는지",
     "eval · exec · new Function · pickle.loads · yaml.load(안전하지 않은 Loader) 호출 검색",
     ["SAST-PY-EVAL", "SAST-JS-EVAL", "SAST-PY-PICKLE", "SAST-PY-YAML"], "py|js", "eval 제거, json · yaml.safe_load 사용"),
    ("입력데이터 검증 및 표현", "운영체제 명령어 삽입", "외부 입력이 셸 명령에 들어가는지",
     "shell=True · os.system · os.popen 호출 검색", ["SAST-PY-SHELL"], "py", "shell=False 와 인자 목록, 허용 목록 검증"),
    ("입력데이터 검증 및 표현", "크로스사이트 스크립트(XSS)", "외부 값이 이스케이프 없이 HTML 로 들어가는지",
     "innerHTML · outerHTML · insertAdjacentHTML · document.write · dangerouslySetInnerHTML 대입 검색",
     ["SAST-JS-INNERHTML", "SAST-JS-DANGEROUS-HTML", "SAST-JS-DOCWRITE"], "js", "textContent 사용 또는 이스케이프 함수 적용"),
    ("입력데이터 검증 및 표현", "자원 고갈 (제한 없는 조회)", "조회 건수 제한 없이 전체를 읽는지",
     "LIMIT 없는 SELECT · fetchall 검색", ["SAST-PY-UNBOUNDED-SELECT"], "py", "LIMIT · 페이지 처리"),
    ("보안기능", "적절한 인증 없는 중요 기능", "쓰기 API 에 인증 확인이 붙어 있는지",
     "POST · PUT · PATCH · DELETE 라우트 주변(위 2줄 · 아래 4줄)에서 Depends(auth…) · login_required 등 검색, 다중 인증 흔적 검색",
     ["LEGAL-NO-MFA", "@WRITE-NOAUTH"], "any", "중요 기능 라우트에 인증 의존성 적용, 관리자 기능은 재인증 · 다중 인증"),
    ("보안기능", "부적절한 인가 · 토큰 검증", "토큰 서명 검증을 끄지 않는지",
     "jwt.decode(verify=False · verify_signature False) 검색", ["SAST-PY-JWT-NOVERIFY"], "py", "서명 · 만료 검증 켜기"),
    ("보안기능", "취약한 암호 알고리즘", "비밀번호 · 중요정보에 약한 해시를 쓰는지",
     "md5 · sha1 · 소금 없는 sha256 으로 비밀번호를 처리하는 코드 검색",
     ["SAST-PY-WEAK-HASH", "LEGAL-PASSWORD-FAST-HASH"], "py", "argon2 · bcrypt · scrypt · PBKDF2 사용"),
    ("보안기능", "중요정보 평문 저장", "비밀번호 · 고유식별정보를 평문으로 저장하는지",
     "password · 주민번호 · 여권번호 컬럼 · 필드에 해시 · 암호화 없이 저장하는 코드 검색",
     ["LEGAL-PASSWORD-PLAIN", "PIPA-UNIQUE-ID-PLAINTEXT"], "any", "비밀번호 단방향 해시, 고유식별정보 AES 암호화"),
    ("보안기능", "하드코드된 중요정보", "키 · 토큰 · 비밀번호가 코드에 박혀 있는지",
     "API 키 · 개인키 · 토큰 형식 문자열, 기본 비밀번호, 추적되는 .env 검색",
     ["SECRET-HARDCODED", "SECRET-HARDCODED-WEB", "SECRET-AI-KEY", "SECRET-AWS-KEY", "SECRET-GITHUB-TOKEN", "SECRET-GOOGLE-KEY",
      "SECRET-PRIVATE-KEY", "SECRET-SLACK-TOKEN", "SECRET-DEFAULT-PASSWORD", "SECRET-PUBLIC-ENV", "SECRET-ENV-TRACKED",
      "SECRET-ENV-NOT-IGNORED", "CONFIG-LOG-SECRET"], "any", "환경 변수 · 비밀 저장소로 옮기고 노출된 키는 폐기 · 재발급"),
    ("보안기능", "부적절한 인증서 유효성 검증", "TLS 인증서 검증을 끄는지",
     "verify=False · CERT_NONE · _create_unverified_context 검색", ["SAST-PY-TLS-VERIFY"], "py", "검증 켜고 사내 CA 등록"),
    ("보안기능", "반복된 인증 시도 제한", "로그인 실패 횟수 제한 · 잠금이 있는지",
     "로그인 처리 코드에서 실패 횟수 · 잠금 · 지연 처리 흔적 검색", ["LEGAL-NO-LOGIN-LOCKOUT"], "any", "5회 실패 시 잠금 · 지연"),
    ("보안기능", "비밀번호 정책", "최소 길이 · 복잡도 검사가 있는지",
     "비밀번호 설정 코드에서 길이 검사 검색", ["LEGAL-PASSWORD-MINLEN"], "any", "8자 이상 · 2종 이상 조합 검사"),
    ("보안기능", "쿠키 · CORS 보안 설정", "쿠키 속성과 허용 출처가 안전한지",
     "set_cookie 의 HttpOnly · Secure · SameSite, CORS allow_origins=* 검색",
     ["CONFIG-COOKIE-FLAGS", "CONFIG-CORS-WILDCARD"], "any", "HttpOnly · Secure · SameSite 지정, 허용 출처 고정 목록"),
    ("시간 및 상태", "안전하지 않은 임시 파일", "예측 가능한 임시 파일을 만드는지",
     "tempfile.mktemp 검색", ["SAST-PY-MKTEMP"], "py", "mkstemp · NamedTemporaryFile 사용"),
    ("에러처리", "오류 메시지 정보노출", "디버그 모드로 스택 트레이스가 나가는지",
     "debug=True · DEBUG = True · reload 로 실행하는 설정 검색", ["CONFIG-DEBUG", "CONFIG-DEBUG-RUN"], "any",
     "운영에서 디버그 끄고 일반 오류 문구만 반환"),
    ("세션통제", "불충분한 세션 관리", "세션 · 토큰에 만료가 있는지",
     "세션 · JWT 만료 설정 없음 · 지나치게 긴 만료 검색", ["LEGAL-SESSION-NO-EXPIRY", "LEGAL-SESSION-LONG"], "any",
     "유휴 30분 이내 만료, 로그아웃 시 폐기"),
    ("캡슐화 · 구성", "접속기록 보관", "접속기록을 남기고 보관 기간을 두는지",
     "접근 로그 · 감사 로그 기록과 보관 기간 설정 검색", ["LEGAL-LOG-NO-ACCESS-LOG", "LEGAL-LOG-RETENTION"], "any",
     "접속기록 1년 이상(5만 명 이상 · 고유식별정보는 2년) 보관"),
    ("캡슐화 · 구성", "취약한 외부 구성요소", "알려진 취약점이 있는 라이브러리 · 고정 안 된 버전",
     "requirements · package.json 등 의존성 버전을 취약점 목록과 대조", ["DEPS-CVE", "DEPS-CVE-FLOOR", "DEPS-UNPINNED"], "deps",
     "패치 버전으로 올리고 == 로 고정"),
    ("캡슐화 · 구성", "배포 설정 강화", "컨테이너 · 서비스 실행 권한 · 공개 포트",
     "Dockerfile · compose · systemd 의 root 실행 · privileged · 0.0.0.0 바인딩 · 공개 포트 검색",
     ["HARD-DOCKER-ROOT", "HARD-PRIVILEGED", "HARD-CAP-ADD", "HARD-NO-NEW-PRIV", "HARD-HOST-NET", "HARD-BIND-ALL",
      "HARD-PORT-PUBLIC", "HARD-SYSTEMD-ROOT", "HARD-SYSTEMD-SANDBOX", "HARD-RAW-SOCKET", "HARD-NO-DEPLOY"], "any",
     "비 root 사용자, 필요한 포트만 내부 바인딩"),
]

SAST += [
    ("입력데이터 검증 및 표현", "경로 조작", "외부 입력으로 서버 파일 경로를 만드는지", "Bandit · Semgrep 경로 조작 규칙", [], "any",
     "파일 이름 허용 목록, resolve() 후 기준 폴더 안인지 확인"),
    ("입력데이터 검증 및 표현", "서버사이드 요청 위조(SSRF)", "외부 입력 주소로 서버가 요청을 보내는지", "Bandit · Semgrep SSRF 규칙", [], "any",
     "요청 대상 호스트 허용 목록, 내부 주소 차단"),
    ("입력데이터 검증 및 표현", "XML 외부 개체(XXE)", "XML 파서가 외부 개체를 읽는지", "Bandit · Semgrep XML 규칙", [], "any",
     "defusedxml 사용, 외부 개체 끄기"),
    ("입력데이터 검증 및 표현", "신뢰되지 않는 URL 리다이렉트", "외부 입력 주소로 이동시키는지", "Semgrep 리다이렉트 규칙", [], "any",
     "이동 주소 허용 목록 · 상대 경로만 허용"),
    ("기타", "기타 (도구 발견)", "위 항목에 연결되지 않은 오픈소스 도구 발견", "Bandit · Semgrep 결과 중 CWE 가 위 항목에 없는 것", [], "any",
     "발견 내용별 도구 설명 참고"),
]

# 항목 → 오픈소스 도구 발견(CWE 번호)을 넣을 칸
CWE = {
    "SQL 삽입": {89, 564}, "코드 삽입": {94, 95, 502, 915, 1336}, "운영체제 명령어 삽입": {78, 77, 88},
    "크로스사이트 스크립트(XSS)": {79, 80, 116}, "자원 고갈 (제한 없는 조회)": {400, 770, 1333},
    "적절한 인증 없는 중요 기능": {306, 352}, "부적절한 인가 · 토큰 검증": {285, 287, 345, 347, 863, 639},
    "취약한 암호 알고리즘": {326, 327, 328, 330, 338, 916}, "중요정보 평문 저장": {256, 311, 312, 319},
    "하드코드된 중요정보": {259, 321, 798}, "부적절한 인증서 유효성 검증": {295, 297}, "반복된 인증 시도 제한": {307},
    "비밀번호 정책": {521}, "쿠키 · CORS 보안 설정": {614, 1004, 942, 1275, 346}, "안전하지 않은 임시 파일": {377, 379},
    "오류 메시지 정보노출": {209, 215, 489, 532, 200}, "불충분한 세션 관리": {613, 384}, "접속기록 보관": {778},
    "취약한 외부 구성요소": {1104, 937}, "배포 설정 강화": {250, 269, 732, 668},
    "경로 조작": {22, 23, 73, 434}, "서버사이드 요청 위조(SSRF)": {918}, "XML 외부 개체(XXE)": {611, 776}, "신뢰되지 않는 URL 리다이렉트": {601},
}
_MAPPED = set().union(*CWE.values())

# (분류, 항목, 점검 내용, 점검 방법, 키, 공격 문자열 사용, 조치)
DAST = [
    ("입력값 검증", "SQL 삽입", "입력값에 따옴표를 넣으면 DB 오류가 응답에 나오는지",
     "경로 변수 · ?q= 에 1' 와 1\" 를 넣어 GET, DB 오류 문구(SQLSTATE · OperationalError · syntax error 등) 확인", "sqli", True,
     "바인딩 변수 사용, DB 오류는 일반 문구로"),
    ("입력값 검증", "필터 우회", "막힌 공격 문자열을 모양만 바꾸면 통과하는지",
     "SQL 삽입 · XSS · 경로 추적 요청이 400 · 403 등으로 막히면 같은 문자열을 2중 인코딩 · 대소문자 섞기 · 전각 문자 · ....// 등으로 바꿔 다시 GET", "evade", True,
     "입력값을 디코딩 · 정규화한 다음 검사, 차단 목록 대신 허용 목록"),
    ("입력값 검증", "크로스사이트 스크립트(XSS)", "입력값의 스크립트 표식이 화면에 그대로 다시 나오는지",
     "경로 변수 · ?q= 에 표식 문자열(<svg …>)을 넣어 GET, HTML 응답에 이스케이프 없이 나오는지 확인", "xss", True,
     "출력 시 HTML 이스케이프, CSP 적용"),
    ("입력값 검증", "경로 추적", "경로 변수로 서버 파일을 읽을 수 있는지",
     "경로 변수에 ../../../etc/passwd · ..\\..\\windows\\win.ini 를 넣어 GET, 파일 내용 확인", "trav", True,
     "파일 이름 허용 목록 · 기준 폴더 밖 접근 차단"),
    ("인증 · 인가", "불충분한 인증", "코드에 인증이 있는 API 가 로그인 없이 막히는지",
     "SAST 에서 인증 흔적이 있는 GET API 를 쿠키 · 토큰 없이 호출, 401 · 403 · 로그인 이동이면 정상", "authn", False,
     "해당 라우터에 인증 의존성 적용"),
    ("인증 · 인가", "경로 표기 우회", "로그인으로 막힌 API 가 주소 표기만 바꾸면 열리는지",
     "401 · 403 · 로그인 이동인 GET API 를 끝 / · // · /%2e/ · 대문자 · ;v=1 · .json · 첫 글자 %인코딩으로 다시 GET, 200 이면 우회", "pathbyp", False,
     "인증을 경로 문자열 비교가 아니라 라우터 의존성으로 적용, 경로 정규화 후 검사"),
    ("인증 · 인가", "불충분한 인가", "인증 흔적 없는 데이터 API 가 로그인 없이 데이터를 주는지",
     "인증 흔적 없는 GET API(화면 제외)를 쿠키 · 토큰 없이 호출, JSON 데이터가 나오면 공개 API 인지 확인 필요", "authz", False,
     "공개가 아니면 인증 · 소유자 확인 추가"),
    ("인증 · 인가", "관리자 페이지 노출", "관리 화면이 외부에서 열리는지",
     "/admin · /manager · /console · /actuator 등을 GET, 로그인 없이 200 이면 노출", "admin", False,
     "관리 경로 접근 IP 제한 · 인증"),
    ("정보 노출", "오류 메시지 정보노출", "오류 응답에 스택 트레이스 · 파일 경로가 보이는지",
     "없는 경로 · 공격 문자열 요청의 응답 본문에서 Traceback · File \"…\", line · DB 오류 확인", "leak", False,
     "운영 모드에서 일반 오류 문구만 반환"),
    ("정보 노출", "API 문서 · 명세 노출", "API 목록 화면이 누구에게나 열리는지",
     "/docs · /redoc · /openapi.json · /swagger-ui.html 을 GET", "docs", False, "운영에서 문서 끄기 또는 접근 제한"),
    ("정보 노출", "중요 파일 · 디렉터리 노출", ".env · .git · 디렉터리 목록이 열리는지",
     "/.env · /.git/HEAD · /.git/config · /backup.sql · /actuator/env · /server-status · /static/ · /uploads/ 등을 GET, 내용 · 목록 화면 확인", "files", False,
     "웹 서버에서 경로 차단, 디렉터리 목록 끄기"),
    ("정보 노출", "서버 버전 노출", "응답 헤더에 서버 · 프레임워크 버전이 보이는지",
     "첫 화면 응답의 Server · X-Powered-By 헤더 확인", "ver", False, "버전 헤더 제거"),
    ("전송 · 세션", "데이터 평문 전송", "HTTPS 를 쓰고 인증서가 유효한지",
     "주소 스킴 · 인증서 검증 · 만료일 · HSTS 헤더 확인", "tls", False, "HTTPS 적용 · 인증서 갱신 · HSTS"),
    ("전송 · 세션", "쿠키 보안 속성", "Set-Cookie 에 HttpOnly · Secure · SameSite 가 있는지",
     "첫 화면 응답의 Set-Cookie 헤더 확인", "cookie", False, "쿠키 속성 지정"),
    ("전송 · 세션", "CORS 설정", "아무 출처나 허용하지 않는지",
     "Origin: https://security-probe.invalid 로 GET, Access-Control-Allow-Origin 이 그대로 오는지 확인", "cors", False,
     "허용 출처 고정 목록"),
    ("전송 · 세션", "보안 헤더 (클릭재킹 · 스크립트 제한)", "CSP · X-Frame-Options · nosniff 가 붙는지",
     "첫 화면 응답 헤더 확인", "hdr", False, "CSP · frame-ancestors · nosniff 헤더 추가"),
]


def worst(fs: list[dict]) -> str:
    return "bad" if max(SEV.get(f["severity"], 1) for f in fs) >= 3 else "mid"


def sast_items(per: dict[str, list[dict]], info: dict[str, dict]) -> list[dict]:
    """서비스별 SAST 항목 판정. 칸 = {v, why, scope, hits}."""
    rows = []
    for cat, name, what, how, rules, lang, fix in SAST:
        cells = []
        for svc, fs in per.items():
            langs = info[svc]["langs"]
            n_py = langs.get("Python", 0)
            n_js = sum(langs.get(k, 0) for k in ("JavaScript", "TypeScript", "HTML", "Vue"))
            need = {"py": n_py, "js": n_js, "py|js": n_py + n_js, "deps": len(info[svc]["deps"])}.get(lang, sum(langs.values()))
            scope = {"py": f"Python {n_py}개 파일", "js": f"JS · HTML {n_js}개 파일", "py|js": f"Python {n_py} · JS · HTML {n_js}개 파일",
                     "deps": "의존성 파일 " + (", ".join(info[svc]["deps"]) or "없음")}.get(lang, f"소스 {sum(langs.values())}개 파일")
            cw = CWE.get(name, set())
            hits = [f for f in fs if f["rule"] in rules or f.get("cwe") in cw
                    or (name == "기타 (도구 발견)" and f.get("tool") and f.get("cwe") not in _MAPPED)]
            if "@WRITE-NOAUTH" in rules:
                for a in info[svc]["api"]:
                    if a["method"] in WRITE and a["auth"] != "인증 흔적" and not OPEN_WRITE.search(a["path"]):
                        hits.append({"rule": "WRITE-NOAUTH", "severity": "medium", "title": "인증 흔적 없는 쓰기 API",
                                     "file": a["file"], "line": a["line"], "detail": f"{a['method']} {a['path']}", "code": a.get("code", "")})
                scope += f" · 쓰기 API {sum(a['method'] in WRITE for a in info[svc]['api'])}개"
            g = info[svc].get("guards", {}).get(name, {"n": 0, "locs": []})
            basis = ""
            if hits:
                v = worst(hits)
                why = f"{len(hits)}건 발견: " + " · ".join(dict.fromkeys(h["title"] for h in hits))
            elif not need:
                v, why = "na", f"점검 대상 없음 ({scope})"
            elif g["n"]:
                v, basis = "ok", "guard"
                why = f"위험 패턴 없음 + 보호 코드 {g['n']}곳 확인 ({GUARD[name][2]})"
            else:
                v, basis = "ok", "absent"
                why = f"{scope}에서 위험 패턴을 찾지 못함 · 보호 코드도 찾지 못함 (해당 기능이 없거나 다른 방식일 수 있어 확인 권장)"
            cells.append({"v": v, "why": why[:220], "scope": scope, "hits": hits[:12], "more": max(0, len(hits) - 12),
                          "basis": basis, "guards": g["locs"], "nguard": g["n"]})
        if CWE.get(name):
            how += " + Bandit · Semgrep (CWE-" + " · ".join(map(str, sorted(CWE[name]))) + ")"
        rows.append({"cat": cat, "name": name, "what": what, "how": how, "rules": [r for r in rules if not r.startswith("@")],
                     "fix": fix, "cells": cells})
    return rows


# 조치 목록용: 항목 이름 → (왜 위험한가, 고치기 전 → 고친 후 예시). 예시는 (언어, 전, 후) 목록.
GUIDE = {
    "SQL 삽입": ("입력값 하나로 다른 사람 데이터를 읽거나 테이블을 지울 수 있음 (예: id=1 OR 1=1)",
              [("py", 'cur.execute(f"SELECT * FROM users WHERE id={uid}")', 'cur.execute("SELECT * FROM users WHERE id=?", (uid,))')]),
    "코드 삽입": ("입력값이 서버에서 프로그램으로 실행되어 서버 전체를 빼앗길 수 있음",
              [("py", "data = eval(body)", "data = json.loads(body)"), ("py", "yaml.load(s)", "yaml.safe_load(s)"),
               ("js", "new Function(code)()", "JSON.parse(text)")]),
    "운영체제 명령어 삽입": ("입력값에 ; rm -rf 같은 명령을 붙여 서버에서 실행할 수 있음",
                    [("py", 'subprocess.run(f"ping {host}", shell=True)', 'subprocess.run(["ping", host], check=True)  # host 는 허용 목록 검사')]),
    "크로스사이트 스크립트(XSS)": ("다른 사용자의 브라우저에서 스크립트가 실행되어 로그인 쿠키 · 화면 내용을 빼갈 수 있음",
                          [("js", "el.innerHTML = item.name", "el.textContent = item.name"),
                           ("js", "box.innerHTML = `<b>${name}</b>`", "const b = document.createElement('b'); b.textContent = name; box.append(b)")]),
    "자원 고갈 (제한 없는 조회)": ("한 번 요청으로 전체 테이블을 읽어 서버 메모리 · DB 가 멈출 수 있음",
                          [("py", 'cur.execute("SELECT * FROM logs").fetchall()', 'cur.execute("SELECT * FROM logs ORDER BY id DESC LIMIT ? OFFSET ?", (size, page * size))')]),
    "적절한 인증 없는 중요 기능": ("로그인하지 않은 누구나 데이터를 만들고 바꾸고 지울 수 있음. 일부러 공개한 기능(로그인 · 공개 신청서)이면 예외로 기록",
                         [("py", '@app.post("/items")\ndef create(body: Item): ...',
                           '@app.post("/items")\ndef create(body: Item, user=Depends(current_user)): ...')]),
    "부적절한 인가 · 토큰 검증": ("서명을 안 보면 누구나 관리자 토큰을 만들어 쓸 수 있음",
                        [("py", 'jwt.decode(tok, options={"verify_signature": False})', 'jwt.decode(tok, KEY, algorithms=["HS256"])')]),
    "취약한 암호 알고리즘": ("유출되면 md5 · sha1 비밀번호는 몇 분 안에 원래 값으로 풀림",
                   [("py", "hashlib.md5(pw.encode()).hexdigest()", "argon2.PasswordHasher().hash(pw)")]),
    "중요정보 평문 저장": ("DB 가 유출되면 비밀번호 · 주민번호가 그대로 보임 (개인정보보호법 위반)",
                  [("py", "user.password = pw", "user.password = argon2.PasswordHasher().hash(pw)")]),
    "하드코드된 중요정보": ("소스를 본 사람(압축 파일을 받은 사람 포함)은 누구나 키로 접속할 수 있음. 이미 나간 키는 바꿔야 함",
                   [("py", 'API_KEY = "sk-abc123..."', 'API_KEY = os.environ["API_KEY"]')]),
    "부적절한 인증서 유효성 검증": ("중간에서 가짜 서버가 대신 응답해도 알아채지 못함",
                         [("py", "requests.get(url, verify=False)", 'requests.get(url, verify="/etc/ssl/certs/company-ca.pem")')]),
    "반복된 인증 시도 제한": ("비밀번호를 무제한으로 대입해 볼 수 있음",
                    [("py", "if not check(pw): return 401", "if fails[user] >= 5: return 429  # 잠금\nif not check(pw): fails[user] += 1; return 401")]),
    "비밀번호 정책": ("1234 같은 비밀번호가 허용되어 쉽게 맞혀짐",
               [("py", "set_password(pw)", 'if len(pw) < 8 or not (re.search(r"\\d", pw) and re.search(r"[A-Za-z]", pw)): raise ValueError\nset_password(pw)')]),
    "쿠키 · CORS 보안 설정": ("스크립트로 쿠키를 읽거나, 다른 사이트가 로그인 상태로 API 를 호출할 수 있음",
                       [("py", 'resp.set_cookie("sid", sid)', 'resp.set_cookie("sid", sid, httponly=True, secure=True, samesite="strict")'),
                        ("py", 'allow_origins=["*"]', 'allow_origins=["https://app.company.local"]')]),
    "안전하지 않은 임시 파일": ("다른 프로세스가 같은 이름 파일을 먼저 만들어 내용을 바꿔칠 수 있음",
                     [("py", "path = tempfile.mktemp()", "fd, path = tempfile.mkstemp()")]),
    "오류 메시지 정보노출": ("오류 화면에 소스 경로 · SQL · 내부 구조가 보여 공격 단서가 됨",
                   [("py", "app.run(debug=True)", 'app.run(debug=os.environ.get("DEBUG") == "1")')]),
    "불충분한 세션 관리": ("훔친 토큰을 기한 없이 계속 쓸 수 있음",
                  [("py", 'jwt.encode({"sub": uid}, KEY)', 'jwt.encode({"sub": uid, "exp": now + timedelta(minutes=30)}, KEY)')]),
    "접속기록 보관": ("사고가 나도 누가 언제 무엇을 했는지 추적할 수 없음 (개인정보 안전성 확보조치 기준 위반)", []),
    "취약한 외부 구성요소": ("이미 알려진 공격 코드가 그대로 통할 수 있음", [("txt", "fastapi>=0.80", "fastapi==0.115.6")]),
    "배포 설정 강화": ("앱 하나가 뚫리면 root 권한으로 서버 전체 · 다른 컨테이너까지 넘어감",
                [("txt", "# Dockerfile: USER 없음 → root 로 실행", "RUN useradd -r app\nUSER app"),
                 ("txt", 'ports: ["8000:8000"]', 'ports: ["127.0.0.1:8000:8000"]')]),
    # DAST
    "경로 추적": ("../ 로 서버의 비밀번호 파일 · 설정 파일을 내려받을 수 있음",
              [("py", "open(BASE / name)", "p = (BASE / name).resolve()\nif not p.is_relative_to(BASE): abort(400)\nopen(p)")]),
    "불충분한 인증": ("로그인 확인이 있어야 할 API 가 실제로는 누구에게나 데이터를 줌",
                [("py", "router = APIRouter()", "router = APIRouter(dependencies=[Depends(current_user)])")]),
    "불충분한 인가": ("공개 API 가 아니라면 남의 데이터를 로그인 없이 조회할 수 있음", []),
    "관리자 페이지 노출": ("관리 화면을 누구나 열어 설정을 보거나 바꿀 수 있음", []),
    "API 문서 · 명세 노출": ("모든 API 경로 · 입력 형식이 공개되어 공격 지도가 됨",
                      [("py", "app = FastAPI()", 'app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)')]),
    "중요 파일 · 디렉터리 노출": (".env 의 비밀번호 · .git 의 전체 소스를 내려받을 수 있음",
                         [("txt", "# nginx", "location ~ /\\.(env|git) { deny all; }\nautoindex off;")]),
    "서버 버전 노출": ("버전에 맞는 알려진 공격을 바로 고를 수 있음", [("txt", "Server: uvicorn", "uvicorn main:app --no-server-header")]),
    "데이터 평문 전송": ("같은 망에서 비밀번호 · 쿠키를 엿볼 수 있음", []),
    "쿠키 보안 속성": ("스크립트로 쿠키를 읽거나 다른 사이트 요청에 쿠키가 따라감",
                [("py", 'resp.set_cookie("sid", sid)', 'resp.set_cookie("sid", sid, httponly=True, secure=True, samesite="strict")')]),
    "CORS 설정": ("아무 사이트나 사용자의 로그인 상태로 API 를 호출하고 응답을 읽을 수 있음",
                [("py", 'allow_origins=["*"]', 'allow_origins=["https://app.company.local"]')]),
    "보안 헤더 (클릭재킹 · 스크립트 제한)": ("다른 사이트가 화면을 투명하게 덮어 클릭을 가로채거나, XSS 가 막히지 않음",
                                [("py", "# 응답 헤더 없음",
                                  'resp.headers["Content-Security-Policy"] = "default-src \'self\'; frame-ancestors \'none\'"\nresp.headers["X-Content-Type-Options"] = "nosniff"')]),
}


def todo(sast: list[dict], dper: dict[str, dict], services: list[str]) -> list[dict]:
    """조치 목록: 취약 · 부분 판정 (항목 × 서비스) 하나가 한 줄. 위치 · 실제 코드나 요청 · 위험 · 고치는 법을 함께 담는다."""
    out = []
    for x in sast:
        for svc, c in zip(services, x["cells"]):
            if c["v"] not in ("bad", "mid"):
                continue
            locs = [{"where": f"{h['file']}:{h['line']}" if h.get("line") else h.get("file", ""), "what": h["title"] + (f" — {h['detail']}" if h.get("detail") else ""),
                     "code": h.get("code") or h.get("evidence", ""), "tool": h.get("tool", ""),
                     "fix": (h.get("fix") or {}).get("description", "") if not str((h.get("fix") or {}).get("description", "")).startswith("수동 조치: 진단서") else ""}
                    for h in c["hits"]]
            out.append({"src": "SAST", "v": c["v"], "svc": svc, "cat": x["cat"], "name": x["name"], "why": c["why"], "locs": locs, "more": c["more"]})
    for svc, d in dper.items():
        for it in d.get("items", []):
            if it["v"] in ("bad", "mid"):
                locs = [{"where": e["req"], "what": e["why"], "code": (f"응답 {e['status']} · " if e.get("status") else "") + e["body"], "fix": ""} for e in it.get("evs", [])]
                out.append({"src": "DAST", "v": it["v"], "svc": svc, "cat": it["cat"], "name": it["name"], "why": it["why"], "locs": locs, "more": max(0, len(it["hits"]) - len(locs))})
    fixes = {**{("SAST", x[1]): x[-1] for x in SAST}, **{("DAST", x[1]): x[-1] for x in DAST}}
    for t in out:
        risk, ex = GUIDE.get(t["name"], ("", []))
        t.update(risk=risk, fix=fixes[t["src"], t["name"]], examples=[{"lang": a, "before": b, "after": c} for a, b, c in ex])
    return sorted(out, key=lambda t: (t["v"] != "bad", t["src"], t["svc"]))


# 양호 근거용 보호 코드: 항목 이름 → (찾을 정규식, 대상 확장자 · 파일 이름, 보호 장치 설명). 찾으면 '보호 코드 확인', 없으면 '위험 패턴 없음'.
_PY, _JS = (".py",), (".js", ".ts", ".jsx", ".tsx", ".html", ".vue")
_CODE = _PY + _JS
GUARD = {
    "SQL 삽입": (r"""\.execute\(\s*(f?)["'][^"']*(\?|%s|:\w+)[^"']*["']\s*,|\bselect\(\w|\.query\(\w|\.filter(_by)?\(""", _PY, "바인딩 변수(? · %s · :name) 로 넘기는 쿼리 · ORM"),
    "코드 삽입": (r"json\.loads|yaml\.safe_load|ast\.literal_eval|JSON\.parse", _CODE, "데이터를 코드 대신 json · safe_load 로 해석"),
    "운영체제 명령어 삽입": (r"subprocess\.(run|call|Popen|check_output|check_call)\(\s*\[", _PY, "셸 없이 인자 목록으로 실행"),
    "크로스사이트 스크립트(XSS)": (r"\.textContent\s*=|createTextNode|escape\w*\(|html\.escape|markupsafe|\bautoescape", _JS + _PY, "값을 텍스트로 넣거나 이스케이프"),
    "자원 고갈 (제한 없는 조회)": (r"\bLIMIT\s+(\?|%s|:\w+|\d+)|\.limit\(|fetchmany|paginat", _PY, "조회 건수 제한 (LIMIT · 페이지)"),
    "적절한 인증 없는 중요 기능": (r"Depends\(\s*\w*(auth|user|login|session|require|partner|admin|current)\w*|login_required|@require\w*|get_current_user", _PY, "라우트에 붙은 인증 의존성"),
    "부적절한 인가 · 토큰 검증": (r"jwt\.decode\([^)]*algorithms\s*=|hmac\.compare_digest|secrets\.compare_digest", _PY, "서명 · 토큰 비교 검증"),
    "취약한 암호 알고리즘": (r"argon2|bcrypt|scrypt|pbkdf2|PasswordHasher|hash_password\(", _PY, "느린 비밀번호 해시 사용"),
    "중요정보 평문 저장": (r"argon2|bcrypt|scrypt|pbkdf2|PasswordHasher|hash_password\(|AESGCM|Fernet|fieldcrypt|encrypt\(", _PY, "해시 · 암호화 후 저장"),
    "하드코드된 중요정보": (r"os\.environ|os\.getenv|getenv\(|process\.env|load_dotenv", _CODE, "키 · 비밀번호를 환경 변수에서 읽음"),
    "부적절한 인증서 유효성 검증": (r"ssl\.create_default_context|cafile\s*=|verify\s*=\s*(True|[\"'/])", _PY, "인증서 검증 사용"),
    "반복된 인증 시도 제한": (r"(fail|attempt)\w*\s*(>=|>|\+=)|lockout|locked_until|too.many|status_code\s*=\s*429|\b429\b", _PY, "실패 횟수 · 잠금 처리"),
    "비밀번호 정책": (r"len\(\s*\w*(pw|password|passwd)\w*\s*\)\s*(<|>=|>)|(pw|password|passwd)\w*\s*:\s*\w+\s*=\s*Field\([^)]*min_length|name=[\"']?password[^>]*minlength|MIN_PW|validate_password\w*\(|password_policy", _CODE, "비밀번호 길이 검사"),
    "쿠키 · CORS 보안 설정": (r"[\"']?httponly[\"']?\s*[:=]\s*True|[\"']?samesite[\"']?\s*[:=]|allow_origins\s*=\s*\[\s*[^\]\s*]", _PY, "쿠키 속성 · 허용 출처 목록"),
    "안전하지 않은 임시 파일": (r"mkstemp|NamedTemporaryFile|TemporaryDirectory|mkdtemp", _PY, "안전한 임시 파일 함수"),
    "오류 메시지 정보노출": (r"exception_handler|errorhandler|debug\s*=\s*False|DEBUG\s*=\s*os\.", _PY, "오류 처리기 · 디버그 끔"),
    "불충분한 세션 관리": (r"[\"']exp[\"']\s*:|max_age\s*=|expires\s*=|SESSION_TTL|TTL\s*=|timedelta\(", _PY, "세션 · 토큰 만료 설정"),
    "접속기록 보관": (r"logging\.getLogger|access_log|audit_log|AUDIT|logger\.(info|warning)", _PY, "접속 · 감사 로그 기록"),
    "취약한 외부 구성요소": (r"^\s*[\w.\-\[\]]+\s*==\s*\d", (".txt",), "== 로 고정한 의존성 버전"),
    "배포 설정 강화": (r"^\s*USER\s+\w|cap_drop|no-new-privileges|127\.0\.0\.1:\d+:|NoNewPrivileges|ProtectSystem", ("Dockerfile", ".yml", ".yaml", ".service"), "비 root 실행 · 권한 제한"),
}
