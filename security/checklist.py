"""진단 항목표. SAST = KISA 소프트웨어 보안약점 진단가이드 분류, DAST = KISA 주요정보통신기반시설 웹 취약점 점검 항목.

판정 4단계: bad 취약 · mid 부분(확인 필요) · ok 양호(점검 범위 안에서 발견 없음) · na 판단 불가(점검할 대상·규칙 없음).
"""
from __future__ import annotations

SEV = {"critical": 3, "high": 3, "medium": 2, "low": 1}
WRITE = ("POST", "PUT", "PATCH", "DELETE")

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

# (분류, 항목, 점검 내용, 점검 방법, 키, 공격 문자열 사용, 조치)
DAST = [
    ("입력값 검증", "SQL 삽입", "입력값에 따옴표를 넣으면 DB 오류가 응답에 나오는지",
     "경로 변수 · ?q= 에 1' 와 1\" 를 넣어 GET, DB 오류 문구(SQLSTATE · OperationalError · syntax error 등) 확인", "sqli", True,
     "바인딩 변수 사용, DB 오류는 일반 문구로"),
    ("입력값 검증", "크로스사이트 스크립트(XSS)", "입력값의 스크립트 표식이 화면에 그대로 다시 나오는지",
     "경로 변수 · ?q= 에 표식 문자열(<svg …>)을 넣어 GET, HTML 응답에 이스케이프 없이 나오는지 확인", "xss", True,
     "출력 시 HTML 이스케이프, CSP 적용"),
    ("입력값 검증", "경로 추적", "경로 변수로 서버 파일을 읽을 수 있는지",
     "경로 변수에 ../../../etc/passwd · ..\\..\\windows\\win.ini 를 넣어 GET, 파일 내용 확인", "trav", True,
     "파일 이름 허용 목록 · 기준 폴더 밖 접근 차단"),
    ("인증 · 인가", "불충분한 인증", "코드에 인증이 있는 API 가 로그인 없이 막히는지",
     "SAST 에서 인증 흔적이 있는 GET API 를 쿠키 · 토큰 없이 호출, 401 · 403 · 로그인 이동이면 정상", "authn", False,
     "해당 라우터에 인증 의존성 적용"),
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
     "/.env · /.git/HEAD · /static/ · /uploads/ · /files/ 를 GET, 내용 · 목록 화면 확인", "files", False,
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
            hits = [f for f in fs if f["rule"] in rules]
            if "@WRITE-NOAUTH" in rules:
                for a in info[svc]["api"]:
                    if a["method"] in WRITE and a["auth"] != "인증 흔적":
                        hits.append({"rule": "WRITE-NOAUTH", "severity": "medium", "title": "인증 흔적 없는 쓰기 API",
                                     "file": a["file"], "line": a["line"], "detail": f"{a['method']} {a['path']}", "code": a.get("code", "")})
                scope += f" · 쓰기 API {sum(a['method'] in WRITE for a in info[svc]['api'])}개"
            if hits:
                v = worst(hits)
                why = f"{len(hits)}건 발견: " + " · ".join(dict.fromkeys(h["title"] for h in hits))
            elif not need:
                v, why = "na", f"점검 대상 없음 ({scope})"
            else:
                v, why = "ok", f"{scope}에서 해당 패턴을 찾지 못함"
            cells.append({"v": v, "why": why[:220], "scope": scope, "hits": hits[:12], "more": max(0, len(hits) - 12)})
        rows.append({"cat": cat, "name": name, "what": what, "how": how, "rules": [r for r in rules if not r.startswith("@")],
                     "fix": fix, "cells": cells})
    return rows
