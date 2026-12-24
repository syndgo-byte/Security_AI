import zipfile

import pytest

from security import checklist, ossscan, zipaudit


@pytest.fixture(autouse=True)
def _no_tools(monkeypatch):
    # Semgrep 은 작은 폴더에도 1~3분 걸려 시험에서는 끈다 (연결은 test_tool_findings_go_to_items 에서)
    monkeypatch.setattr(ossscan, "run", lambda svc, root: ([], ["시험: 도구 끔"]))


def test_tool_findings_go_to_items():
    f = lambda cwe: {"rule": "SG-x", "severity": "high", "title": "t", "file": "a.py", "line": 1, "cwe": cwe, "tool": "semgrep"}
    info = {"s": {"langs": {"Python": 1}, "deps": [], "api": []}}
    rows = {r["name"]: r["cells"][0] for r in checklist.sast_items({"s": [f(22), f(78), f(99999)]}, info)}
    assert rows["경로 조작"]["v"] == "bad" and rows["운영체제 명령어 삽입"]["v"] == "bad"
    assert rows["기타 (도구 발견)"]["hits"][0]["cwe"] == 99999 and rows["SQL 삽입"]["v"] != "bad"

APP = '''from fastapi import FastAPI, Depends
import sqlite3
app = FastAPI()
API_KEY = "sk-live-1234567890abcdefghijklmnop"

@app.get("/items/{q}")
def items(q: str):
    con = sqlite3.connect("x.db")
    return con.execute(f"SELECT * FROM items WHERE name = '{q}'").fetchall()

@app.post("/admin/users", dependencies=[Depends(require_admin)])
def add_user():
    return {}
'''


def make_zip(tmp_path, files):
    z = tmp_path / "src.zip"
    with zipfile.ZipFile(z, "w") as zf:
        for name, body in files.items():
            zf.writestr(name, body)
    return z


def test_rejects_zip_slip(tmp_path):
    z = make_zip(tmp_path, {"../evil.py": "x"})
    with pytest.raises(ValueError, match="위험한 경로"):
        zipaudit.safe_extract(z, tmp_path / "out")
    assert not (tmp_path / "evil.py").exists()


def test_audit_finds_routes_and_flaws(tmp_path):
    z = make_zip(tmp_path, {"proj/api/requirements.txt": "fastapi\n", "proj/api/main.py": APP,
                            "proj/api/routes/partner.py": 'router = APIRouter(prefix="/partner")\nME = Depends(require("hall"))\n@router.get("/me")\ndef me(user=ME):\n    pass\n',
                            "proj/api/app.py": 'app.include_router(partner.router, prefix="/v1")\n',
                            "proj/web/package.json": '{"dependencies":{}}', "proj/web/server.js": "app.get('/health', h)\n"})
    r = zipaudit.audit(z, offline=True)
    assert set(r["services"]) == {"api", "web"}
    paths = {(a["method"], a["path"]) for a in r["services"]["api"]["api"]}
    assert {("GET", "/items/{q}"), ("POST", "/admin/users")} <= paths
    assert r["services"]["web"]["api"][0]["path"] == "/health"
    me = next(a for a in r["services"]["api"]["api"] if a["path"].endswith("/me"))
    assert me["path"] == "/v1/partner/me" and me["auth"] == "인증 흔적"
    rules = {f["rule"] for f in r["findings"]["api"]}
    assert any(x.startswith("SAST-PY-SQL") for x in rules)
    i = list(r["findings"]).index("api")
    sql = next(row for row in r["diag"] if row["rules"] and "SAST-PY-SQLI" in row["rules"] and row["law"].startswith("KISA"))
    assert sql["cells"][i][0] in ("bad", "mid") and sql["cells"][i][2][0]["code"]
    html = zipaudit.render(r)
    assert "__DATA__" not in html and "</script><script" not in html


def test_dast_matches_code_with_live_responses(tmp_path):
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            from urllib.parse import unquote
            u = unquote(self.path)
            if u.startswith("/v1/partner/items/"):
                return self._send(500, b"sqlite3.OperationalError: near \"'\": syntax error") if "'" in u else self._send(200, b'{"i":1}', "application/json")
            if u.startswith("/v1/partner/find"):
                return self._send(200, ("<html>" + u + "</html>").encode(), "text/html")
            code, body = {"/v1/partner/me": (200, b'{"me":1}'), "/locked": (401, b"no"),
                          "/docs": (200, b"<html>swagger-ui</html>")}.get(self.path, (404, b'Traceback (most recent call last):\n  File "/app/x.py", line 3'))
            self._send(code, body)

        def _send(self, code, body, ctype="text/plain"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

        def do_POST(self):
            raise AssertionError("쓰기 요청을 보내면 안 됨")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        z = make_zip(tmp_path, {"api/requirements.txt": "fastapi\n",
                                "api/routes/partner.py": 'router = APIRouter(prefix="/partner")\nME = Depends(require("hall"))\n@router.get("/me")\ndef me(user=ME):\n    pass\n'
                                                         '@router.get("/locked", dependencies=[Depends(require_admin)])\ndef l(): pass\n@router.post("/w")\ndef w(): pass\n'
                                                         '@router.get("/items/{q}")\ndef it(q): pass\n@router.get("/find")\ndef fd(): pass\n',
                                "api/app.py": 'app.include_router(partner.router, prefix="/v1")\n'})
        with pytest.raises(ValueError, match="없는 서비스"):
            zipaudit.audit(z, offline=True, urls=["nope=http://127.0.0.1:1"])
        r = zipaudit.audit(z, offline=True, urls=[f"http://127.0.0.1:{srv.server_port}"])
        quiet = zipaudit.audit(z, offline=True, urls=[f"http://127.0.0.1:{srv.server_port}"], passive=True)
    finally:
        srv.shutdown()
    api = {a["path"]: a for a in r["services"]["api"]["api"]}
    assert api["/v1/partner/me"]["dast"] == "열림" and api["/v1/partner/w"]["dast"].startswith("보내지 않음")
    rules = {f["rule"] for f in r["dast"]["api"]["findings"]}
    assert {"DAST-AUTH-OPEN", "DAST-ERROR-LEAK", "WEB-EXPOSED-OPENAPI"} <= rules
    authz = next(row for row in r["diag"] if row["article"].startswith("2-2 "))
    cell = authz["cells"][0]
    assert cell[0] == "na" and cell[3] == "bad"
    assert any(c[6] for row in r["diag"] for c in row["cells"])  # 코드 양호인데 실제 발견
    items = {i["key"]: i for i in r["dast"]["api"]["items"]}
    assert items["sqli"]["v"] == "bad" and items["xss"]["v"] == "bad" and items["authn"]["v"] == "bad"
    assert items["sqli"]["reqs"] and items["sqli"]["reqs"][0]["req"].startswith("GET /")
    assert {i["key"]: i for i in quiet["dast"]["api"]["items"]}["sqli"]["v"] == "na"
    sast = {x["name"]: x for x in r["sast"]}
    assert sast["적절한 인증 없는 중요 기능"]["cells"][0]["v"] == "mid"  # POST /w 인증 흔적 없음
    ok = sast["코드 삽입"]["cells"][0]  # 양호 근거: json.loads 같은 보호 코드 위치, 없으면 '위험 패턴 없음'
    assert ok["v"] == "ok" and ok["basis"] in ("guard", "absent") and (ok["guards"] or ok["basis"] == "absent")
    assert "응답 상태" in {i["key"]: i for i in r["dast"]["api"]["items"]}["trav"]["why"]
    td = {(t["src"], t["name"]): t for t in r["todo"]}
    sq = td["DAST", "SQL 삽입"]  # 조치 목록: 보낸 요청 · 받은 응답 · 위험 · 고친 예시까지
    assert sq["v"] == "bad" and sq["locs"][0]["where"].startswith("GET /") and "OperationalError" in sq["locs"][0]["code"]
    assert sq["risk"] and sq["examples"][0]["after"] and r["todo"][0]["v"] == "bad"
    assert ".py:" in td["SAST", "적절한 인증 없는 중요 기능"]["locs"][0]["where"]
    assert "__DATA__" not in zipaudit.render(r)


def test_global_login_middleware_counts_as_auth(tmp_path):
    (tmp_path / "app.py").write_text(
        'PUBLIC_PATHS = {"/login", "/register"}\n'
        '@app.middleware("http")\nasync def guard(request, call_next):\n    return JSONResponse({}, status_code=401)\n\n'
        '@app.post("/api/save")\ndef save(): pass\n\n@app.post("/register")\ndef reg(): pass\n', encoding="utf-8")
    api = {a["path"]: a["auth"] for a in zipaudit.extract_api(tmp_path)[0]}
    assert api == {"/api/save": "인증 흔적", "/register": "확인 안 됨"}


def test_non_login_middleware_is_not_auth(tmp_path):
    (tmp_path / "app.py").write_text(  # CSRF · 헤더 미들웨어만 있고 /login 화면이 따로 있는 파일
        '@app.middleware("http")\nasync def csrf(request, call_next):\n    return JSONResponse({}, status_code=403)\n\n'
        '@app.get("/health")\ndef health(): pass\n\n@app.get("/partner/login")\ndef page(): pass\n', encoding="utf-8")
    assert {a["auth"] for a in zipaudit.extract_api(tmp_path)[0]} == {"확인 안 됨"}


def test_require_default_and_multiline_signature(tmp_path):
    (tmp_path / "r.py").write_text(
        '@router.get("/a/{x}")\nasync def a(x: int, user=auth.require("hall")):\n    pass\n\n'
        '@router.get("/b")\nasync def b(\n    q: str = "",\n    page: int = 1,\n    size: int = 9,\n    user=require("admin"),\n):\n    pass\n\n'
        '@router.get("/c")\nasync def c():\n    pass\n', encoding="utf-8")
    api = {a["path"]: a["auth"] for a in zipaudit.extract_api(tmp_path)[0]}
    assert api == {"/a/{x}": "인증 흔적", "/b": "인증 흔적", "/c": "확인 안 됨"}


def test_http_server_routes_and_auth_gate(tmp_path):
    (tmp_path / "srv.py").write_text(
        "class H(BaseHTTPRequestHandler):\n    def do_POST(self):\n        path = self.path\n"
        "        if path == '/api/login':\n            return\n"
        "        user = get_user_by_token(self.get_token())\n        if not user:\n            self.send_json({}, 401)\n            return\n"
        "        if path in ('/api/save', '/api/delete'):\n            pass\n", encoding="utf-8")
    api = {a["path"]: a["auth"] for a in zipaudit.extract_api(tmp_path)[0]}
    assert api == {"/api/login": "확인 안 됨", "/api/save": "인증 흔적", "/api/delete": "인증 흔적"}


def test_empty_path_and_api_route_get_router_prefix(tmp_path):
    (tmp_path / "r.py").write_text(
        'router = APIRouter(prefix="/infra")\n@router.get("")\ndef a():\n    pass\n\n'
        '@router.api_route("/{path:path}", methods=["GET", "POST"])\ndef b(path):\n    pass\n', encoding="utf-8")
    assert {(a["method"], a["path"]) for a in zipaudit.extract_api(tmp_path)[0]} == {
        ("GET", "/infra"), ("GET", "/infra/{path:path}"), ("POST", "/infra/{path:path}")}


def test_dast_filter_and_path_spelling_bypass(tmp_path):
    import http.server
    import threading
    from urllib.parse import unquote
    from security import dast

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            u = unquote(self.path)
            if u == "/me":  # 문자열 비교로만 막음 → /me/ 는 열림
                return self._send(401, b"no")
            if u.rstrip("/") == "/me":
                return self._send(200, b'{"me":1}')
            if u.startswith("/items/"):
                if "'" in u:  # 필터는 한 번만 풀어서 봄
                    return self._send(403, b"blocked")
                if "'" in unquote(u):  # 앱은 한 번 더 풂
                    return self._send(500, b"sqlite3.OperationalError: syntax error")
                return self._send(200, b'{"i":1}')
            if u == "/.git/config":
                return self._send(200, b"[core]\n\trepositoryformatversion = 0")
            self._send(404, b"nf")

        def _send(self, code, body):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        api = [{"method": "GET", "path": "/me", "auth": "인증 흔적", "file": "a.py", "line": 1},
               {"method": "GET", "path": "/items/{q}", "auth": "확인 안 됨", "file": "a.py", "line": 2}]
        r = dast.run("svc", f"http://127.0.0.1:{srv.server_port}", api)
    finally:
        srv.shutdown()
    items = {i["key"]: i for i in r["items"]}
    rules = {f["rule"] for f in r["findings"]}
    assert items["pathbyp"]["v"] == "bad" and items["evade"]["v"] == "bad" and items["sqli"]["v"] != "bad"
    assert {"DAST-AUTH-BYPASS", "DAST-FILTER-BYPASS", "WEB-EXPOSED-GIT"} <= rules
    assert "2중 인코딩" in items["evade"]["why"] and "끝 /" in items["pathbyp"]["why"]
