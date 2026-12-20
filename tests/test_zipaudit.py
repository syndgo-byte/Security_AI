import zipfile

import pytest

from security import zipaudit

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
