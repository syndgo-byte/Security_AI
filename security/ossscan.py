"""오픈소스 정적 분석 도구 연결: Bandit(Python) · Semgrep(여러 언어). 둘 다 코드를 파싱만 하고 실행하지 않는다.

폐쇄망: Semgrep 은 규칙을 인터넷에서 받지 않도록 data/semgrep-rules (반입한 공식 규칙 yaml) 만 쓴다. 도구가 없으면 건너뛴다.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

RULES = Path(os.environ.get("SEMGREP_RULES", Path(__file__).resolve().parent.parent / "data" / "semgrep-rules"))
SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
ENV = dict(os.environ, PYTHONUTF8="1", SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0")
LANG = {".py": ["python"], ".js": ["javascript"], ".jsx": ["javascript"], ".mjs": ["javascript"], ".ts": ["typescript", "javascript"],
        ".tsx": ["typescript", "javascript"], ".vue": ["javascript"], ".java": ["java"], ".go": ["go"], ".php": ["php"], ".html": ["html"]}
# shortcut: 테스트 코드는 배포되지 않는다고 보고 제외, 테스트 폴더 이름이 다르면 걸림
SKIP = ("tests", "test", "node_modules", "dist", "build", ".venv", "venv", ".handoff")


def _cwe(v) -> int | None:
    m = re.search(r"(\d+)", str(v[0] if isinstance(v, list) and v else v or ""))
    return int(m.group(1)) if m else None


def _f(svc, tool, rule, sev, title, file, line, detail, cwe) -> dict:
    return {"service": svc, "category": tool, "rule": rule, "severity": sev, "title": title, "file": file, "line": line,
            "detail": detail, "evidence": "", "fix": None, "cwe": cwe, "tool": tool, "id": f"{rule}|{file}|{line}"}


def bandit(svc: str, root: Path) -> tuple[list[dict], str]:
    try:
        import bandit  # noqa: F401
    except ImportError:
        return [], "Bandit 미설치"
    p = subprocess.run([sys.executable, "-m", "bandit", "-r", str(root), "-f", "json", "-q", "-s", "B101",
                        "-x", ",".join(str(root / d) for d in SKIP)], capture_output=True, text=True, encoding="utf-8", env=ENV, timeout=600)
    try:
        rs = json.loads(p.stdout or "{}").get("results", [])
    except json.JSONDecodeError:
        return [], "Bandit 실행 실패: " + (p.stderr or "")[-200:]
    return [_f(svc, "bandit", "BANDIT-" + r["test_id"], SEV.get(r["issue_severity"], "low"), r["issue_text"][:160],
               Path(r["filename"]).resolve().relative_to(root.resolve()).as_posix(), r["line_number"],
               f"Bandit {r['test_id']} {r['test_name']} · 확신도 {r['issue_confidence']}", (r.get("issue_cwe") or {}).get("id"))
            for r in rs if r["issue_severity"] != "LOW"], f"Bandit {sum(r['issue_severity'] != 'LOW' for r in rs)}건 (LOW 제외)"


HOT = re.compile(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function")


def _line(path: Path, a: int, b: int) -> int:
    """HTML 의 <script> 전체에 걸린 결과는 시작 줄 대신 위험 호출이 있는 줄로."""
    # shortcut: 위험 호출 낱말로만 찾음, 다른 규칙은 시작 줄 그대로
    if path.suffix.lower() not in (".html", ".htm", ".vue") or b <= a:
        return a
    ls = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return next((n for n in range(a, min(b, len(ls)) + 1) if HOT.search(ls[n - 1])), a)


def semgrep(svc: str, root: Path) -> tuple[list[dict], str]:
    exe = shutil.which("semgrep")
    if not exe:
        return [], "Semgrep 미설치"
    if not RULES.is_dir():
        return [], f"Semgrep 규칙 없음 ({RULES})"
    exts = {q.suffix.lower() for q in root.rglob("*") if q.suffix}
    dirs = sorted({d for e, ds in LANG.items() if e in exts for d in ds if (RULES / d).is_dir()})
    if not dirs:
        return [], "Semgrep 대상 언어 없음"
    cmd = [exe, "scan", *[a for d in dirs for a in ("--config", str(RULES / d))], "--json", "--metrics=off", "--disable-version-check", "-q", "--timeout", "30", "-j", "2"]
    for d in SKIP:
        cmd += ["--exclude", d]
    p = subprocess.run(cmd + [str(root)], capture_output=True, text=True, encoding="utf-8", env=ENV, timeout=900)
    try:
        rs = json.loads(p.stdout or "{}").get("results", [])
    except json.JSONDecodeError:
        return [], "Semgrep 실행 실패: " + (p.stderr or "")[-200:]
    out = []
    django = any("django" in f.read_text(encoding="utf-8", errors="ignore").lower()
                 for pat in ("requirements*.txt", "pyproject.toml") for f in root.rglob(pat))
    for r in rs:
        md = r["extra"].get("metadata", {})
        if md.get("category", "security") != "security":  # correctness · best-practice 는 보안 진단 아님
            continue
        if "django" in r["check_id"] and not django:  # Flask·Jinja 템플릿에 Django 규칙이 오탐
            continue
        sev = SEV.get(r["extra"].get("severity"), "low")
        if "audit" in md.get("subcategory", []) and sev == "high":
            sev = "medium"  # audit 규칙은 '검토할 곳' 힌트라 취약 확정으로 두지 않음
        out.append(_f(svc, "semgrep", "SG-" + r["check_id"].split(".")[-1], sev,
                      r["extra"].get("message", "")[:160].strip(), Path(r["path"]).resolve().relative_to(root.resolve()).as_posix(),
                      _line(Path(r["path"]), r["start"]["line"], r["end"]["line"]), f"Semgrep {r['check_id']} · 확신도 {md.get('confidence', '?')}", _cwe(md.get("cwe"))))
    return out, f"Semgrep {len(out)}건 (규칙 {sum(1 for d in dirs for _ in (RULES / d).rglob('*.yaml'))}개: {', '.join(dirs)})"


def run(svc: str, root: Path) -> tuple[list[dict], list[str]]:
    fs, notes = [], []
    for tool in (bandit, semgrep):
        try:
            f, n = tool(svc, root)
        except (subprocess.TimeoutExpired, OSError, ValueError) as e:
            f, n = [], f"{tool.__name__} 실패: {e}"
        fs += f
        notes.append(n)
    return fs, notes
