"""KISA 주요정보통신기반시설 Unix 서버 점검항목 중 파일만 읽어 판정할 수 있는 것 (읽기 전용).

U-23(SUID)·U-25(world writable)는 파일 시스템 전체 순회라 넣지 않았다.
U-34~61(finger·NFS·SNMP·FTP 등 서비스)은 해당 서비스가 있는 서버에서만 의미가 있어 제외했다.
"""
from __future__ import annotations

import re
from collections import Counter

from ..findings import Finding, Fix
from .host import SERVICE, Host

PERMS = {  # U-16 · U-18 — 실제 호스트에서만 (샌드박스 파일 권한은 의미 없음)
    "etc/passwd": ("U-16", 0o644, "/etc/passwd 권한 과다"),
    "etc/shadow": ("U-18", 0o400, "/etc/shadow 권한 과다"),
}


def _f(code: str, sev: str, title: str, file: str, detail: str, evidence: str, fix: str) -> Finding:
    return Finding(SERVICE, "cii", f"CII-{code}", sev, f"[{code}] {title}", file, 0, detail, evidence[:200], Fix(f"수동 조치: {fix}"))


def _sshd_root(h: Host) -> str | None:
    f = h.p("etc/ssh/sshd_config")
    if not f.exists():
        return None
    for ln in f.read_text(errors="replace").splitlines():
        m = re.match(r"\s*PermitRootLogin\s+(\S+)", ln, re.I)
        if m:
            return m.group(1).lower()
    return "prohibit-password"   # OpenSSH 7.0+ 기본값


def audit(h: Host) -> list[Finding]:
    out: list[Finding] = []
    root = _sshd_root(h)
    if root is not None and root != "no":
        out.append(_f("U-01", "high", "root 계정 원격 접속 허용", "etc/ssh/sshd_config",
                      "SSH 로 root 직접 로그인이 가능합니다. 일반 계정 로그인 후 su/sudo 를 쓰게 하세요.",
                      f"PermitRootLogin {root}", "sshd_config 에 PermitRootLogin no 후 sshd 재시작"))
    pw = h.p("etc/passwd")
    rows = [ln.split(":") for ln in pw.read_text(errors="replace").splitlines() if ln.count(":") >= 6] if pw.exists() else []
    zero = [r[0] for r in rows if r[2] == "0" and r[0] != "root"]
    if zero:
        out.append(_f("U-05", "high", "root 외 UID 0 계정", "etc/passwd", "root 와 같은 권한을 가진 계정이 있습니다.",
                      ", ".join(zero), "해당 계정 UID 변경 또는 삭제 (usermod -u)"))
    dup = [uid for uid, n in Counter(r[2] for r in rows).items() if n > 1 and uid != "0"]
    if dup:
        out.append(_f("U-10", "medium", "동일 UID 계정", "etc/passwd", "UID 가 같은 계정은 감사 기록에서 구분되지 않습니다.",
                      ", ".join(f"{u}: {'/'.join(r[0] for r in rows if r[2] == u)}" for u in dup), "계정마다 고유 UID 부여"))
    if h.real:
        for rel, (code, limit, title) in PERMS.items():
            f = h.p(rel)
            if f.exists():
                st = f.stat()
                mode = st.st_mode & 0o777
                if mode & ~limit or st.st_uid != 0:
                    out.append(_f(code, "high", title, rel, f"소유자 root, 권한 {oct(limit)[2:]} 이하여야 합니다.",
                                  f"uid={st.st_uid} mode={oct(mode)[2:]}", f"chown root {('/' + rel)}; chmod {oct(limit)[2:]} {('/' + rel)}"))
    return out
