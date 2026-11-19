"""KISA 위협 대응 권고 점검 — TR-01 BPFDoor, TR-02 리눅스 커널 루트킷 (읽기 전용).

침해 흔적이라 자동 조치하지 않는다: 증거 보존 후 보호나라 신고가 먼저다.
포트(42391~43390·8000) 점검은 개발 서버 오탐이 많아 넣지 않았다.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess

from ..findings import Finding, Fix
from .host import SERVICE, Host

REPORT = Fix("수동 조치: 서버 격리·증거 보존 후 보호나라 침해사고 신고 (https://www.boho.or.kr/kr/report/list.do?menuNo=205034)")
SYSCONFIG_AUTORUN = re.compile(r"\[\s*-f\s+/[^]]+\]\s*&&\s*/")
BPF_MAGIC = re.compile(r"\b(21139|29269|960051513|36204|40783)\b")
DISGUISE = {"abrtd", "udevd", "cmathreshd", "sgaSolAgent", "atd", "pickup"}
TMP_DIRS = ("/dev/shm/", "/tmp/", "/var/tmp/")
BENIGN_EMPTY = {"xtables.lock", "utmp"}
ROOTKIT_SCANNER = os.getenv("KISA_ROOTKIT_SCANNER", "")   # KISA 공식 rootkit_detect_scanner*.sh 경로


def _f(rule: str, sev: str, title: str, file: str, detail: str, evidence: str) -> Finding:
    return Finding(SERVICE, "threat", rule, sev, title, file, 0, detail, evidence[:200], REPORT)


def _proc(h: Host) -> list[dict]:
    """pid · 실제 실행 파일(exe) · argv0 · 환경변수. 권한 없어 못 읽는 프로세스는 건너뛴다."""
    d = h.p("proc")
    out = []
    for p in d.iterdir() if d.is_dir() else []:
        if not p.name.isdigit():
            continue
        try:
            exe = os.readlink(p / "exe") if h.real else (p / "exe").read_text().strip()
        except OSError:
            exe = ""
        try:
            argv0 = (p / "cmdline").read_bytes().split(b"\0")[0].decode(errors="replace")
        except OSError:
            argv0 = ""
        try:
            env = dict(x.split("=", 1) for x in (p / "environ").read_bytes().decode(errors="replace").split("\0") if "=" in x)
        except OSError:
            env = {}
        out.append({"pid": p.name, "exe": exe, "argv0": argv0, "env": env})
    return out


def _packet_filters(h: Host) -> str:
    if not (h.real and shutil.which("ss")):
        return ""
    try:
        return subprocess.run(["ss", "-0pb"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def bpfdoor(h: Host) -> list[Finding]:
    out: list[Finding] = []
    run = h.p("var/run")
    for f in sorted(run.glob("*.pid")) + sorted(run.glob("*.lock")) if run.is_dir() else []:
        st = f.stat()
        if st.st_size == 0 and f.name not in BENIGN_EMPTY and (not h.real or st.st_mode & 0o777 == 0o644):
            out.append(_f("THREAT-BPFDOOR-PIDFILE", "medium", f"BPFDoor 의심 빈 파일: /var/run/{f.name}", f"var/run/{f.name}",
                          "BPFDoor 는 0바이트·644 권한의 pid/lock 파일을 중복 실행 방지용으로 남깁니다. 어떤 프로세스가 만든 파일인지 확인하세요.",
                          f.name))
    conf = h.p("etc/sysconfig")
    for f in sorted(conf.rglob("*")) if conf.is_dir() else []:
        if f.is_file():
            for n, ln in enumerate(f.read_text(errors="replace").splitlines(), 1):
                if SYSCONFIG_AUTORUN.search(ln):
                    out.append(_f("THREAT-BPFDOOR-AUTORUN", "high", "BPFDoor 의심 자동 실행 구문", f.relative_to(h.root).as_posix(),
                                  f"'[ -f 경로 ] && 경로' 형태로 부팅 때 실행 파일을 띄우는 구문입니다 ({n}번째 줄).", ln.strip()))
    for m in BPF_MAGIC.finditer(_packet_filters(h)):
        out.append(_f("THREAT-BPFDOOR-MAGIC", "critical", "BPFDoor 매직넘버를 가진 BPF 필터", "",
                      "패킷 소켓에 BPFDoor 매직패킷 필터가 붙어 있습니다. 포트를 열지 않고 원격 셸을 받는 백도어입니다.", m.group(0)))
        break
    for p in _proc(h):
        exe, env, base = p["exe"], p["env"], os.path.basename(p["argv0"])
        if exe.endswith("(deleted)") and exe.startswith(TMP_DIRS):
            out.append(_f("THREAT-BPFDOOR-DELETED", "critical", f"삭제된 임시 파일로 실행 중인 프로세스 (pid {p['pid']})", "",
                          "실행 파일을 지운 채 메모리에서만 도는 프로세스입니다. BPFDoor 는 /dev/shm 에 복사 후 원본을 지웁니다.", exe))
        if env.get("HOME") == "/tmp" and env.get("HISTFILE") == "/dev/null" and env.get("MYSQL_HISTFILE") == "/dev/null":
            out.append(_f("THREAT-BPFDOOR-ENV", "critical", f"BPFDoor 셸 환경변수 (pid {p['pid']})", "",
                          "HOME=/tmp · HISTFILE=/dev/null · MYSQL_HISTFILE=/dev/null 을 모두 가진 프로세스입니다.", exe or p["argv0"]))
        if base in DISGUISE and exe and os.path.basename(exe.replace(" (deleted)", "")) != base:
            out.append(_f("THREAT-BPFDOOR-DISGUISE", "high", f"이름 위장 프로세스: {base} (pid {p['pid']})", "",
                          "프로세스 이름과 실제 실행 파일이 다릅니다. BPFDoor 가 쓰는 위장 이름입니다.", f"{p['argv0']} → {exe}"))
    return out


def rootkit(h: Host) -> tuple[list[Finding], str]:
    """KISA 공식 점검 스크립트를 돌려 [ALERT] 줄만 읽는다. 숨김 파일 탐지(아이노드 비교)는 직접 구현하지 않는다."""
    if not ROOTKIT_SCANNER:
        return [], "KISA_ROOTKIT_SCANNER 미설정 — 루트킷 점검 생략"
    if not (h.real and os.path.isfile(ROOTKIT_SCANNER)):
        return [], f"루트킷 점검 도구 없음: {ROOTKIT_SCANNER}"
    try:
        r = subprocess.run(["sh", ROOTKIT_SCANNER], capture_output=True, text=True, timeout=600,
                           cwd=os.path.dirname(ROOTKIT_SCANNER))
    except (OSError, subprocess.SubprocessError) as e:
        return [], f"루트킷 점검 실패: {e}"
    alerts = [ln.strip() for ln in r.stdout.splitlines() if "[ALERT]" in ln]
    return [_f("THREAT-ROOTKIT", "critical", "KISA 루트킷 점검 경보", "", "\n".join(alerts[:20]), alerts[0])] if alerts else [], "ok"
