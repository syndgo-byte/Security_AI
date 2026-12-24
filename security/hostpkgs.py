"""서버 OS 패키지(rpm · dpkg) 취약점 대조 — 폐쇄망 전용, 서버에 접속하지 않는다.

담당자가 서버에서 직접 만든 목록 파일만 읽는다 (COLLECT 참고).
배포판 → OSV 생태계 이름 맵, ID_LIKE 검증, 커널 패키지 판별은 pkgscope 에서 가져옴:
  https://github.com/kodex-sec/pkgscope  커밋 6f7924e, MIT License (c) kodex-sec
  (ps_config.py "ecosystems", ps_vulndb.ecosystems_for · _like_version_ok, ps_data._RPM_KERNEL 등)
pkgscope 는 판정을 api.osv.dev 에 맡기지만, 여기는 반입한 OSV 색인으로 직접 판정하므로
rpmvercmp · dpkg 버전 비교를 따로 구현했다 (tests/test_hostpkgs.py 의 rpm · dpkg 공식 벡터로 검증).
"""
from __future__ import annotations

import functools
import json
import re

from . import offline as off

COLLECT = {
    "rpm": "{ cat /etc/os-release; echo ---; uname -r; echo ---; "
           "rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\n'; } > pkgs.txt",
    "dpkg": "{ cat /etc/os-release; echo ---; uname -r; echo ---; "
            "dpkg-query -W -f '${Package}\\t${Version}\\t${source:Package}\\n'; } > pkgs.txt",
}

_RH = ["Red Hat:enterprise_linux:{major}::baseos", "Red Hat:enterprise_linux:{major}::appstream"]
ECOSYSTEMS = {   # pkgscope ps_config.py 에서 rpm · dpkg 배포판만 (apk 는 버전 비교가 없어 뺌)
    "rhel": _RH + ["Red Hat:enterprise_linux:{major}::crb"],
    "rhel:10": ["Red Hat:enterprise_linux:{minor_range}"],
    "rocky": ["Rocky Linux:{major}"] + _RH + ["Red Hat:enterprise_linux:{major}::crb"],
    "rocky:10": ["Rocky Linux:{major}", "Red Hat:enterprise_linux:{minor_range}"],
    "almalinux": ["AlmaLinux:{major}"] + _RH + ["Red Hat:enterprise_linux:{major}::crb"],
    "almalinux:10": ["AlmaLinux:{major}", "Red Hat:enterprise_linux:{minor_range}"],
    "centos": _RH,
    "ol": _RH,
    "debian": ["Debian:{major}"],
    "ubuntu": ["{ubuntu}"],
    "sles": ["SUSE:Linux Enterprise Server {major}{sp}",
             "SUSE:Linux Enterprise Module for Basesystem {major}{sp}",
             "SUSE:Linux Enterprise Module for Server Applications {major}{sp}",
             "SUSE:Linux Enterprise Module for Web and Scripting {major}{sp}",
             "SUSE:Linux Enterprise Module for Python 3 {major}{sp}"],
    "opensuse-leap": ["openSUSE:Leap {version}"],
}
_RPM_KERNEL = re.compile(r"^kernel(-(core|modules(-core|-extra)?|uek(-core)?|default|rt(-core)?))?$")
_DEB_KERNEL = re.compile(r"^linux-(image|modules|modules-extra|headers)-(unsigned-)?\d")
_ARCH_SUFFIX = re.compile(r"\.(x86_64|aarch64|ppc64le|s390x|i686|armv7hl|noarch)$")


def _like_version_ok(used: str, v: str) -> bool:
    """ID_LIKE 로 찾은 배포판에 이 버전이 실제로 있나 (Amazon 2023 → RHEL 2023 같은 빈 조회를 막는다)."""
    major = v.split(".")[0]
    if used == "ubuntu":
        return bool(re.match(r"^\d\d\.(04|10)$", v))
    if used == "debian":
        return major.isdigit() and int(major) < 40
    if used in ("rhel", "centos", "rocky", "almalinux"):
        return major.isdigit() and 6 <= int(major) < 40
    if used in ("sles", "opensuse-leap"):
        return major.isdigit() and int(major) < 40
    return True


def ecosystems_for(os_id: str, version_id: str, os_like: str = "") -> list[str]:
    v = str(version_id or "")
    parts = v.split(".")
    major, minor = parts[0], parts[1] if len(parts) > 1 else "0"
    tmpl, used = None, ""
    for cand in [(os_id or "").lower()] + (os_like or "").lower().split():
        if f"{cand}:{major}" in ECOSYSTEMS:
            tmpl, used = ECOSYSTEMS[f"{cand}:{major}"], cand
            break
        if cand in ECOSYSTEMS:
            tmpl, used = ECOSYSTEMS[cand], cand
            break
    if not tmpl or not v or (used != (os_id or "").lower() and not _like_version_ok(used, v)):
        return []   # 생태계를 모르면 '조회 안 함' — 깨끗하다고 보이지 않게
    sp = f" SP{minor}" if minor not in ("", "0") else ""
    ubuntu = ""
    if used == "ubuntu" and len(parts) >= 2:
        lts = parts[1] == "04" and parts[0].isdigit() and int(parts[0]) % 2 == 0
        ubuntu = f"Ubuntu:{v}:LTS" if lts else f"Ubuntu:{v}"
    out: list[str] = []
    for t in tmpl:
        ts = [t]
        if "{minor_range}" in t:
            n = int(minor) if minor.isdigit() else 0
            ts = [t.replace("{minor_range}", f"{major}.{i}") for i in range(n + 1)]
        for x in ts:
            e = x.format(major=major, minor=minor, version=v, sp=sp, ubuntu=ubuntu)
            if e and e not in out:
                out.append(e)
    return out


# ── 버전 비교 ─────────────────────────────────────────────
def _alnum(c: str) -> bool:
    return c.isascii() and c.isalnum()


def rpmvercmp(a: str, b: str) -> int:
    """rpm lib/rpmvercmp.c 와 같은 규칙 (~ 는 앞, ^ 는 뒤)."""
    if a == b:
        return 0
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not _alnum(a[i]) and a[i] not in "~^":
            i += 1
        while j < len(b) and not _alnum(b[j]) and b[j] not in "~^":
            j += 1
        ca, cb = a[i:i + 1], b[j:j + 1]
        if ca == "~" or cb == "~":
            if ca != "~":
                return 1
            if cb != "~":
                return -1
            i, j = i + 1, j + 1
            continue
        if ca == "^" or cb == "^":
            if not ca:
                return -1
            if not cb:
                return 1
            if ca != "^":
                return 1
            if cb != "^":
                return -1
            i, j = i + 1, j + 1
            continue
        if not (ca and cb):
            break
        isnum = ca.isdigit()
        pick = str.isdigit if isnum else (lambda c: c.isascii() and c.isalpha())
        si, sj = i, j
        while i < len(a) and pick(a[i]):
            i += 1
        while j < len(b) and pick(b[j]):
            j += 1
        x, y = a[si:i], b[sj:j]
        if not y:
            return 1 if isnum else -1
        if isnum:
            x, y = x.lstrip("0"), y.lstrip("0")
            if len(x) != len(y):
                return 1 if len(x) > len(y) else -1
        if x != y:
            return 1 if x > y else -1
    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


def _order(c: str) -> int:
    if not c or c.isdigit():
        return 0
    if c.isascii() and c.isalpha():
        return ord(c)
    return -1 if c == "~" else ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    """dpkg lib/dpkg/version.c verrevcmp."""
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            d = _order(a[i:i + 1]) - _order(b[j:j + 1])
            if d:
                return 1 if d > 0 else -1
            i, j = i + 1, j + 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first = 0
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            first = first or ord(a[i]) - ord(b[j])
            i, j = i + 1, j + 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first:
            return 1 if first > 0 else -1
    return 0


def _split_evr(v: str) -> tuple[int, str, str]:
    e, _, rest = v.rpartition(":") if ":" in v else ("0", "", v)
    ver, _, rel = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return (int(e) if e.isdigit() else 0), ver, rel


def evrcmp(mgr: str, a: str, b: str) -> int:
    (ea, va, ra), (eb, vb, rb) = _split_evr(a), _split_evr(b)
    if ea != eb:
        return 1 if ea > eb else -1
    cmp = rpmvercmp if mgr == "rpm" else _verrevcmp
    r = cmp(va, vb)
    if r or (mgr == "rpm" and not (ra and rb)):   # rpm: 한쪽에 release 가 없으면 버전만 본다
        return r
    return cmp(ra, rb)


# ── 목록 파일 읽기 ─────────────────────────────────────────
def parse(text: str) -> dict:
    """COLLECT 형식: os-release / --- / uname -r / --- / 패키지 줄(이름\\t버전\\t소스)."""
    blocks = re.split(r"(?m)^---\s*$", text.replace("\r\n", "\n"), maxsplit=2)
    if len(blocks) != 3:
        raise ValueError("목록 파일 형식이 아닙니다: '---' 줄 두 개로 os-release / uname -r / 패키지 목록을 나눠야 합니다")
    osr = {}
    for ln in blocks[0].splitlines():
        k, eq, v = ln.partition("=")
        if eq and re.fullmatch(r"[A-Z_]+", k.strip()):
            osr[k.strip()] = v.strip().strip('"\'')
    ecos = ecosystems_for(osr.get("ID", ""), osr.get("VERSION_ID", ""), osr.get("ID_LIKE", ""))
    mgr = "dpkg" if any(e.startswith(("Debian", "Ubuntu")) for e in ecos) else "rpm"
    pkgs = []
    for ln in blocks[2].splitlines():
        f = ln.split("\t")
        if len(f) < 2 or not f[0].strip() or not f[1].strip():
            continue
        name, evr, src = f[0].strip(), f[1].strip(), (f[2].strip() if len(f) > 2 else "")
        if mgr == "rpm":
            evr = re.sub(r"^\(none\):", "0:", evr)
            src = src[:-len(".src.rpm")].rsplit("-", 2)[0] if src.endswith(".src.rpm") else ""
        pkgs.append({"name": name, "evr": evr, "source": src if src and src != name else ""})
    return {"os": osr.get("PRETTY_NAME") or f"{osr.get('ID', '?')} {osr.get('VERSION_ID', '')}".strip(),
            "ecos": ecos, "mgr": mgr, "uname": blocks[1].strip().splitlines()[0].strip() if blocks[1].strip() else "",
            "pkgs": pkgs}


def kernel_running(mgr: str, name: str, evr: str, uname_r: str) -> bool | None:
    """커널 패키지면 지금 부팅된 커널인지 (pkgscope ps_data.kernel_running), 아니면 None."""
    if not uname_r or not (_RPM_KERNEL if mgr == "rpm" else _DEB_KERNEL).match(name):
        return None
    if mgr == "dpkg":
        return name.endswith("-" + uname_r)
    evr = re.sub(r"^\d+:", "", evr)
    base = _ARCH_SUFFIX.sub("", uname_r)
    if evr == base or evr.startswith(base + "."):
        return True
    flavorless = base.rsplit("-", 1)[0] if base.count("-") > 1 else base
    return evr == flavorless or evr.startswith(flavorless + ".")


def _kev() -> set[str]:
    p = off.DATA / "kev.json"
    try:
        return {v["cveID"] for v in json.loads(p.read_text(encoding="utf-8")).get("vulnerabilities", [])}
    except (OSError, ValueError, KeyError):
        return set()


def scan(text: str) -> dict:
    """반입 색인(data/osv/osv_<배포판>.json.gz)으로 판정. 결과 rows 는 KEV → 심각도 순."""
    from .scanners.deps import _severity
    h = parse(text)
    mgr, notes = h["mgr"], []
    key = functools.cmp_to_key(functools.partial(evrcmp, mgr))
    if not h["ecos"]:
        notes.append(f"'{h['os']}' 는 대조할 OSV 생태계가 없어 서버 부품을 조회하지 않았습니다 (rpm · dpkg 배포판만).")
    idx = {}
    for top in dict.fromkeys(e.split(":")[0] for e in h["ecos"]):
        idx[top] = off.osv_index(top)
        if idx[top] is None:
            notes.append(f"'{top}' 취약점 색인이 없습니다 — 인터넷 PC 에서 update-pack --eco \"{top}\" 로 묶어 반입하세요. 이 생태계는 조회 안 함.")
    checked = any(v is not None for v in idx.values())
    kev, rows = _kev(), []
    for p in h["pkgs"]:
        hits: dict[str, dict] = {}
        for eco in h["ecos"]:
            for n in dict.fromkeys(x for x in (p["name"], p["source"]) if x):
                for v in (idx.get(eco.split(":")[0]) or {}).get(n.lower(), []):
                    if v["id"] in hits or not off.affected(v, n, p["evr"], key, eco):
                        continue
                    fixed = [e["fixed"] for a in v["affected"] if a["package"].get("ecosystem") == eco
                             for r in a.get("ranges", []) for e in r.get("events", []) if "fixed" in e]
                    cves = sorted({i for i in [v["id"], *v.get("aliases", [])] if i.startswith("CVE-")})
                    hits[v["id"]] = {"id": v["id"], "cves": cves, "sev": _severity(v), "kev": bool(kev & set(cves)),
                                     "fixed": re.sub(r"^0:", "", max(fixed, key=key)) if fixed else "",
                                     "summary": v.get("summary", "")}
        rows.append({**p, "kernel": kernel_running(mgr, p["name"], p["evr"], h["uname"]),
                     "status": "취약" if hits else ("양호" if checked else "조회 안 함"),
                     "vulns": sorted(hits.values(), key=lambda x: (not x["kev"], _SEV.get(x["sev"], 9)))})
    rows.sort(key=lambda r: (r["status"] != "취약", not any(v["kev"] for v in r["vulns"]),
                             min((_SEV.get(v["sev"], 9) for v in r["vulns"]), default=9), r["name"]))
    return {"os": h["os"], "ecos": h["ecos"], "mgr": mgr, "uname": h["uname"], "rows": rows, "notes": notes}


_SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3}
