"""폐쇄망 업데이트 묶음 — 인터넷 PC 에서 받아 zip 하나로 만들고(build), 폐쇄망에서 풀어 넣는다(apply).

묶음 안: osv_<생태계>.json.gz (OSV 전체 DB 를 패키지별로 줄인 색인), kev.json (CISA KEV), semgrep-rules/ (로컬 규칙 복사),
manifest.json (파일별 sha256 · 만든 날짜). 반입 시 sha256 이 하나라도 틀리면 아무것도 바꾸지 않는다.
deps 진단은 offline 이어도 data/osv 색인이 있으면 그것으로 CVE 를 대조한다 (외부 전송 없음).
"""
from __future__ import annotations

import datetime
import gzip
import hashlib
import json
import shutil
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

from . import ROOT

DATA = ROOT / "data"
OSV_ZIP = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ECOS = ("PyPI", "npm")


def _download(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "security-offline-pack"})
    with urllib.request.urlopen(req, timeout=120) as r, dest.open("wb") as f:
        shutil.copyfileobj(r, f, 1 << 20)


def index_osv(zpath: Path, eco: str) -> dict[str, list[dict]]:
    """OSV all.zip → {패키지명 소문자: [취약점 요약]}. deps._severity · _fixed_version 이 읽는 칸만 남긴다."""
    idx: dict[str, list[dict]] = {}
    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            if not info.filename.endswith(".json"):
                continue
            try:
                v = json.loads(z.read(info))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            for aff in v.get("affected") or []:
                pkg = aff.get("package") or {}
                pe = pkg.get("ecosystem") or ""
                if not (pe == eco or pe.startswith(eco + ":")) or not pkg.get("name"):   # 배포판: "Debian" 묶음에 "Debian:12" 등
                    continue
                idx.setdefault(pkg["name"].lower(), []).append({
                    "id": v["id"], "aliases": (v.get("aliases") or [])[:4], "summary": (v.get("summary") or "")[:200],
                    "severity": v.get("severity") or [], "database_specific": {"severity": (v.get("database_specific") or {}).get("severity", "")},
                    "affected": [{"package": {"name": pkg["name"], "ecosystem": pe}, "ranges": aff.get("ranges") or [], "versions": aff.get("versions") or []}]})
    return idx


def _sha(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def build(out: str, ecos=ECOS, rules: Path | None = None) -> dict:
    """인터넷 PC 에서 실행. 받는 곳: OSV(Google 저장소) · CISA. 보내는 것: 없음 (서비스 정보 전송 없음)."""
    rules = rules or DATA / "semgrep-rules"
    tmp = Path(tempfile.mkdtemp(prefix="offpack-"))
    try:
        stage = tmp / "pack"
        stage.mkdir()
        for eco in ecos:
            z = tmp / f"{eco}.zip"
            _download(OSV_ZIP.format(urllib.parse.quote(eco)), z)
            with gzip.open(stage / f"osv_{eco}.json.gz", "wt", encoding="utf-8") as f:
                json.dump(index_osv(z, eco), f, separators=(",", ":"))
            z.unlink()
        _download(KEV_URL, stage / "kev.json")
        json.loads((stage / "kev.json").read_text(encoding="utf-8"))   # 깨진 응답은 묶지 않는다
        if rules.is_dir():
            shutil.copytree(rules, stage / "semgrep-rules", ignore=shutil.ignore_patterns(".git"))
        files = {p.relative_to(stage).as_posix(): _sha(p) for p in sorted(stage.rglob("*")) if p.is_file()}
        man = {"made": datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9))).strftime("%Y-%m-%d %H:%M"),
               "ecosystems": list(ecos), "files": files}
        (stage / "manifest.json").write_text(json.dumps(man, ensure_ascii=False, indent=1), encoding="utf-8")
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for p in sorted(stage.rglob("*")):
                if p.is_file():
                    z.write(p, p.relative_to(stage).as_posix())
        return {"out": out, "made": man["made"], "files": len(files)}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def apply(zpath: str, data: Path = DATA) -> dict:
    """폐쇄망에서 실행. 검증이 끝난 뒤에만 data/ 의 osv · kev · semgrep-rules 를 바꾼다."""
    from .zipaudit import safe_extract
    tmp = Path(tempfile.mkdtemp(prefix="offapply-"))
    try:
        safe_extract(Path(zpath), tmp)
        man = json.loads((tmp / "manifest.json").read_text(encoding="utf-8"))
        bad = [n for n, h in man["files"].items() if not (tmp / n).is_file() or _sha(tmp / n) != h]
        if bad:
            raise ValueError(f"묶음 검증 실패 (손상·변조 의심) {len(bad)}개: {', '.join(bad[:5])}")
        data.mkdir(parents=True, exist_ok=True)
        (data / "osv").mkdir(exist_ok=True)
        for p in tmp.glob("osv_*.json.gz"):
            shutil.copy2(p, data / "osv" / p.name)
        if (tmp / "kev.json").is_file():
            shutil.copy2(tmp / "kev.json", data / "kev.json")
        if (tmp / "semgrep-rules").is_dir():
            shutil.rmtree(data / "semgrep-rules", ignore_errors=True)
            shutil.copytree(tmp / "semgrep-rules", data / "semgrep-rules")
        shutil.copy2(tmp / "manifest.json", data / "offline_manifest.json")
        return {"made": man["made"], "files": len(man["files"])}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def status(data: Path = DATA) -> dict:
    man = data / "offline_manifest.json"
    m = json.loads(man.read_text(encoding="utf-8")) if man.is_file() else {}
    return {"made": m.get("made"), "osv": sorted(p.name for p in (data / "osv").glob("*.json.gz")) if (data / "osv").is_dir() else [],
            "kev": (data / "kev.json").is_file(), "semgrep_rules": (data / "semgrep-rules").is_dir()}


_MIN = object()   # introduced "0": 비교 키 종류(tuple · cmp_to_key)와 무관한 최솟값
_CACHE: dict[str, dict] = {}


def osv_index(eco: str) -> dict | None:
    # shortcut: 색인 전체를 메모리에 올림 (npm 은 수백 MB 가능), 느리면 sqlite 색인으로
    p = DATA / "osv" / f"osv_{eco}.json.gz"
    if eco not in _CACHE and p.is_file():
        with gzip.open(p, "rt", encoding="utf-8") as f:
            _CACHE[eco] = json.load(f)
    return _CACHE.get(eco)


def affected(vuln: dict, name: str, version: str, vkey, eco: str | None = None) -> bool:
    """OSV 판정: 나열된 versions 에 있거나, ranges 의 introduced ≤ v < fixed (또는 ≤ last_affected).
    eco 를 주면 그 생태계(예: Debian:12) 항목만 본다."""
    for aff in vuln.get("affected") or []:
        if aff["package"]["name"].lower() != name.lower() or eco and aff["package"].get("ecosystem") != eco:
            continue
        if version in aff.get("versions", []):
            return True
        v = vkey(version)
        for rng in aff.get("ranges", []):
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            lo = None
            for e in rng.get("events", []):
                if "introduced" in e:
                    lo = vkey(e["introduced"]) if e["introduced"] != "0" else _MIN
                elif lo is not None and ("fixed" in e or "last_affected" in e):
                    if (lo is _MIN or lo <= v) and ("fixed" in e and v < vkey(e["fixed"]) or "last_affected" in e and v <= vkey(e["last_affected"])):
                        return True
                    lo = None
            if lo is _MIN or lo is not None and lo <= v:
                return True
    return False
