"""KISA 보호나라 보안공지 데이터 — KESE-KIT(cdppcorp/KESE-KIT, MIT)가 구조화해 둔 advisories.json 을 받아 하루 캐시한다.

intel(서비스 의존성 대조)과 kernel.audit(리눅스 커널 영향 버전)가 함께 쓴다.
받기에 실패하면 지난 캐시를 쓰고, 캐시도 없으면 빈 데이터로 진행한다.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.request

from . import ROOT

URL = os.getenv("KISA_ADVISORIES_URL", "https://raw.githubusercontent.com/cdppcorp/KESE-KIT/main/"
                "skills-ko/kesekit-advisory-ko/references/kisa-advisories/advisories.json")
CACHE = ROOT / ".backups" / "kisa_advisories.json"
MAX_AGE = 24 * 3600


def load(refresh: bool = False) -> dict:
    fresh = CACHE.exists() and time.time() - CACHE.stat().st_mtime < MAX_AGE
    if refresh or not fresh:
        try:
            req = urllib.request.Request(URL, headers={"User-Agent": "security-module"})
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
            json.loads(raw)   # 깨진 응답으로 캐시를 덮지 않는다
            CACHE.parent.mkdir(parents=True, exist_ok=True)
            CACHE.write_bytes(raw)
        except (OSError, ValueError):
            if not CACHE.exists():
                return {"advisories": [], "cve_meta": {}}
    return json.loads(CACHE.read_text(encoding="utf-8"))


def _ver(s: str) -> tuple[int, ...] | None:
    m = re.match(r"\s*(\d+(?:\.\d+){0,2})", s)
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def parse_range(text: str) -> tuple[tuple | None, tuple | None] | None:
    """'2.6.39 이상 5.10.261 미만' → ((2,6,39), (5,10,261)). '7.1 미만' 처럼 한쪽만 있어도 된다.
    'rc' 표기 행은 운영 커널과 무관해 건너뛴다."""
    if re.search(r"rc\s*\d", text, re.I):
        return None
    lo = re.search(r"([\d.]+)\s*이상", text)
    hi = re.search(r"([\d.]+)\s*미만", text)
    if not (lo or hi):
        return None
    return (_ver(lo.group(1)) if lo else None, _ver(hi.group(1)) if hi else None)


def _pad(v: tuple) -> tuple:
    return (tuple(v) + (0, 0, 0))[:3]


def kernel_exposed(v: tuple, ranges: list[tuple]) -> bool:
    """같은 브랜치(major.minor)의 수정 버전 이상이면 안전. 아니면 범위 중 하나에 들면 노출.
    KISA 표는 '6.0 이상 6.6.103 미만'처럼 브랜치마다 하한이 같게 적히기도 해서 브랜치 수정 버전을 먼저 본다."""
    v = _pad(v)
    for _, hi in ranges:
        if hi and _pad(hi)[:2] == v[:2] and v >= _pad(hi):
            return False
    return any((lo is None or v >= _pad(lo)) and (hi is None or v < _pad(hi)) for lo, hi in ranges)


def kernel_cves(data: dict | None = None) -> dict[str, dict]:
    """{CVE: {"title", "ranges", "url"}} — 'Linux Kernel' 영향 버전 표가 있는 공지만."""
    data = load() if data is None else data
    out: dict[str, dict] = {}
    for a in data.get("advisories", []):
        for row in a.get("affected") or []:
            if not isinstance(row, dict) or "linux kernel" not in str(row.get("product", "")).lower():
                continue
            rng = parse_range(str(row.get("affected", "")))
            if not row.get("cve") or not rng:
                continue
            e = out.setdefault(row["cve"], {"title": a.get("title", ""), "ranges": [], "url": a.get("url", "")})
            e["ranges"].append(rng)
    return out


def _norm(name: str) -> str:
    return re.sub(r"[-_.\s]+", "_", name.lower())


def feed(data: dict | None = None) -> list[dict]:
    """intel 피드 형식. 공지 하나 = 항목 하나, KEV 에 오른 CVE 가 있으면 critical."""
    data = load() if data is None else data
    meta = data.get("cve_meta", {})
    out = []
    for a in data.get("advisories", []):
        rows = [r for r in a.get("affected") or [] if isinstance(r, dict) and r.get("product")]
        products = {_norm(r["product"]) for r in rows} | {_norm(a.get("vendor") or "")}
        fixes = "; ".join(f"{r['product']} {r.get('affected', '')} → {r.get('fixed', '')}" for r in rows if r.get("fixed"))
        kev = any(meta.get(c, {}).get("kev") for c in a.get("cves", []))
        out.append({"id": f"KISA-{a.get('no')}", "source": "KISA", "severity": "critical" if kev else "high",
                    "products": products - {""}, "fixed": fixes[:400], "url": a.get("url", ""),
                    "text": f"[KISA {a.get('date')}] {a.get('title')} ({', '.join(a.get('cves', [])[:8])}) "
                            f"{a.get('summary', '')} 해결 버전: {fixes}"})
    return out
