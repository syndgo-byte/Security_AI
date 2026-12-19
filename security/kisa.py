"""KISA 보호나라 보안공지 데이터 — KESE-KIT(cdppcorp/KESE-KIT, MIT)가 구조화해 둔 advisories.json 을 받아 하루 캐시한다.

intel(서비스 의존성 대조)과 kernel.audit(리눅스 커널 영향 버전)가 함께 쓴다.
받기에 실패하면 지난 캐시를 쓰고, 캐시도 없으면 빈 데이터로 진행한다.
"""
from __future__ import annotations

import html
import json
import os
import re
import time
import urllib.request

from . import ROOT

URL = os.getenv("KISA_ADVISORIES_URL", "https://raw.githubusercontent.com/cdppcorp/KESE-KIT/main/"
                "skills-ko/kesekit-advisory-ko/references/kisa-advisories/advisories.json")
CACHE = ROOT / ".backups" / "kisa_advisories.json"
DIRECT = ROOT / ".backups" / "kisa_direct.json"   # 보호나라에서 직접 받은, 사본보다 새 공지
BOHO = "https://www.boho.or.kr/kr/bbs/"
LIST = BOHO + "list.do?bbsId=B0000133&menuNo=205020&pageIndex={}"
VIEW = BOHO + "view.do?bbsId=B0000133&menuNo=205020&nttId={}"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_AGE = 24 * 3600


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (security-module)"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def load(refresh: bool = False) -> dict:
    fresh = CACHE.exists() and time.time() - CACHE.stat().st_mtime < MAX_AGE
    if refresh or not fresh:
        try:
            raw = _get(URL)
            json.loads(raw)   # 깨진 응답으로 캐시를 덮지 않는다
            CACHE.parent.mkdir(parents=True, exist_ok=True)
            CACHE.write_bytes(raw)
        except (OSError, ValueError):
            pass
    data = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {"advisories": [], "cve_meta": {}}
    direct = json.loads(DIRECT.read_text(encoding="utf-8")) if DIRECT.exists() else {"advisories": [], "cve_meta": {}}
    if refresh or not (DIRECT.exists() and time.time() - DIRECT.stat().st_mtime < MAX_AGE):
        try:
            direct = topup(data, direct)
            DIRECT.write_text(json.dumps(direct, ensure_ascii=False), encoding="utf-8")
        except (OSError, ValueError):
            pass   # 보호나라가 막히면 지난 직접 캐시로 진행
    return merge(data, direct)


def _no(a: dict) -> int:
    return int(a["no"]) if str(a.get("no", "")).isdigit() else 0   # 사본에는 번호가 '공지'인 글도 있다


def merge(data: dict, direct: dict) -> dict:
    """사본 + 직접 받은 공지. 같은 번호는 사본(첨부·EPSS 까지 정리된 쪽)을 쓴다. 최신순."""
    have = {a.get("no") for a in data.get("advisories", [])}
    adv = sorted(data.get("advisories", []) + [a for a in direct.get("advisories", []) if a.get("no") not in have],
                 key=lambda a: (a.get("date", ""), _no(a)), reverse=True)
    meta = {**direct.get("cve_meta", {}), **data.get("cve_meta", {})}
    dates = [a["date"] for a in adv if a.get("date")]
    cov = {"first": min(dates), "last": max(dates), "count": len(adv)} if dates else {"first": "", "last": "", "count": 0}
    return {**data, "advisories": adv, "cve_meta": meta, "coverage": cov}


def _text(h: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", h))).strip()


def parse_list(page: str) -> list[dict]:
    """목록 한 쪽 → [{no, ntt, title, date}]. 번호 칸이 숫자가 아닌 상단 고정 글은 뺀다."""
    out = []
    for row in re.findall(r"<tr>(.*?)</tr>", page, re.S):
        no = re.search(r'<td class="num">\s*(\d+)\s*</td>', row)
        a = re.search(r'nttId=(\d+)">(.*?)</a>', row, re.S)
        d = re.search(r'<td class="date">\s*([\d-]+)', row)
        if no and a and d:
            out.append({"no": no.group(1), "ntt": a.group(1), "title": _text(a.group(2)), "date": d.group(1)})
    return out


_COL = {"취약점": "cve", "CVE": "cve", "제품명": "product", "제품": "product", "영향받는 버전": "affected", "해결 버전": "fixed"}


def parse_view(page: str) -> dict:
    """본문 → {summary, cves, affected}. 영향 표는 머리칸 이름으로 열을 맞춘다."""
    body = page[page.find('class="content_html"'):]
    body = body[:body.find("□ 참고")] if "□ 참고" in body else body
    txt = _text(body)
    m = re.search(r"□ 설명(.*?)(□|$)", txt)
    affected = []
    for tbl in re.findall(r"<table.*?</table>", body, re.S):
        heads = [_COL.get(_text(h), "") for h in re.findall(r"<th.*?>(.*?)</th>", tbl, re.S)]
        if "product" not in heads:
            continue
        prev: list[str] = []
        for tr in re.findall(r"<tr.*?>(.*?)</tr>", tbl, re.S):
            cells = [_text(c) for c in re.findall(r"<td.*?>(.*?)</td>", tr, re.S)]
            if not cells:
                continue
            # shortcut: rowspan 으로 앞칸이 빠진 행은 윗행 앞칸을 빌린다(colspan 섞인 표는 어긋날 수 있음)
            cells = prev[:len(heads) - len(cells)] + cells if len(cells) < len(heads) else cells
            prev = cells
            row = {k: v for k, v in zip(heads, cells) if k}
            if row.get("product"):
                affected.append(row)
    return {"summary": (m.group(1).strip() if m else txt[:600])[:1500],
            "cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", txt))), "affected": affected}


def topup(data: dict, direct: dict, max_pages: int = 20) -> dict:
    """사본·직접 캐시의 마지막 번호보다 새 공지만 보호나라에서 받아 direct 에 붙인다."""
    last = max([_no(a) for a in data.get("advisories", []) + direct.get("advisories", [])] or [0])
    new = []
    for p in range(1, max_pages + 1):
        rows = parse_list(_get(LIST.format(p)).decode("utf-8", "replace"))
        new += [r for r in rows if int(r["no"]) > last]
        if not rows or min(int(r["no"]) for r in rows) <= last:
            break
    adv = list(direct.get("advisories", []))
    for r in new:
        v = parse_view(_get(VIEW.format(r["ntt"])).decode("utf-8", "replace"))
        vendor = r["title"].split(" 제품")[0] if " 제품" in r["title"] else ""
        adv.append({**r, "type": "보안 업데이트 권고" if "업데이트 권고" in r["title"] else "공지",
                    "vendor": vendor, "url": VIEW.format(r["ntt"]), **v})
    meta = dict(direct.get("cve_meta", {}))
    need = {c for a in adv for c in a.get("cves", [])} - set(meta) - set(data.get("cve_meta", {}))
    if need:
        try:
            kev = {v["cveID"]: v.get("dateAdded") for v in json.loads(_get(KEV_URL)).get("vulnerabilities", [])}
            meta.update({c: {"kev": kev[c]} for c in need if c in kev})
        except (OSError, ValueError):
            pass
    return {"advisories": adv, "cve_meta": meta}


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
