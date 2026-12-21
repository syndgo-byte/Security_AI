"""사고 추적: 앞단 프록시 기록(nginx api_trace JSON 줄) + API 번호표 → 어느 문(API) · 누구 계정 · 어디서(IP).

기록은 읽기만 한다. 결과는 (API 번호, 계정 번호, IP) 묶음별 한 줄. 위험 줄이 먼저, 그다음 많이 내보낸 순.
"""
from __future__ import annotations

import json
from ipaddress import ip_address
from pathlib import Path

LOGIN_KINDS = ("관리자용", "내부용", "로그인 필요")
COLS = ["판정", "이유", "API 번호", "묶음", "주소", "계정 번호", "IP", "횟수", "실패", "내보낸 양(B)", "로그인 확인 코드", "코드 위치", "처음", "마지막"]


def read(path: Path) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                r = json.loads(line)
            except ValueError:
                continue  # 다른 형식의 줄은 건너뜀
            if isinstance(r, dict) and "api" in r:
                rows.append(r)
    return rows


def _private(ip: str) -> bool:
    try:
        return ip_address(ip).is_private
    except ValueError:
        return False


def _num(v) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def summarize(rows: list[dict], reg: dict) -> list[list]:
    by_id = {e["id"]: e for e in reg.get("apis", {}).values()}
    kinds = {g["gid"]: g["kind"] for g in reg.get("groups", {}).values()}
    acc: dict[tuple, dict] = {}
    for r in rows:
        k = (str(r.get("api", "")), str(r.get("user") or ""), str(r.get("ip", "")))
        a = acc.setdefault(k, {"n": 0, "ok": 0, "err": 0, "out": 0, "first": r.get("t", ""), "last": ""})
        st = _num(r.get("st"))
        a["n"] += 1
        a["ok" if 0 < st < 400 else "err"] += 1
        a["out"] += _num(r.get("out"))
        a["last"] = r.get("t", "")
    out = []
    for (api, user, ip), a in acc.items():
        e = by_id.get(api, {})
        kd = kinds.get(e.get("gid"), "")
        bad, mid = [], []
        if not e:
            mid.append("번호표에 없는 주소")
        elif e.get("gone"):
            mid.append("코드에서 사라진 API")
        if kd in LOGIN_KINDS and not user and a["ok"]:
            bad.append("로그인 없이 성공 응답")
        if kd in ("관리자용", "내부용") and not _private(ip):
            bad.append("바깥 IP 에서 접근")
        auth = e.get("auth")
        out.append(["위험" if bad else "확인 필요" if mid else "", " · ".join(bad + mid), api, kd, f"{e.get('method', '')} {e.get('path', '')}".strip(),
                    user or "-", ip, a["n"], a["err"], a["out"],
                    "" if not e else "있음" if auth in (True, "인증 흔적") else "못 찾음",
                    f"{e['file']}:{e['line']}" if e.get("file") else "", a["first"], a["last"]])
    out.sort(key=lambda r: ({"위험": 0, "확인 필요": 1}.get(r[0], 2), -r[9]))
    return out
