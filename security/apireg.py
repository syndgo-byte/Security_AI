"""API 번호표 — API 마다 바뀌지 않는 번호(API-001…)와 묶음(G01…)별 내부 포트.

묶음 = 서비스 × 위험도 4가지 (관리자용 · 내부용 · 로그인 필요 · 공개). 서비스마다 내부 포트 최대 4개.

사고 때: 장비 흐름 기록의 내부 포트 → 묶음 → 프록시 기록의 API 번호 → 번호표 → 코드 위치 · 진단 결과.
규칙: 한번 준 번호는 바꾸지 않고, 없어진 API 의 번호는 다시 쓰지 않는다 (예전 기록이 계속 같은 API 를 가리키게).
"""
from __future__ import annotations

import datetime
import json
import os
from pathlib import Path

from .offline import DATA
from .report_xlsx import scope

REG = DATA / "api_registry.json"
PORT_BASE = 18100  # 묶음별 내부 포트 시작. 서비스 코드에 적힌 포트 · 이미 준 포트는 건너뜀


def kind(a: dict) -> str:
    s = scope(a["path"])
    return s if s != "일반" else "로그인 필요" if a.get("auth") in (True, "인증 흔적") else "공개"


def load(path: Path = REG) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"apis": {}, "groups": {}}


def assign(info: dict, path: Path = REG) -> dict:
    """info(서비스 → {api, ports}) 의 API 에 번호를 매기고 a['id'] · a['gid'] · a['iport'] 를 붙인다. 번호표는 파일에 저장."""
    path = Path(path)
    reg = load(path)
    today = datetime.date.today().isoformat()
    used = {p["port"] for s in info.values() for p in s["ports"]} | {g["port"] for g in reg["groups"].values()}
    port, seen = PORT_BASE, set()
    for svc, s in info.items():
        for a in s["api"]:
            gk = f"{svc}|{kind(a)}"
            if gk not in reg["groups"]:
                while port in used:
                    port += 1
                used.add(port)
                reg["groups"][gk] = {"gid": f"G{len(reg['groups']) + 1:02d}", "svc": svc, "kind": kind(a), "port": port}
            g = reg["groups"][gk]
            k = f"{svc}|{a['method']}|{a['path']}"
            e = reg["apis"].setdefault(k, {"id": f"API-{len(reg['apis']) + 1:03d}", "svc": svc, "method": a["method"], "path": a["path"], "since": today})
            e.update(gid=g["gid"], file=a["file"], line=a["line"], auth=a.get("auth"), gone=False)
            a["id"], a["gid"], a["iport"], a["kind"] = e["id"], g["gid"], g["port"], g["kind"]
            seen.add(k)
    for k, e in reg["apis"].items():
        if e["svc"] in info and k not in seen and not e.get("gone"):
            e["gone"] = today  # 코드에서 사라짐: 번호는 남겨 두고 다시 쓰지 않음
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(reg, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    return reg
