"""API 번호표 → nginx 설정 두 장 (진단기는 파일만 만든다. 적용은 담당자가).

front.conf   앞단 프록시 (http {} 안에 include): 요청마다 API 번호 · 묶음 · 나간 크기 · 요청 ID · 사용자 번호를 기록하고,
             묶음별 내부 포트로 서비스 PC 에 보낸다 → 장비 흐름 기록에 내부 포트 = 묶음으로 남는다.
stream.conf  서비스 PC (stream {} 안에 include): 묶음별 내부 포트 → 앱 포트(127.0.0.1).
주의: 프록시와 서비스가 같은 PC 면 내부 구간이 루프백이라 네트워크 장비에는 안 보인다 (PC 방화벽 기록으로만 보임).
"""
from __future__ import annotations

import datetime
import re
from pathlib import Path

VAR = re.compile(r"\{[^}]+\}|<[^>]+>|(?<=/):\w+")


def path_rx(method: str, path: str) -> str:
    """'GET /a/{id}' → '~^GET /a/[^/]+$' (nginx map 키)."""
    parts = VAR.split(path)
    body = "[^/]+".join(re.escape(p).replace("\\/", "/") for p in parts)
    return f'"~^{"[A-Z]+" if method == "ANY" else method} {body}$"'


def nginx(reg: dict, svc: str, app_port: int, svc_host: str = "서비스_IP") -> tuple[str, str]:
    v = re.sub(r"\W", "_", svc.lower(), flags=re.A) or "svc"
    apis = [e for e in reg["apis"].values() if e["svc"] == svc and not e.get("gone")]
    groups = {g["gid"]: g for g in reg["groups"].values() if g["svc"] == svc}
    if not apis:
        raise ValueError(f"번호표에 {svc} API 가 없음 (inventory 나 진단기로 먼저 번호를 매길 것)")
    # 글자가 많이 고정된 주소부터 (nginx 정규식 map 은 위에서부터 먼저 맞는 것)
    apis.sort(key=lambda e: -len(VAR.sub("", e["path"])))
    fallback = next((g for g in groups.values() if g["kind"] == "공개"), next(iter(groups.values())))
    today = datetime.date.today().isoformat()
    w = max(len(path_rx(e["method"], e["path"])) for e in apis)
    front = [f"# {svc} 앞단 프록시 — 진단기가 API 번호표로 만든 파일 ({today}). http {{}} 안에 include.",
             "# 기록 한 줄 = 시간 · 접속 IP · API 번호 · 묶음 · 메서드 · 주소 · 상태 · 나간 크기 · 요청 ID · 사용자 번호 · 걸린 시간",
             f"log_format api_trace_{v} escape=json '{{\"t\":\"$time_iso8601\",\"ip\":\"$remote_addr\",\"api\":\"$api_id_{v}\",\"grp\":\"$api_gid_{v}\","
             f"\"m\":\"$request_method\",\"uri\":\"$request_uri\",\"st\":$status,\"out\":$body_bytes_sent,\"rid\":\"$request_id\","
             f"\"user\":\"$upstream_http_x_user_id\",\"ms\":$request_time}}';", "",
             f"map \"$request_method $uri\" $api_id_{v} {{", "    default API-미등록;"]
    front += [f"    {path_rx(e['method'], e['path']):<{w}} {e['id']};" for e in apis]
    front += ["}", "", f"map $api_id_{v} $api_gid_{v} {{", f"    default {fallback['gid']};  # 미등록 주소는 '{fallback['kind']}' 묶음으로"]
    front += [f"    {e['id']} {e['gid']};" for e in apis]
    front += ["}", "", f"map $api_gid_{v} $api_port_{v} {{", f"    default {fallback['port']};"]
    front += [f"    {g['gid']} {g['port']};  # {g['kind']}" for g in groups.values()]
    front += ["}", "", "server {", "    listen 443 ssl;                 # 인증서 · 주소는 사내 값으로 채울 것",
              f"    server_name {v}.internal;", f"    access_log logs/api_trace_{v}.log api_trace_{v};", "",
              "    location / {", f"        proxy_pass http://{svc_host}:$api_port_{v};",
              "        proxy_set_header Host $host;", "        proxy_set_header X-Request-ID $request_id;",
              "        proxy_set_header X-Forwarded-For $remote_addr;",
              "        proxy_hide_header X-User-Id;  # 서비스가 붙인 사용자 번호는 기록에만 남기고 밖으로 안 보냄",
              "    }", "}", ""]
    stream = [f"# {svc} 서비스 PC — 묶음별 내부 포트 → 앱 포트 ({today}). stream {{}} 안에 include.",
              f"# 앱은 127.0.0.1:{app_port} 에서만 듣게 하고, 방화벽은 아래 포트를 앞단 프록시 IP 에서만 열 것."]
    stream += [f"server {{ listen {g['port']}; proxy_pass 127.0.0.1:{app_port}; }}  # {g['gid']} {g['kind']}" for g in groups.values()]
    return "\n".join(front), "\n".join(stream) + "\n"


def write(reg: dict, info: dict, out: Path, svc_host: str = "서비스_IP") -> list[Path]:
    """info 의 서비스마다 <서비스>_front.conf · <서비스>_stream.conf. 앱 포트는 코드에 처음 적힌 포트 (없으면 8000)."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    files = []
    for svc, s in info.items():
        if not s["api"]:
            continue
        app = s["ports"][0]["port"] if s["ports"] else 8000  # shortcut: 포트가 여러 개면 첫 번째만, 틀리면 stream.conf 를 손으로 고칠 것
        f, st = nginx(reg, svc, app, svc_host)
        for name, text in ((f"{svc}_front.conf", f), (f"{svc}_stream.conf", st)):
            (out / name).write_text(text, encoding="utf-8")
            files.append(out / name)
    return files
