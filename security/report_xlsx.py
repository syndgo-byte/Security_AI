"""단계별 진단 결과 → 엑셀 보고서 (시트마다 세부 내역). 진단기 창(gui.py)도 같은 표 함수를 쓴다.

시트: 요약(판정 기준 포함) · 수정할 것 · API 명세 · 메서드 명세 · 포트 명세 · 시스템 구조 · 정적 분석 세부 · 동적 분석 세부
"""
from __future__ import annotations

import re
from pathlib import Path

DO = {"GET": "조회", "POST": "등록", "PUT": "수정", "PATCH": "수정", "DELETE": "삭제", "ANY": "전체"}
WRITE = {"POST", "PUT", "PATCH", "DELETE", "ANY"}
ADM = re.compile(r"admin|manage|licen|remediat|setting|config|polic|audit|deploy|backup|restore|migrat|kernel|release|role|perm|secret", re.I)
INT = re.compile(r"internal|health|metric|status|webhook|callback|ping|debug|heartbeat|sync", re.I)
V = {"bad": "위험", "mid": "확인 필요", "ok": "문제없음", "na": "해당 없음"}
CRITERIA = [
    ("위험", "규칙에 걸린 코드가 있고 심각도가 높음 (명령 실행 · SQL 삽입 · 비밀번호 노출 등), 또는 동적 분석에서 실제로 뚫림"),
    ("확인 필요", "규칙에 걸렸지만 실제로 위험한지는 사람이 봐야 함"),
    ("문제없음", "해당 규칙으로 찾은 것 없음 (보호 장치가 있다는 증명은 아님)"),
    ("로그인 확인 못 찾음", "기능 주변 코드에서 로그인 · 권한 검사 흔적을 못 찾음 (앞단 프록시 검사는 못 봄)"),
    ("공개 범위(추정)", "주소 이름으로만 추정: admin·config 등 → 관리자용, health·webhook 등 → 내부용, 그 외 → 일반"),
    ("공격 대상 후보", "로그인 확인 없이 쓰기(등록·수정·삭제)가 되거나, 그 기능 코드에서 문제가 발견된 기능"),
]


def scope(path: str) -> str:
    return "관리자용" if ADM.search(path) else "내부용" if INT.search(path) else "일반"


def group(path: str) -> str:
    seg = [s for s in path.split("/") if s and not s.startswith(("{", "<", ":"))]
    return "/" + "/".join(seg[:2] if seg[:1] == ["api"] else seg[:1]) if seg else "/"


def ports(svc: dict) -> str:
    return ", ".join(f":{p}" for p in sorted({x["port"] for x in svc["ports"]})) or "못 찾음"


def api_rows(info: dict) -> list[list]:
    """[서비스, 메서드, 하는 일, 주소, 로그인 확인, 공개 범위, 포트, 위치, 공격 대상 후보, API 번호, 묶음 · 내부 포트] (번호는 apireg.assign 뒤에만)"""
    out = []
    for name, s in info.items():
        for a in s["api"]:
            noauth = a["auth"] != "인증 흔적"
            cand = noauth and (a["method"] in WRITE or scope(a["path"]) != "일반")
            out.append([name, a["method"], DO.get(a["method"], a["method"]), a["path"], "있음" if not noauth else "못 찾음",
                        scope(a["path"]), ports(s), f"{a['file']}:{a['line']}", "후보" if cand else "",
                        a.get("id", ""), f"{a['gid']} {a['kind']} :{a['iport']}" if a.get("gid") else ""])
    return out


def numbered(r: list) -> list:
    """표시용: API 번호를 맨 앞으로."""
    return [r[9], *r[:9], r[10]]


def method_rows(info: dict) -> list[list]:
    """[서비스, 메서드, 하는 일, 기능 수, 로그인 확인 못 찾음, 관리자·내부용]"""
    out = []
    for name, s in info.items():
        for m in sorted({a["method"] for a in s["api"]}, key=lambda m: list(DO).index(m) if m in DO else 9):
            xs = [a for a in s["api"] if a["method"] == m]
            out.append([name, m, DO.get(m, m), len(xs), sum(a["auth"] != "인증 흔적" for a in xs), sum(scope(a["path"]) != "일반" for a in xs)])
    return out


def port_rows(info: dict) -> list[list]:
    """[서비스, 포트, 모든 주소에서 접속 가능, 위치, 코드 원문]"""
    return [[n, x["port"], "예 (0.0.0.0)" if x["all"] else "", f"{x['file']}:{x['line']}", x["text"]]
            for n, s in info.items() for x in s["ports"]]


def struct_rows(info: dict) -> list[list]:
    """[서비스, 폴더, 언어, 기능 묶음(개수), 포트, 저장소, 밖으로 나가는 주소]"""
    out = []
    for n, s in info.items():
        gs = {}
        for a in s["api"]:
            gs[group(a["path"])] = gs.get(group(a["path"]), 0) + 1
        out.append([n, s["dir"], ", ".join(f"{k} {v}" for k, v in s["langs"].items()), ", ".join(f"{k}({v})" for k, v in gs.items()),
                    ports(s), ", ".join(x.get("name") or x.get("kind") or str(x) for x in s["stores"]), ", ".join(s["outbound"])])
    return out


def todo_rows(todo: list[dict]) -> list[list]:
    """[번호, 판정, 서비스, 분석, 항목, 위치, 무엇이 문제, 왜 위험, 고치는 법]"""
    out = []
    for i, t in enumerate(todo, 1):
        locs = t["locs"] or [{"where": "", "what": t["why"]}]
        out.append([i, V[t["v"]], t["svc"], "정적" if t["src"] == "SAST" else "동적", t["name"],
                    "\n".join(x["where"] for x in locs[:5]) + (f"\n외 {t['more']}곳" if t.get("more") else ""),
                    "\n".join(x["what"] for x in locs[:5]), t.get("risk", ""), t.get("fix", "")])
    return out


def write(job, out: Path, notes: dict[str, str]) -> Path:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill

    head = PatternFill("solid", fgColor="2C3E55")
    fills = {"위험": PatternFill("solid", fgColor="F4C7C3"), "확인 필요": PatternFill("solid", fgColor="FCE8B2"), "후보": PatternFill("solid", fgColor="F4C7C3")}
    wb = Workbook()

    def sheet(title, cols, rows, widths, mark=None):
        ws = wb.create_sheet(title)
        ws.append(cols)
        for c in ws[1]:
            c.font, c.fill = Font(bold=True, color="FFFFFF"), head
        for r in rows:
            ws.append(r)
        for i, w in enumerate(widths):
            ws.column_dimensions[chr(65 + i)].width = w
        for row in ws.iter_rows(min_row=2):
            for c in row:
                c.alignment = Alignment(wrap_text=True, vertical="top")
            if mark is not None and row[mark].value in fills:
                for c in row:
                    c.fill = fills[row[mark].value]
        ws.freeze_panes, ws.auto_filter.ref = "A2", ws.dimensions
        return ws

    todo = job.todo()
    info = job.info
    ws = wb.worksheets[0]
    ws.title = "요약"
    ws.append(["소스코드 보안 진단 보고서", job.src.name])
    ws["A1"].font = Font(bold=True, size=14)
    ws.append([])
    ws.append(["단계", "결과", "확인 메모"])
    steps = [("1. 구조 (API · 포트 · 계통도)", f"서비스 {len(info)}개 · 기능 {sum(len(s['api']) for s in info.values())}개 · 포트 {sum(len(s['ports']) for s in info.values())}곳"),
             ("2. 메서드 명세", ", ".join(f"{m} {sum(a['method'] == m for s in info.values() for a in s['api'])}" for m in DO if any(a["method"] == m for s in info.values() for a in s["api"]))),
             ("3. 정적 분석", f"고칠 것 {sum(t['src'] == 'SAST' for t in todo)}건" if job.sast else "안 함"),
             ("4. 동적 분석", f"고칠 것 {sum(t['src'] == 'DAST' for t in todo)}건 · " + ", ".join(f"{n} {d['url']}" for n, d in job.dper.items()) if job.dper else "안 함 (실행 중인 서비스 주소 없음)")]
    for k, v in steps:
        ws.append([k, v, notes.get(k[:1], "")])
    ws.append([])
    ws.append(["판정 기준", "뜻"])
    for k, v in CRITERIA:
        ws.append([k, v])
    for r in (3, 9):
        for c in ws[r]:
            c.font = Font(bold=True)
    ws.column_dimensions["A"].width, ws.column_dimensions["B"].width, ws.column_dimensions["C"].width = 30, 90, 40
    for row in ws.iter_rows(min_row=4):
        for c in row:
            c.alignment = Alignment(wrap_text=True, vertical="top")

    sheet("수정할 것", ["번호", "판정", "서비스", "분석", "항목", "위치", "무엇이 문제", "왜 위험", "고치는 법"], todo_rows(todo), [6, 10, 12, 6, 24, 34, 50, 40, 50], 1)
    sheet("API 명세", ["API 번호", "서비스", "메서드", "하는 일", "주소", "로그인 확인", "공개 범위(추정)", "포트", "코드 위치", "공격 대상 후보", "묶음 · 내부 포트"],
          [numbered(r) for r in api_rows(info)], [10, 12, 8, 8, 40, 11, 13, 14, 36, 12, 16], 9)
    sheet("메서드 명세", ["서비스", "메서드", "하는 일", "기능 수", "로그인 확인 못 찾음", "관리자·내부용"], method_rows(info), [12, 9, 9, 9, 18, 14])
    sheet("포트 명세", ["서비스", "포트", "모든 주소에서 접속 가능", "코드 위치", "코드 원문"], port_rows(info), [12, 8, 20, 36, 70])
    sheet("시스템 구조", ["서비스", "폴더", "언어(파일 수)", "기능 묶음(개수)", "포트", "저장소", "밖으로 나가는 주소"], struct_rows(info), [12, 20, 26, 50, 14, 24, 36])
    sev = {"critical": "위험", "high": "위험", "medium": "확인 필요"}
    sheet("정적 분석 세부", ["서비스", "심각도", "규칙", "도구", "제목", "위치", "설명", "코드"],
          [[n, sev.get(f.get("severity"), f.get("severity", "")), f.get("rule", ""), f.get("tool") or f.get("category", ""), f.get("title", ""),
            f"{f.get('file', '')}:{f.get('line', '')}", f.get("detail", ""), f.get("code", "")] for n, fs in job.per.items() for f in fs],
          [12, 10, 22, 10, 36, 34, 50, 60], 1)
    sheet("동적 분석 세부", ["서비스", "주소", "항목", "판정", "이유", "보낸 요청 · 받은 응답"],
          [[n, d["url"], it["name"], V.get(it["v"], it["v"]), it.get("why", ""), "\n".join(f"{e['req']} → {e.get('status', '')} {e.get('why', '')}" for e in it.get("evs", [])[:5])]
           for n, d in job.dper.items() for it in d.get("items", [])] + [[n, d["url"], "연결", "실패", d["error"], ""] for n, d in job.dper.items() if d.get("error")],
          [12, 26, 28, 10, 50, 70], 3)
    out = Path(out)
    wb.save(out)
    return out
