"""python -m security scan|list|show|apply|rollback|dismiss|serve"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
import time

from . import engine, remediate, store
from .targets import load_sites, load_targets


ACTION_LABEL = {"auto": "자동조치", "approve": "승인대기", "manual": "직접조치", "escalate": "넘김"}


def main(argv=None) -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(prog="security", description="서비스 취약점 진단 · 승인 후 수정")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="진단 실행")
    s.add_argument("--service")
    s.add_argument("--offline", action="store_true", help="OSV 조회 안 함 (패키지명·버전 외부 전송 없음)")
    ls = sub.add_parser("list", help="진단 결과 목록")
    for k in ("service", "category", "severity", "status"):
        ls.add_argument(f"--{k}")
    ls.add_argument("--json", action="store_true", help="JSON 으로 (다른 ops 가 읽는 용도)")
    sub.add_parser("targets", help="진단 대상 목록 JSON (code · web)")
    sub.add_parser("show").add_argument("id")
    a = sub.add_parser("apply", help="승인 후 적용")
    a.add_argument("id")
    a.add_argument("--by", required=True, help="승인자")
    sub.add_parser("rollback").add_argument("id")
    d = sub.add_parser("dismiss")
    d.add_argument("id")
    d.add_argument("--reason", default="")
    sub.add_parser("ai-status", help="사용 가능한 AI 모델")
    it = sub.add_parser("intel", help="최신 위협 수집 (CISA KEV · NVD → AI 대조)")
    it.add_argument("--service")
    it.add_argument("--days", type=int, default=14)
    rv = sub.add_parser("review", help="AI 코드 검토 (코드 일부 외부 전송)")
    rv.add_argument("--service")
    rv.add_argument("--allow-code", action="store_true", help="코드 전송 동의 (비밀값은 가린 뒤 전송)")
    rv.add_argument("--max-files", type=int, default=15)
    tr = sub.add_parser("triage", help="AI 오탐 판정 · 수정안 작성")
    tr.add_argument("--service")
    tr.add_argument("--allow-code", action="store_true")
    tr.add_argument("--limit", type=int, default=30)
    tr.add_argument("--redo", action="store_true", help="이미 판정한 항목도 다시")
    sub.add_parser("web", help="웹 가벼운 점검 (헤더 · 쿠키 · CORS · HTTPS · 노출 경로 · 인증서)").add_argument("--service")
    sub.add_parser("auto-fix", help="간단한 항목 조치안 준비 (허브 관리, 서비스 파일은 안 건드림)").add_argument("--service")
    sub.add_parser("escalations", help="사람에게 넘긴 항목").add_argument("--service")
    wa = sub.add_parser("watch", help="상시 진단 (코드 30분 · 웹 6시간 · 위협 수집 하루)")
    wa.add_argument("--once", action="store_true", help="모든 작업을 한 번만 돌리고 끝")
    kh = sub.add_parser("kernel", help="호스트 커널 하드닝 · 감시")
    kh.add_argument("action", choices=("audit", "harden", "rollback", "baseline", "monitor"))
    kh.add_argument("--apply", action="store_true", help="harden 실제 적용 (기본: dry-run)")
    ns = kh.add_mutually_exclusive_group()
    ns.add_argument("--block-userns", dest="userns", action="store_const", const=True)
    ns.add_argument("--allow-userns", dest="userns", action="store_const", const=False)
    kh.set_defaults(userns=None)
    kh.add_argument("--once", action="store_true")
    kh.add_argument("--interval", type=int, default=60)
    sv = sub.add_parser("serve")
    sv.add_argument("--port", type=int, default=8200)
    sv.add_argument("--watch", action="store_true", help="상시 진단도 같이 실행")
    za = sub.add_parser("audit-zip", help="압축 파일(소스 코드) 정적 진단 → 진단서 HTML")
    za.add_argument("zip")
    za.add_argument("-o", "--out")
    za.add_argument("--offline", action="store_true", help="OSV 조회 안 함 (패키지명·버전 외부 전송 없음)")
    za.add_argument("--url", action="append", help="동적 진단: 실행 중인 서비스 주소 (이름=주소, 서비스 하나면 주소만). GET 만 보냄")
    za.add_argument("--passive", action="store_true", help="동적 진단에서 공격 문자열(따옴표 · 스크립트 표식 · ../) 요청을 보내지 않음")
    mr = sub.add_parser("merge-reports", help="진단서 HTML 여러 개를 탭 한 파일로")
    mr.add_argument("html", nargs="+")
    mr.add_argument("-o", "--out", required=True)
    mr.add_argument("--static", action="store_true", help="스크립트 없는 한 파일 (카톡용, 통합 + 페이지별). Edge 필요")
    za.add_argument("--host-pkgs", help="서버에서 뽑은 OS 패키지 목록 파일 (hostpkgs.COLLECT 형식) → '서버 부품' 탭")
    za.add_argument("--ai", action="store_true", help="사내 AI 통로가 열려 있으면 고칠 것마다 AI 의견을 붙임")
    sub.add_parser("gui", help="[폐쇄망 PC] 진단기 창: 압축 파일 골라 진단 → 진단서 열기 (서버 안 띄움)")
    ag = sub.add_parser("ai-gate", help="사내 AI 통로 열기 · 닫기 · 상태 (평소 닫힘, 열면 정한 시간 뒤 자동으로 닫힘)")
    ag.add_argument("action", choices=["open", "close", "status"])
    ag.add_argument("--url", help="사내 AI 서버 주소 (사설망 IP 만, OpenAI 호환 /v1/chat/completions)")
    ag.add_argument("--model", default="local")
    ag.add_argument("--minutes", type=int, default=60)
    up = sub.add_parser("update-pack", help="[인터넷 PC] OSV DB · KEV · Semgrep 규칙을 폐쇄망 반입용 zip 으로")
    up.add_argument("-o", "--out", required=True)
    up.add_argument("--eco", action="append", help="OSV 생태계 (기본 PyPI, npm)")
    sub.add_parser("update-apply", help="[폐쇄망] 반입한 업데이트 zip 검증 후 data/ 에 넣기").add_argument("zip")
    sub.add_parser("update-status", help="반입된 오프라인 데이터 날짜")
    pc = sub.add_parser("api-proxy", help="API 번호표 → nginx 설정(앞단: API 번호 기록 · 묶음별 포트 / 서비스 PC: 포트 → 앱)")
    pc.add_argument("--service")
    pc.add_argument("--host", default="서비스_IP", help="앞단에서 본 서비스 PC 주소")
    pc.add_argument("-o", "--out", required=True, help="저장 폴더")
    iv = sub.add_parser("inventory", help="자산 목록: API · 포트(코드 × 실제 열림) · 외부 주소")
    iv.add_argument("--service")
    iv.add_argument("-o", "--out", help="HTML 로 저장 (없으면 JSON 출력)")
    args = p.parse_args(argv)

    if args.cmd == "api-proxy":
        from . import apireg, inventory, proxyconf
        t = load_targets()
        svcs = inventory.collect({args.service: t[args.service]} if args.service else t, live={})["services"]
        reg = apireg.assign(svcs)
        for f in proxyconf.write(reg, svcs, Path(args.out), args.host):
            print(f)
        return 0
    if args.cmd == "inventory":
        from . import inventory
        t = load_targets()
        inv = inventory.collect({args.service: t[args.service]} if args.service else t)
        from . import apireg
        apireg.assign(inv["services"])  # 바뀌지 않는 API 번호 (data/api_registry.json)
        if args.out:
            open(args.out, "w", encoding="utf-8").write(inventory.render(inv))
        else:
            print(json.dumps(inv, ensure_ascii=False, indent=1))
        return 0
    if args.cmd in ("update-pack", "update-apply", "update-status"):
        from . import offline
        r = (offline.build(args.out, tuple(args.eco or offline.ECOS)) if args.cmd == "update-pack"
             else offline.apply(args.zip) if args.cmd == "update-apply" else offline.status())
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return 0

    if args.cmd == "merge-reports":
        from . import zipaudit
        if args.static:
            from . import static_export
            print(static_export.build(zipaudit.load_reports(args.html), Path(args.out)))
            return 0
        return zipaudit.merge(args.html, args.out)
    if args.cmd == "audit-zip":
        from . import zipaudit
        return zipaudit.main(args.zip, args.out, args.offline, args.url, args.passive, args.ai, args.host_pkgs)
    if args.cmd == "gui":
        from . import gui
        return gui.main()
    if args.cmd == "ai-gate":
        from .ai import gate
        if args.action == "open":
            if not args.url:
                p.error("--url 필요")
            try:
                print(json.dumps(gate.open_gate(args.url, args.model, args.minutes), ensure_ascii=False))
            except ValueError as e:
                print(e, file=sys.stderr)
                return 2
        else:
            print(json.dumps(gate.close_gate() if args.action == "close" else gate.state(), ensure_ascii=False))
        return 0

    if args.cmd == "kernel":
        from . import kernel
        h = kernel.Host()
        if args.action == "monitor" and args.interval <= 0:
            p.error("--interval 은 양수여야 합니다")
        if not h.supported:
            result = kernel.audit(h)
        elif args.action == "monitor":
            rules = kernel.install_audit_rules(h)
            if not rules.get("ok"):
                print(json.dumps(rules, ensure_ascii=False, indent=1), flush=True)
            con = store.connect()
            try:
                while True:
                    result = kernel.monitor_once(h, con)
                    if args.once or result.get("supported") is False:
                        break
                    if result.get("events"):
                        print(json.dumps(result, ensure_ascii=False), flush=True)
                    time.sleep(args.interval)
            except KeyboardInterrupt:
                return 0
            finally:
                con.close()
        elif args.action == "harden":
            result = kernel.harden(h, dry_run=not args.apply, userns=args.userns)
        else:
            result = getattr(kernel, args.action)(h)
        print(json.dumps(result, ensure_ascii=False, indent=1))
        return 2 if result.get("supported") is False else 0

    if args.cmd == "serve":
        import os
        import uvicorn
        if args.watch:
            os.environ["SECURITY_WATCH"] = "1"
        uvicorn.run("security.api:app", host="127.0.0.1", port=args.port)
        return 0
    if args.cmd == "watch":
        from .watch import Watcher
        w = Watcher()

        def show(ran):
            for job, r in ran.items():
                af = r.get("auto_fix", {})
                fixed = len(af.get("ready", [])) + sum(len(b["fixed"]) for b in af.get("branches", {}).values())
                print(f"[{w.status[job]['at']}] {job}: 서비스 {len(r.get('services', {}))}"
                      + (f" · 자동 조치 {fixed}건" if fixed else "") + "".join(f"\n  오류: {e}" for e in r.get("errors", [])))
        if args.once:
            show(w.tick())
            return 0
        try:
            w.loop(show)
        except KeyboardInterrupt:
            pass
        return 0
    from .ai import providers, triage
    from .ai.common import ConsentError
    con = store.connect()
    try:
        if args.cmd in ("scan", "intel", "review", "web"):
            if args.cmd == "scan":
                r = engine.run(load_targets(), args.service, args.offline)
            elif args.cmd == "web":
                r = engine.run_web(load_sites(), args.service)
            elif args.cmd == "intel":
                r = engine.run_intel(load_targets(), args.service, args.days)
            else:
                r = engine.run_review(load_targets(), args.service, args.allow_code, args.max_files)
            for svc, c in r["services"].items():
                print(f"{svc:14} 심각 {c['critical']:3}  높음 {c['high']:3}  중간 {c['medium']:3}  낮음 {c['low']:3}")
            for e in r.get("errors", []):
                print("  오류:", e)
        elif args.cmd == "auto-fix":
            t = {k: v for k, v in load_targets().items() if not args.service or k == args.service}
            r = remediate.auto_remediate(con, t)
            if r["mode"] == "patch":
                print(f"조치안 준비 {len(r['ready'])}건 (허브 /security/patches 에서 관리)"
                      + (f" · 코드가 바뀌어 다시 열림 {len(r['reopened'])}건" if r["reopened"] else ""))
            else:
                for svc, b in r["branches"].items():
                    print(f"{svc:14} {len(b['fixed'])}건 → 브랜치 {b['branch']} ({b['repo']}) — 확인 후 병합하세요")
                for s in r["skipped"]:
                    print("  건너뜀:", s)
        elif args.cmd == "escalations":
            for f in store.list_findings(con, service=args.service, status="open", action="escalate"):
                print(f"{f['id']}  {f['severity']:8} {f['service']:12} {f['category']:7} {f['title']}  {f['file']}:{f['line']}")
        elif args.cmd == "ai-status":
            for name, s in providers.status().items():
                print(f"{name:7} {s['state']:8} {s['model']}")
        elif args.cmd == "triage":
            r = triage.run(con, load_targets(), args.service, args.allow_code, args.limit, args.redo)
            print(f"판정 {r['checked']}건: 실제 {r['true_positive']} · 오탐 {r['false_positive']} · 불확실 {r['uncertain']}"
                  f" · AI 수정안 {r['patched']}")
            for e in r["errors"]:
                print("  오류:", e)
        elif args.cmd == "targets":
            print(json.dumps({"code": {k: str(v) for k, v in load_targets().items()}, "web": load_sites()},
                             ensure_ascii=False))
        elif args.cmd == "list" and args.json:
            print(json.dumps(store.list_findings(con, service=args.service, category=args.category,
                                                 severity=args.severity, status=args.status),
                             ensure_ascii=False, default=str))
        elif args.cmd == "list":
            for f in store.list_findings(con, service=args.service, category=args.category,
                                         severity=args.severity, status=args.status):
                auto = ("AI" if f["fix"]["by_ai"] else "자동") if f["fix"] and f["fix"]["automatic"] else "수동"
                if f.get("ai_verdict") == "false_positive":
                    auto += "·오탐?"
                if f["action"]:
                    auto += "·" + ACTION_LABEL[f["action"]]
                print(f"{f['id']}  {f['severity']:8} {f['status']:11} {f['service']:12} {f['category']:7} "
                      f"[{auto}] {f['title']}  {f['file']}:{f['line']}")
        elif args.cmd == "show":
            row = store.get(con, args.id)
            if not row:
                print("없음")
                return 1
            f = store.to_dict(row)
            print(f"{f['title']} ({f['severity']}, {f['rule']})\n{f['service']} {f['file']}:{f['line']}\n"
                  f"{f['evidence']}\n\n{f['detail']}\n")
            if f.get("ai_verdict"):
                print(f"AI 판정: {f['ai_verdict']}\n{f['ai_note']}\n")
            if f["fix"]:
                print("조치:", f["fix"]["description"])
            print(remediate.diff(con, load_targets(), args.id))
        elif args.cmd == "apply":
            print(remediate.apply(con, load_targets(), args.id, args.by))
        elif args.cmd == "rollback":
            print(remediate.rollback(con, args.id))
        elif args.cmd == "dismiss":
            print(remediate.dismiss(con, args.id, args.reason))
    except (remediate.RemediationError, ConsentError, providers.AIError) as e:
        print("거부:", e)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
