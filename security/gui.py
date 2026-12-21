"""소스코드 진단기 창 (폐쇄망 PC 용). 서버를 띄우지 않는다: 압축 파일을 골라 진단 → 진단서 HTML 저장 → 브라우저로 연다."""
from __future__ import annotations

import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import offline, static_export, zipaudit
from .ai import gate


def run(zips: list[Path], use_ai: bool, log) -> list[Path]:
    outs, results = [], []
    for z in zips:
        log(f"진단 중: {z.name} (코드는 실행하지 않고 읽기만 함)")
        r = zipaudit.audit(z, offline=True)
        if use_ai:
            try:
                log(f"  사내 AI 의견 {gate.opinions(r['todo'])}건 붙임")
            except Exception as e:  # AI 가 실패해도 규칙 판정 진단서는 낸다
                log(f"  사내 AI 실패, 규칙 판정만: {e}")
        o = z.with_name(z.stem + "_진단서.html")
        o.write_text(zipaudit.render(r), encoding="utf-8")
        outs.append(o)
        results.append(r)
        log(f"  저장: {o} · 고칠 것 {len(r['todo'])}건")
    if results and static_export.edge():
        s = zips[0].with_name(("보안진단서_" + zips[0].stem if len(zips) == 1 else "보안진단서_묶음") + "_카톡용.html")
        try:
            static_export.build(results, s)
            log(f"카톡용(스크립트 없음): {s}")
        except Exception as e:
            log(f"카톡용 만들기 실패 (일반 진단서는 그대로 됨): {e}")
    return outs


def main() -> int:
    w = tk.Tk()
    w.title("소스코드 보안 진단기 (폐쇄망)")
    w.geometry("720x460")
    st = gate.state()
    ai = tk.BooleanVar(value=False)
    top = ttk.Frame(w, padding=12)
    top.pack(fill="x")
    pack = offline.status()
    ttk.Label(top, text=f"취약점 DB · 규칙 업데이트: {pack.get('made') or '없음 (update-apply 로 넣기)'}").pack(anchor="w")
    ttk.Label(top, text=f"사내 AI 통로: {'열림 — ' + st['url'] + ' · ' + st['until'][:16] + ' 까지' if st.get('open') else '닫힘'}").pack(anchor="w")
    cb = ttk.Checkbutton(top, text="사내 AI 의견도 붙이기 (항목 이름 · 위치만 보냄, 코드 원문 안 보냄)", variable=ai)
    cb.pack(anchor="w", pady=(4, 0))
    if not st.get("open"):
        cb.state(["disabled"])
    box = tk.Text(w, height=18, wrap="word")
    box.pack(fill="both", expand=True, padx=12, pady=8)

    def log(s):
        w.after(0, lambda: (box.insert("end", s + "\n"), box.see("end")))

    def pick():
        fs = filedialog.askopenfilenames(title="진단할 소스 압축 파일", filetypes=[("zip", "*.zip")])
        if not fs:
            return
        btn.state(["disabled"])

        def work():
            try:
                outs = run([Path(f) for f in fs], ai.get(), log)
                if outs:
                    webbrowser.open(outs[0].as_uri())
            except Exception as e:
                w.after(0, lambda: messagebox.showerror("진단 실패", str(e)))
            finally:
                w.after(0, lambda: btn.state(["!disabled"]))
        threading.Thread(target=work, daemon=True).start()

    btn = ttk.Button(top, text="압축 파일 고르기 (여러 개 가능)", command=pick)
    btn.pack(anchor="w", pady=(8, 0))
    w.mainloop()
    return 0
