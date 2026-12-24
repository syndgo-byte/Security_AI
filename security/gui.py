"""소스코드 진단기 창 (폐쇄망 PC 용, 서버 안 띄움). 소스를 고르면 진단해서 진단서(HTML) · 엑셀을 만들고 브라우저로 연다.

화면은 진단서 HTML 하나뿐이다 (요약 · API 계통 · API 목록 · 고칠 것 · 점검 내역 · 법령 · 부품 · 사고 추적 탭).
Hub 에 올릴 때도 같은 HTML 을 쓴다. 코드는 읽기만 한다 (설치 · 실행 · import 안 함).
"""
from __future__ import annotations

import os
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import apireg, hostpkgs, offline, report_xlsx as rx, static_export, zipaudit
from .ai import gate

BG, PANEL, LINE, INK, MUTED = "#141517", "#1b1c20", "#2c2e34", "#d9dbe0", "#7d828d"
FONT = ("맑은 고딕", 12)


def style(w: tk.Tk):
    s = ttk.Style(w)
    s.theme_use("clam")
    s.configure(".", background=BG, foreground=INK, fieldbackground=PANEL, bordercolor=LINE, font=FONT)
    s.configure("TButton", background=LINE, foreground=INK, padding=(14, 8))
    s.map("TButton", background=[("active", "#3a3d45"), ("disabled", PANEL)], foreground=[("disabled", MUTED)])
    s.configure("Go.TButton", background="#2f4256")
    s.configure("Muted.TLabel", foreground=MUTED, font=(FONT[0], 10))
    s.configure("Head.TLabel", font=(FONT[0], 15, "bold"))
    s.configure("TCheckbutton", background=BG, foreground=INK)
    s.configure("TEntry", fieldbackground=PANEL, foreground=INK, insertcolor=INK)


def out_dir(src: Path) -> Path:
    d = Path.home() / "Desktop"
    return d if d.is_dir() else src.parent


def run(src: Path, urls: list[str], passive: bool, say=print, out: Path | None = None, reg: Path = apireg.REG,
        host: Path | None = None) -> tuple[Path, Path]:
    """진단 한 건: 구조 → 정적 → 동적(주소를 줬을 때) → 진단서 HTML + 엑셀. 만든 두 파일 경로."""
    for u in urls:
        gate.check_url(u.split("=", 1)[-1])  # 사설망 주소만
    j = zipaudit.Job(src)
    try:
        say("① 구조 읽는 중 (API · 포트)…")
        j.structure()
        say("② 정적 분석 중 (코드 읽기)…")
        j.static(offline=True)
        if urls:
            say("③ 동적 분석 중 (GET 요청만)…")
            j.dynamic(zipaudit.map_urls(urls, list(j.svcs)), passive)
        r = zipaudit.pack(j, True, reg)
        if host:
            say("서버 부품 대조 중 (반입한 취약점 색인)…")
            r["host"] = hostpkgs.scan(Path(host).read_text(encoding="utf-8", errors="replace"))
        if gate.state().get("open"):
            try:
                gate.opinions(r["todo"])
            except Exception as e:  # AI 가 실패해도 규칙 판정 진단서는 낸다
                say(f"사내 AI 실패, 규칙 판정만: {e}")
        base = (out or out_dir(Path(src))) / f"{Path(src).stem}_진단서"
        html, xlsx = base.with_suffix(".html"), base.with_suffix(".xlsx")
        page = zipaudit.render(r)
        try:  # 핸드폰 · 카톡처럼 스크립트가 안 도는 곳에서도 보이게 (Edge 필요)
            page = static_export.embed(page, [r])
        except Exception as e:
            say(f"핸드폰용 판은 건너뜀: {e}")
        html.write_text(page, encoding="utf-8")
        rx.write(j, xlsx, {}, r)
        return html, xlsx
    finally:
        j.close()


class App:
    def __init__(self):
        self.w = w = tk.Tk()
        w.title("소스코드 보안 진단기")
        w.geometry("640x380")
        w.configure(bg=BG)
        style(w)
        self.src: Path | None = None
        f = ttk.Frame(w, padding=22)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="소스코드 보안 진단", style="Head.TLabel").pack(anchor="w")
        pack, st = offline.status(), gate.state()
        ttk.Label(f, style="Muted.TLabel", text=f"규칙 업데이트 {pack.get('made') or '없음'} · 사내 AI 통로 {'열림' if st.get('open') else '닫힘'} · 코드는 읽기만 함").pack(anchor="w", pady=(2, 14))
        row = ttk.Frame(f)
        row.pack(fill="x")
        ttk.Button(row, text="폴더 고르기", command=lambda: self.pick(filedialog.askdirectory(title="진단할 소스 폴더"))).pack(side="left")
        ttk.Button(row, text="압축(zip) 고르기", command=lambda: self.pick(filedialog.askopenfilename(title="진단할 소스 압축", filetypes=[("zip", "*.zip")]))).pack(side="left", padx=8)
        self.name = ttk.Label(f, text="아직 고르지 않음", style="Muted.TLabel")
        self.name.pack(anchor="w", pady=(8, 14))
        ttk.Label(f, text="실행 중인 서비스 주소 (선택 · 사설망만 · 여러 개면 이름=주소 를 띄어 써서)").pack(anchor="w")
        self.url = ttk.Entry(f)
        self.url.pack(fill="x", pady=(4, 6))
        self.host = None
        hrow = ttk.Frame(f)
        hrow.pack(fill="x", pady=(8, 6))
        ttk.Button(hrow, text="서버 부품 목록 고르기 (선택)", command=self.pick_host).pack(side="left")
        self.hname = ttk.Label(hrow, text="서버에서 rpm · dpkg 목록을 뽑아 온 파일 (README 참고)", style="Muted.TLabel")
        self.hname.pack(side="left", padx=8)
        self.passive = tk.BooleanVar(value=True)
        ttk.Checkbutton(f, text="공격 문자열 안 보내기 (서비스 기록에 공격 시도로 안 남음)", variable=self.passive).pack(anchor="w")
        self.go = ttk.Button(f, text="진단 시작 → 진단서 열기", style="Go.TButton", command=self.start, state="disabled")
        self.go.pack(anchor="e", pady=(16, 0))
        self.msg = ttk.Label(f, text="", style="Muted.TLabel")
        self.msg.pack(anchor="w", pady=(10, 0))

    def say(self, s):
        self.w.after(0, lambda: self.msg.configure(text=s))

    def pick(self, p):
        if p:
            self.src = Path(p)
            self.name.configure(text=str(self.src), style="TLabel")
            self.go.configure(state="normal")

    def pick_host(self):
        p = filedialog.askopenfilename(title="서버 부품 목록 (pkgs.txt)", filetypes=[("text", "*.txt"), ("all", "*.*")])
        if p:
            self.host = Path(p)
            self.hname.configure(text=self.host.name, style="TLabel")

    def start(self):
        urls = self.url.get().split()
        self.go.configure(state="disabled")

        def work():
            try:
                html, xlsx = run(Path(self.src or "."), urls, self.passive.get(), self.say, host=self.host)
                self.say(f"완료: {html.name} · {xlsx.name} ({html.parent})")
                if hasattr(os, "startfile"):
                    os.startfile(html)
            except Exception as e:  # 주소 거부 · 진단 실패는 창에 알린다
                self.w.after(0, lambda e=e: messagebox.showerror("진단 실패", str(e)))
                self.say(f"실패: {e}")
            finally:
                self.w.after(0, lambda: self.go.configure(state="normal"))
        threading.Thread(target=work, daemon=True).start()


def main() -> int:
    App().w.mainloop()
    return 0
