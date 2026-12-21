"""소스코드 진단기 창 (폐쇄망 PC 용, 서버 안 띄움). 단계마다 결과를 보고 '맞음'을 눌러야 다음 단계가 열린다.

1 구조 확인(계통도 · API 명세 · 포트 명세) → 2 메서드 명세 → 3 정적 분석 → 4 동적 분석(선택) → 5 엑셀 보고서
사고 추적 탭은 따로: 프록시 기록 + API 번호표 → 어느 API · 어느 계정 · 어느 IP.
코드는 읽기만 한다 (설치 · 실행 · import 안 함).
"""
from __future__ import annotations

import os
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import apireg, offline, proxyconf, report_xlsx as rx, trace, zipaudit
from .ai import gate

BG, PANEL, LINE, INK, MUTED, ACC, RED, AMB = "#141517", "#1b1c20", "#2c2e34", "#d9dbe0", "#7d828d", "#7aa2c7", "#e07a72", "#d9b45a"
FONT = ("맑은 고딕", 12)
STEPS = ["1 구조 확인", "2 메서드 명세", "3 정적 분석", "4 동적 분석", "5 보고서"]


def style(w: tk.Tk):
    s = ttk.Style(w)
    s.theme_use("clam")
    s.configure(".", background=BG, foreground=INK, fieldbackground=PANEL, bordercolor=LINE, font=FONT)
    s.configure("TNotebook", background=BG, borderwidth=0)
    s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(16, 8))
    s.map("TNotebook.Tab", background=[("selected", LINE)], foreground=[("selected", INK), ("disabled", "#45484f")])
    s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=INK, rowheight=30)
    s.configure("Treeview.Heading", background=LINE, foreground=INK, font=(FONT[0], 11, "bold"))
    s.map("Treeview", background=[("selected", "#2f4256")])
    s.configure("TButton", background=LINE, foreground=INK, padding=(12, 6))
    s.map("TButton", background=[("active", "#3a3d45"), ("disabled", PANEL)], foreground=[("disabled", MUTED)])
    s.configure("Go.TButton", background="#2f4256")
    s.configure("Muted.TLabel", foreground=MUTED)
    s.configure("Head.TLabel", font=(FONT[0], 15, "bold"))
    s.configure("TCheckbutton", background=BG, foreground=INK)
    s.configure("TEntry", fieldbackground=PANEL, foreground=INK, insertcolor=INK)


def _tag(r, mark):
    v = r[mark] if mark is not None else ""
    return ("bad",) if v in ("위험", "후보") else ("mid",) if v == "확인 필요" else ()


def table(parent, cols: list[str], widths: list[int], rows: list[list], mark: int | None = None, tree: bool = False) -> ttk.Treeview:
    f = ttk.Frame(parent)
    f.pack(fill="both", expand=True)
    t = ttk.Treeview(f, columns=cols, show="tree headings" if tree else "headings")
    t.column("#0", width=170 if tree else 0, stretch=False)
    for c, wd in zip(cols, widths):
        t.heading(c, text=c)
        t.column(c, width=wd, anchor="w")
    t.tag_configure("bad", foreground=RED)
    t.tag_configure("mid", foreground=AMB)
    sy = ttk.Scrollbar(f, orient="vertical", command=t.yview)
    t.configure(yscrollcommand=sy.set)
    sy.pack(side="right", fill="y")
    t.pack(fill="both", expand=True)
    for r in rows:
        t.insert("", "end", values=r, tags=_tag(r, mark))
    return t


def draw_map(cv: tk.Canvas, info: dict):
    """사용자 → 기능 묶음 → 포트 → 서비스 → 저장소 · 외부. 공격 대상 후보가 든 묶음은 빨간 테두리."""
    cv.delete("all")
    X, W, H, GAP = [20, 190, 560, 700, 880], [120, 330, 110, 150, 200], 28, 8

    def box(x, y, w, text, color=LINE, fg=INK):
        cv.create_rectangle(x, y, x + w, y + H, outline=color, fill=PANEL, width=2 if color != LINE else 1)
        cv.create_text(x + 8, y + H / 2, text=text, anchor="w", fill=fg, font=(FONT[0], 11))

    def line(x1, y1, x2, y2):
        cv.create_line(x1, y1 + H / 2, x2, y2 + H / 2, fill="#4a5568")

    for t, x in zip(["사용자", "기능 묶음 (개수)", "포트", "서비스", "저장소 · 밖으로"], X):
        cv.create_text(x, 14, text=t, anchor="w", fill=MUTED, font=(FONT[0], 11, "bold"))
    cand = {(r[0], r[3]) for r in rx.api_rows(info) if r[8]}
    y, uy = 40, []
    for name, s in info.items():
        gs: dict[str, list] = {}
        for a in s["api"]:
            gs.setdefault(rx.group(a["path"]), []).append(a)
        items = sorted(gs.items(), key=lambda kv: -len(kv[1]))
        if len(items) > 12:
            items = items[:11] + [("그 외", [a for _, xs in items[11:] for a in xs])]
        items = items or [("(기능 못 찾음)", [])]
        top = y
        for g, xs in items:
            bad = any((name, a["path"]) in cand for a in xs)
            box(X[1], y, W[1], f"{g}  ({len(xs)})" + ("  · 후보" if bad else ""), RED if bad else LINE)
            uy.append(y)
            y += H + GAP
        mid = (top + y - GAP - H) / 2
        box(X[2], mid, W[2], rx.ports(s))
        box(X[3], mid, W[3], name, ACC)
        for gy in range(top, int(y), H + GAP):
            line(X[1] + W[1], gy, X[2], mid)
        line(X[2] + W[2], mid, X[3], mid)
        outs = [x["kind"] for x in s["stores"]] + s["outbound"][:4]
        for k, o in enumerate(outs or ["없음"]):
            oy = top + k * (H + GAP)
            box(X[4], oy, W[4], o, fg=MUTED if o == "없음" else INK)
            line(X[3] + W[3], mid, X[4], oy)
        y = max(y, top + max(1, len(outs)) * (H + GAP)) + 24
    uy0 = (40 + y - 24 - H) / 2
    box(X[0], uy0, W[0], "사용자 (브라우저)")
    for gy in uy:
        line(X[0] + W[0], uy0, X[1], gy)
    cv.configure(scrollregion=(0, 0, X[4] + W[4] + 20, y))


class App:
    def __init__(self):
        self.w = w = tk.Tk()
        w.title("소스코드 보안 진단기 (폐쇄망)")
        w.geometry("1280x820")
        w.configure(bg=BG)
        style(w)
        self.job: zipaudit.Job | None = None
        self.notes: dict[str, str] = {}
        bar = ttk.Frame(w, padding=(14, 10))
        bar.pack(fill="x")
        ttk.Button(bar, text="폴더 고르기", style="Go.TButton", command=lambda: self.load(filedialog.askdirectory(title="진단할 소스 폴더"))).pack(side="left")
        ttk.Button(bar, text="압축(zip) 고르기", command=lambda: self.load(filedialog.askopenfilename(title="진단할 소스 압축", filetypes=[("zip", "*.zip")]))).pack(side="left", padx=8)
        self.head = ttk.Label(bar, text="진단할 소스를 고르세요", style="Head.TLabel")
        self.head.pack(side="left", padx=14)
        pack, st = offline.status(), gate.state()
        ttk.Label(bar, style="Muted.TLabel", text=f"규칙 업데이트 {pack.get('made') or '없음'} · 사내 AI 통로 {'열림' if st.get('open') else '닫힘'}").pack(side="right")
        self.nb = ttk.Notebook(w)
        self.nb.pack(fill="both", expand=True, padx=14, pady=(0, 6))
        self.tabs = []
        for s in STEPS:
            f = ttk.Frame(self.nb, padding=10)
            self.nb.add(f, text=s, state="disabled")
            self.tabs.append(f)
        self.trace_tab = ttk.Frame(self.nb, padding=10)  # 진단과 상관없이 언제나 열림
        self.nb.add(self.trace_tab, text="사고 추적")
        self.show_trace()
        self.msg = ttk.Label(w, text="", style="Muted.TLabel", padding=(14, 0, 14, 10))
        self.msg.pack(fill="x")
        w.protocol("WM_DELETE_WINDOW", self.quit)

    # ── 공통 ─────────────────────────────────────────
    def say(self, s):
        self.w.after(0, lambda: self.msg.configure(text=s))

    def bg(self, work, done):
        """무거운 일은 뒤에서, 끝나면 창에서 done(결과)."""
        def run():
            try:
                r = work()
                self.w.after(0, lambda: done(r))
            except Exception as e:  # 실패는 창에 알리고 다음 단계를 막는다
                self.w.after(0, lambda e=e: (messagebox.showerror("실패", str(e)), self.say(f"실패: {e}")))
        threading.Thread(target=run, daemon=True).start()

    def clear(self, i):
        for c in self.tabs[i].winfo_children():
            c.destroy()
        return self.tabs[i]

    def confirm(self, i, ask: str, nxt):
        """아래 확인 줄: 맞음 → 다음 탭 열기 · 틀림 → 메모 남기고 멈춤."""
        f = ttk.Frame(self.tabs[i], padding=(0, 8, 0, 0))
        f.pack(fill="x", side="bottom", before=self.tabs[i].winfo_children()[0])
        ttk.Label(f, text=ask).pack(side="left")
        memo = ttk.Entry(f, width=50)
        memo.pack(side="left", padx=10)
        k = STEPS[i][:1]

        def ok():
            self.notes[k] = "맞음" + (f" — {memo.get()}" if memo.get() else "")
            nxt()

        def no():
            self.notes[k] = "틀림 — " + (memo.get() or "(메모 없음)")
            self.say(f"{STEPS[i]}: '틀림'으로 기록했습니다. 그래도 진행하려면 '맞음 → 다음 단계'를 누르세요 (메모는 보고서에 남음).")
        ttk.Button(f, text="맞음 → 다음 단계", style="Go.TButton", command=ok).pack(side="right")
        ttk.Button(f, text="틀림 (메모 남기기)", command=no).pack(side="right", padx=8)

    def open_tab(self, i):
        self.nb.tab(i, state="normal")
        self.nb.select(i)

    # ── 1 구조 ────────────────────────────────────────
    def load(self, src):
        if not src:
            return
        if self.job:
            self.job.close()
        self.job, self.notes = None, {}
        for i in range(len(STEPS)):
            self.clear(i)
            self.nb.tab(i, state="disabled")
        self.head.configure(text=Path(src).name)
        self.say("구조를 읽는 중… (코드는 실행하지 않고 읽기만 함)")

        def work():
            j = zipaudit.Job(Path(src))
            j.structure()
            apireg.assign(j.info)  # 바뀌지 않는 API 번호 · 묶음별 내부 포트
            return j
        self.bg(work, self.show_structure)

    def show_structure(self, job):
        self.job, info = job, job.info
        f = self.clear(0)
        ttk.Label(f, text=f"서비스 {len(info)}개 · 기능(API) {sum(len(s['api']) for s in info.values())}개 · 포트 {sum(len(s['ports']) for s in info.values())}곳 · 파일 {job.files}개", style="Head.TLabel").pack(anchor="w")
        ttk.Label(f, text="빨간 테두리 · 빨간 줄 = 공격 대상 후보 (로그인 확인 없이 쓰기, 또는 관리자 · 내부용). 이 구조가 실제와 맞는지 먼저 확인해 주세요.", style="Muted.TLabel").pack(anchor="w", pady=(2, 8))
        sub = ttk.Notebook(f)
        sub.pack(fill="both", expand=True)
        m = ttk.Frame(sub)
        sub.add(m, text="계통도")
        cv = tk.Canvas(m, bg=BG, highlightthickness=0)
        sy = ttk.Scrollbar(m, orient="vertical", command=cv.yview)
        cv.configure(yscrollcommand=sy.set)
        sy.pack(side="right", fill="y")
        cv.pack(fill="both", expand=True)
        cv.bind("<MouseWheel>", lambda e: cv.yview_scroll(-e.delta // 120, "units"))
        draw_map(cv, info)
        for name, cols, wd, rows, mk in [
            ("API 명세", ["API 번호", "서비스", "메서드", "하는 일", "주소", "로그인 확인", "공개 범위(추정)", "포트", "코드 위치", "공격 대상", "묶음 · 내부 포트"],
             [80, 80, 60, 60, 250, 90, 100, 70, 200, 70, 130], [rx.numbered(r) for r in rx.api_rows(info)], 9),
            ("포트 명세", ["서비스", "포트", "모든 주소에서 접속", "코드 위치", "코드 원문"], [100, 70, 150, 280, 560], rx.port_rows(info), None),
            ("시스템 구조", ["서비스", "폴더", "언어", "기능 묶음", "포트", "저장소", "밖으로"], [100, 140, 200, 360, 100, 140, 200], rx.struct_rows(info), None)]:
            t = ttk.Frame(sub)
            sub.add(t, text=f"{name} ({len(rows)})")
            table(t, cols, wd, rows, mk)
        self.confirm(0, "이 구조(API · 포트 · 계통도)가 실제와 맞습니까?", self.show_methods)
        self.open_tab(0)
        self.say("구조 읽기 끝. 확인 후 '맞음'을 누르세요.")

    # ── 2 메서드 ──────────────────────────────────────
    def show_methods(self):
        info, f = self.job.info, self.clear(1)
        ttk.Label(f, text="메서드별 기능 명세 (GET 조회 · POST 등록 · PUT/PATCH 수정 · DELETE 삭제)", style="Head.TLabel").pack(anchor="w")
        ttk.Label(f, text="▸ 를 누르면 그 메서드의 기능이 펼쳐집니다. 노란 줄 = 로그인 확인 못 찾은 기능이 있음, 빨간 줄 = 공격 대상 후보.", style="Muted.TLabel").pack(anchor="w", pady=(2, 8))
        t = table(f, ["API 번호", "하는 일", "주소", "로그인 확인", "공개 범위(추정)", "코드 위치", "공격 대상"], [80, 70, 320, 100, 120, 240, 80], [], tree=True)
        rows = rx.api_rows(info)
        for svc, m, do, n, noauth, adm in rx.method_rows(info):
            p = t.insert("", "end", text=f"{svc} · {m}", values=["", do, f"{n}개 (로그인 확인 못 찾음 {noauth} · 관리자/내부용 {adm})", "", "", "", ""],
                         tags=("mid",) if noauth else ())
            for r in rows:
                if r[0] == svc and r[1] == m:
                    t.insert(p, "end", values=[r[9], r[2], r[3], r[4], r[5], r[7], r[8]], tags=_tag(r, 8))
        self.confirm(1, "메서드 명세가 맞습니까?", self.show_static)
        self.open_tab(1)

    # ── 3 정적 분석 ───────────────────────────────────
    def show_static(self):
        f = self.clear(2)
        self.open_tab(2)
        ttk.Label(f, text="정적 분석 중… (규칙 · Bandit · Semgrep · 의존성, 외부 전송 없음)", style="Head.TLabel").pack(anchor="w")
        self.say("정적 분석 중… 소스 크기에 따라 몇 분 걸릴 수 있습니다.")
        self.bg(lambda: self.job.static(offline=True), lambda _: self.static_done())

    def static_done(self):
        f = self.clear(2)
        todo = self.job.todo()
        rows = rx.todo_rows(todo)
        bad = sum(r[1] == "위험" for r in rows)
        ttk.Label(f, text=f"고칠 것 {len(rows)}건 (위험 {bad} · 확인 필요 {len(rows) - bad})", style="Head.TLabel").pack(anchor="w")
        ttk.Label(f, text="줄을 누르면 아래에 무엇이 문제인지 · 왜 위험한지 · 고치는 법 · 코드가 나옵니다.", style="Muted.TLabel").pack(anchor="w", pady=(2, 8))
        pw = ttk.PanedWindow(f, orient="vertical")
        pw.pack(fill="both", expand=True)
        top, bot = ttk.Frame(pw), ttk.Frame(pw)
        pw.add(top, weight=3)
        pw.add(bot, weight=2)
        t = table(top, ["번호", "판정", "서비스", "분석", "항목", "위치"], [50, 90, 100, 60, 300, 520], [[r[0], r[1], r[2], r[3], r[4], r[5].split("\n")[0]] for r in rows], 1)
        txt = tk.Text(bot, bg=PANEL, fg=INK, insertbackground=INK, font=FONT, wrap="word", relief="flat", padx=10, pady=8)
        txt.pack(fill="both", expand=True)
        txt.tag_configure("h", foreground=ACC, font=(FONT[0], 12, "bold"))
        txt.tag_configure("code", font=("Consolas", 11), foreground="#b8bcc6")

        def pick(_):
            sel = t.selection()
            if not sel:
                return
            k = int(t.item(sel[0], "values")[0]) - 1
            r, td = rows[k], todo[k]
            txt.delete("1.0", "end")
            for h, body, tag in [("무엇이 문제", r[6], ""), ("위치", r[5], ""), ("왜 위험", r[7], ""), ("고치는 법", r[8], ""),
                                 ("코드", "\n\n".join(x["code"] for x in td["locs"][:3] if x.get("code")), "code")]:
                if body:
                    txt.insert("end", h + "\n", "h")
                    txt.insert("end", body + "\n\n", tag)
        t.bind("<<TreeviewSelect>>", pick)
        self.confirm(2, "정적 분석 결과를 확인했습니까?", self.show_dynamic)
        self.say("정적 분석 끝.")

    # ── 4 동적 분석 ───────────────────────────────────
    def show_dynamic(self):
        f = self.clear(3)
        self.open_tab(3)
        ttk.Label(f, text="동적 분석 (선택) — 이미 실행 중인 서비스에 조회(GET) 요청만 보냅니다", style="Head.TLabel").pack(anchor="w")
        ttk.Label(f, text="사내(사설망) 주소만 받습니다. 쓰기 · 로그인 시도는 보내지 않습니다. 주소를 비우면 그 서비스는 건너뜁니다.", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
        ents = {}
        for name in self.job.info:
            r = ttk.Frame(f)
            r.pack(fill="x", pady=3)
            ttk.Label(r, text=name, width=16).pack(side="left")
            e = ttk.Entry(r, width=50)
            e.pack(side="left")
            ttk.Label(r, text=f"  코드에 적힌 포트 {rx.ports(self.job.info[name])}  (예: http://10.0.0.5:8000)", style="Muted.TLabel").pack(side="left")
            ents[name] = e
        passive = tk.BooleanVar(value=True)
        ttk.Checkbutton(f, text="공격 문자열 안 보내기 (로그에 공격 시도로 안 남음)", variable=passive).pack(anchor="w", pady=10)
        b = ttk.Frame(f)
        b.pack(fill="x")
        out = ttk.Frame(f)
        out.pack(fill="both", expand=True, pady=(10, 0))

        def start():
            try:
                urls = {n: gate.check_url(e.get().strip()) for n, e in ents.items() if e.get().strip()}
            except ValueError as e:
                return messagebox.showerror("주소 확인", str(e))
            if not urls:
                return skip()
            self.say("동적 분석 중…")
            self.bg(lambda: self.job.dynamic(urls, passive.get()), lambda _: done())

        def done():
            for c in out.winfo_children():
                c.destroy()
            rows = [[n, d["url"], it["name"], rx.V.get(it["v"], it["v"]), it.get("why", "")] for n, d in self.job.dper.items() for it in d["items"]]
            rows += [[n, d["url"], "연결", "위험", d["error"]] for n, d in self.job.dper.items() if d.get("error")]
            table(out, ["서비스", "주소", "항목", "판정", "이유"], [100, 220, 260, 90, 560], rows, 3)
            self.notes["4"] = "실행 — " + ", ".join(f"{n} {d['url']}" for n, d in self.job.dper.items())
            self.say("동적 분석 끝. '보고서로'를 누르세요.")

        def skip():
            self.job.dper = {}
            self.notes["4"] = "건너뜀"
            self.show_report()
        ttk.Button(b, text="동적 분석 시작", style="Go.TButton", command=start).pack(side="left")
        ttk.Button(b, text="건너뛰기", command=skip).pack(side="left", padx=8)
        ttk.Button(b, text="보고서로 →", command=self.show_report).pack(side="right")

    # ── 5 보고서 ──────────────────────────────────────
    def show_report(self):
        f = self.clear(4)
        self.open_tab(4)
        todo = self.job.todo()
        ttk.Label(f, text="엑셀 보고서", style="Head.TLabel").pack(anchor="w")
        lines = [f"고칠 것 {len(todo)}건 (정적 {sum(t['src'] == 'SAST' for t in todo)} · 동적 {sum(t['src'] == 'DAST' for t in todo)})", "",
                 "시트: 요약(판정 기준) · 수정할 것 · API 명세 · 메서드 명세 · 포트 명세 · 시스템 구조 · 정적 분석 세부 · 동적 분석 세부", "",
                 *[f"{s}: {self.notes.get(s[:1], '-')}" for s in STEPS[:4]]]
        ttk.Label(f, text="\n".join(lines), justify="left").pack(anchor="w", pady=10)

        def save():
            p = filedialog.asksaveasfilename(title="보고서 저장", defaultextension=".xlsx", initialdir=str(Path.home() / "Desktop"),
                                             initialfile=f"보안진단_{self.job.src.stem}.xlsx", filetypes=[("엑셀", "*.xlsx")])
            if not p:
                return
            try:
                rx.write(self.job, Path(p), self.notes)
            except ImportError:
                return messagebox.showerror("엑셀", "openpyxl 이 설치되어 있지 않습니다 (설치방법.txt 참고)")
            except PermissionError:
                return messagebox.showerror("엑셀", "파일이 열려 있어 저장하지 못했습니다. 엑셀을 닫고 다시 누르세요.")
            self.say(f"저장: {p}")
            if hasattr(os, "startfile"):
                os.startfile(p)
        ttk.Button(f, text="엑셀로 저장하고 열기", style="Go.TButton", command=save).pack(anchor="w")

        def proxy():
            d = filedialog.askdirectory(title="프록시 설정을 저장할 폴더")
            if not d:
                return
            try:
                fs = proxyconf.write(apireg.load(), self.job.info, Path(d))
            except ValueError as e:
                return messagebox.showerror("프록시 설정", str(e))
            self.say(f"프록시 설정 {len(fs)}개 저장: {d} (적용은 담당자가. 서비스_IP · 인증서는 채워 넣을 것)")
        ttk.Label(f, text="\nAPI 번호를 접속 기록에 남기고 묶음별 내부 포트로 나누는 nginx 설정 (앞단용 · 서비스 PC용)", style="Muted.TLabel").pack(anchor="w")
        ttk.Button(f, text="프록시 설정 내보내기", command=proxy).pack(anchor="w", pady=(4, 0))

    # ── 사고 추적 ───────────────────────────────────
    def show_trace(self):
        f = self.trace_tab
        top = ttk.Frame(f)
        top.pack(fill="x")
        ttk.Label(top, text="프록시 기록(api_trace) 을 넣으면 API 번호 · 계정 번호 · IP 별로 묶어 보여줍니다", style="Head.TLabel").pack(side="left")
        body = ttk.Frame(f)
        body.pack(fill="both", expand=True, pady=(8, 0))

        def show(rows):
            for c in body.winfo_children():
                c.destroy()
            n = sum(r[0] == "위험" for r in rows)
            ttk.Label(body, style="Muted.TLabel", text=f"묶음 {len(rows)}줄 · 위험 {n} · 확인 필요 {sum(r[0] == '확인 필요' for r in rows)}"
                      "   (위험: 로그인 필요 API 가 계정 없이 성공 / 관리자·내부용에 바깥 IP)").pack(anchor="w")
            table(body, trace.COLS, [80, 340, 80, 80, 170, 70, 110, 50, 50, 100, 110, 120, 160, 160], rows, mark=0)
            self.say(f"사고 추적: {len(rows)}줄")

        def pick():
            p = filedialog.askopenfilename(title="프록시 기록 파일", filetypes=[("기록", "*.log *.json *.txt"), ("모두", "*.*")])
            if p:
                self.say("기록을 읽는 중…")
                self.bg(lambda: trace.summarize(trace.read(Path(p)), apireg.load()), show)
        ttk.Button(top, text="기록 파일 열기", style="Go.TButton", command=pick).pack(side="right")

    def quit(self):
        if self.job:
            self.job.close()  # 압축을 푼 임시 폴더 지우기
        self.w.destroy()


def main() -> int:
    App().w.mainloop()
    return 0
