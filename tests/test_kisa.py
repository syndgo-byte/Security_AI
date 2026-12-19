from security import kernel, kisa
from security.ai import intel
from security.kernel import cii, threat

DATA = {"cve_meta": {"CVE-K": {"kev": "2026-01-01"}}, "advisories": [
    {"no": "1", "date": "2026-11-03", "title": "Linux 커널 보안 업데이트 권고", "url": "u1", "vendor": "Linux", "cves": ["CVE-K"],
     "affected": [{"cve": "CVE-K", "product": "Linux Kernel", "affected": "5.11 이상 5.15.212 미만", "fixed": "5.15.212 이상"},
                  {"cve": "CVE-K", "product": "Linux Kernel", "affected": "6.0 이상 6.6.103 미만", "fixed": "6.6.103 이상"},
                  {"cve": "CVE-K", "product": "Linux Kernel", "affected": "7.1 미만", "fixed": "7.1 이상"}]},
    {"no": "2", "date": "2026-11-01", "title": "Django 보안 업데이트 권고", "url": "u2", "vendor": "Django", "cves": ["CVE-D"],
     "summary": "django SQL injection",
     "affected": [{"cve": "CVE-D", "product": "Django", "affected": "5.2.7 이하", "fixed": "5.2.8"}]},
]}


def test_parse_range():
    assert kisa.parse_range("2.6.39 이상 5.10.261 미만") == ((2, 6, 39), (5, 10, 261))
    assert kisa.parse_range("7.1 미만") == (None, (7, 1))
    assert kisa.parse_range("5.2.7 이하") is None
    assert kisa.parse_range("6.17 rc1 이상 ~ 6.17 rc6 이하") is None
    assert kisa.parse_range("6.0 이상 ~ 6.1.154 미만") == ((6, 0), (6, 1, 154))


def test_kernel_exposed_prefers_branch_fix():
    ranges = kisa.kernel_cves(DATA)["CVE-K"]["ranges"]
    assert kisa.kernel_exposed((5, 15, 100), ranges)
    assert not kisa.kernel_exposed((5, 15, 212), ranges)
    assert kisa.kernel_exposed((6, 1, 160), ranges)  # 6.1 은 '6.0 이상 6.6.103 미만'에 들어 노출
    assert not kisa.kernel_exposed((6, 6, 103), ranges)
    assert not kisa.kernel_exposed((7, 2, 0), ranges)


def test_audit_adds_kisa_kernel_cve(tmp_path):
    h = kernel.Host(root=tmp_path / "r", state=tmp_path / "s")
    (tmp_path / "r/proc/sys/kernel").mkdir(parents=True)
    (tmp_path / "r/proc/sys/kernel/osrelease").write_text("5.15.100\n")
    rules = [f["rule"] for f in kernel.audit(h, kisa_cves=kisa.kernel_cves(DATA))["findings"]]
    assert "KERN-CVE-K" in rules


def test_feed_and_intel_match():
    feed = kisa.feed(DATA)
    assert feed[0]["severity"] == "critical" and feed[1]["severity"] == "high"
    assert "django" in feed[1]["products"] and "5.2.8" in feed[1]["fixed"]
    dep = type("D", (), {"name": "Django", "version": "5.2.7", "ecosystem": "PyPI", "file": "requirements.txt", "line": 1, "raw": "Django==5.2.7"})()
    (v, d, exact), = intel.match([dep], feed)
    f = intel._finding("svc", v, d, "x", "")
    assert exact and f.rule == "INTEL-KISA" and "5.2.8" in f.fix.description and "u2" in f.detail


def write(root, rel, text, mode="w"):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    (p.write_bytes if "b" in mode else p.write_text)(text)


def test_bpfdoor_indicators(tmp_path):
    h = kernel.Host(root=tmp_path, state=tmp_path / "s")
    write(tmp_path, "var/run/haldrund.pid", "")
    write(tmp_path, "var/run/xtables.lock", "")
    write(tmp_path, "var/run/sshd.pid", "123")
    write(tmp_path, "etc/sysconfig/network", "[ -f /dev/shm/x ] && /dev/shm/x\n")
    write(tmp_path, "proc/42/exe", "/dev/shm/kdmtmpflush (deleted)")
    write(tmp_path, "proc/42/cmdline", b"/sbin/udevd\0-d\0", "wb")
    write(tmp_path, "proc/42/environ", b"HOME=/tmp\0HISTFILE=/dev/null\0MYSQL_HISTFILE=/dev/null\0", "wb")
    write(tmp_path, "proc/7/exe", "/usr/sbin/atd")
    write(tmp_path, "proc/7/cmdline", b"/usr/sbin/atd\0", "wb")
    found = {(f.rule, f.evidence) for f in threat.bpfdoor(h)}
    rules = [r for r, _ in found]
    assert ("THREAT-BPFDOOR-PIDFILE", "haldrund.pid") in found and len([r for r in rules if r.endswith("PIDFILE")]) == 1
    assert {"THREAT-BPFDOOR-AUTORUN", "THREAT-BPFDOOR-DELETED", "THREAT-BPFDOOR-ENV", "THREAT-BPFDOOR-DISGUISE"} <= set(rules)
    assert not any("pid 7" in f.title for f in threat.bpfdoor(h))


def test_bpfdoor_magic_and_rootkit_skip(tmp_path, monkeypatch):
    h = kernel.Host(root=tmp_path, state=tmp_path / "s")
    monkeypatch.setattr(threat, "_packet_filters", lambda h: "p_raw ... bpf filter (6): 0x15 0 1 21139")
    assert [f.rule for f in threat.bpfdoor(h)] == ["THREAT-BPFDOOR-MAGIC"]
    assert threat.rootkit(h) == ([], "KISA_ROOTKIT_SCANNER 미설정 — 루트킷 점검 생략")


def test_cii_unix_items(tmp_path):
    h = kernel.Host(root=tmp_path, state=tmp_path / "s")
    write(tmp_path, "etc/ssh/sshd_config", "#PermitRootLogin no\n")
    write(tmp_path, "etc/passwd", "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/:/bin/sh\na:x:1000:1000::/:/bin/sh\nb:x:1000:1000::/:/bin/sh\n")
    assert sorted(f.rule for f in cii.audit(h)) == ["CII-U-01", "CII-U-05", "CII-U-10"]
    write(tmp_path, "etc/ssh/sshd_config", "PermitRootLogin no\n")
    write(tmp_path, "etc/passwd", "root:x:0:0::/root:/bin/sh\n")
    assert cii.audit(h) == []


LIST_HTML = """<tr><td class="num"><img alt="공지"></td><td><a href="/v?nttId=9">상단 고정</a></td><td class="date">2026-07-16</td></tr>
<tr><td class="num">2699</td><td class="sbj"><a href="/kr/bbs/view.do?bbsId=B0000133&amp;nttId=73337">
  Django 제품 보안 업데이트 권고</a></td><td class="date">2026-12-18</td></tr>"""
VIEW_HTML = """<div class="content_html"><p>□ 개요 o 업데이트 권고</p><p>□ 설명 o Django SQL 주입(CVE-2026-1111)</p>
<table><thead><tr><th>취약점</th><th>제품명</th><th>영향받는 버전</th><th>해결 버전</th></tr></thead><tbody>
<tr><td rowspan="2">CVE-2026-1111</td><td>Django</td><td>5.2.8 미만</td><td>5.2.8</td></tr>
<tr><td>Django 4</td><td>4.2.26 미만</td><td>4.2.26</td></tr></tbody></table><p>□ 참고사이트 CVE-2000-0001</p></div>"""


def test_parse_boho_list_and_view():
    assert kisa.parse_list(LIST_HTML) == [{"no": "2699", "ntt": "73337", "title": "Django 제품 보안 업데이트 권고", "date": "2026-12-18"}]
    v = kisa.parse_view(VIEW_HTML)
    assert v["cves"] == ["CVE-2026-1111"]   # 참고사이트 쪽 CVE 는 안 넣는다
    assert v["affected"][1] == {"cve": "CVE-2026-1111", "product": "Django 4", "affected": "4.2.26 미만", "fixed": "4.2.26"}
    assert "SQL" in v["summary"]


def test_topup_fetches_only_newer(monkeypatch):
    pages = {kisa.LIST.format(1): LIST_HTML.encode(), kisa.VIEW.format("73337"): VIEW_HTML.encode(),
             kisa.KEV_URL: b'{"vulnerabilities":[{"cveID":"CVE-2026-1111","dateAdded":"2026-12-18"}]}'}
    monkeypatch.setattr(kisa, "_get", lambda u: pages.get(u, b""))
    d = kisa.topup({"advisories": [{"no": "2698", "date": "2026-12-17"}], "cve_meta": {}}, {"advisories": [], "cve_meta": {}})
    assert [a["no"] for a in d["advisories"]] == ["2699"] and d["cve_meta"]["CVE-2026-1111"]["kev"] == "2026-12-18"
    m = kisa.merge({"advisories": [{"no": "2698", "date": "2026-12-17"}], "cve_meta": {}}, d)
    assert m["coverage"] == {"first": "2026-12-17", "last": "2026-12-18", "count": 2} and m["advisories"][0]["no"] == "2699"
    assert kisa.topup({"advisories": [{"no": "2699"}]}, {"advisories": []})["advisories"] == []
