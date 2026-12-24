import gzip
import json

import pytest

from security import hostpkgs, offline

# rpm tests/rpmvercmp.at 의 벡터
RPM = [("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0", "1.0", 1), ("2.0.1", "2.0.1", 0), ("2.0", "2.0.1", -1),
       ("2.0.1a", "2.0.1a", 0), ("2.0.1a", "2.0.1", 1), ("5.5p1", "5.5p2", -1), ("5.5p10", "5.5p1", 1),
       ("10xyz", "10.1xyz", -1), ("xyz10", "xyz10.1", -1), ("xyz.4", "8", -1), ("8", "xyz.4", 1),
       ("xyz.4", "2", -1), ("5.5p1", "5.5.p1", 0), ("10.0001", "10.1", 0), ("10.0001", "10.0039", -1),
       ("4.999.9", "5.0", -1), ("20101121", "20101122", -1), ("2_0", "2_0", 0), ("2.0", "2_0", 0),
       ("a", "a", 0), ("a+", "a+", 0), ("a+", "a_", 0), ("+a", "_a", 0), ("+", "_", 0),
       ("1.0~rc1", "1.0", -1), ("1.0~rc1", "1.0~rc2", -1), ("1.0~rc1~git123", "1.0~rc1", -1),
       ("1.0^", "1.0", 1), ("1.0^git1", "1.0", 1), ("1.0^git1", "1.01", -1), ("1.0^20160101", "1.0.1", -1),
       ("1.0~rc1^git1", "1.0~rc1", 1), ("1.0^git1~pre", "1.0^git1", -1)]
# dpkg t/version.t 계열
DPKG = [("1.0", "1.0", 0), ("1.0~rc1", "1.0", -1), ("1.0", "1.0-1", -1), ("1:0.1", "2.0", 1),
        ("1.2.3", "1.2.10", -1), ("2.30-1ubuntu1", "2.30-1ubuntu1.1", -1), ("1.0+dfsg", "1.0", 1),
        ("1.0a", "1.0+", -1), ("1.0~", "1.0", -1), ("0:1.0", "1.0", 0), ("1.0-0", "1.0", 0),
        ("3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.9", 1)]


@pytest.mark.parametrize("a,b,want", RPM)
def test_rpmvercmp(a, b, want):
    assert hostpkgs.rpmvercmp(a, b) == want


@pytest.mark.parametrize("a,b,want", DPKG)
def test_dpkg_cmp(a, b, want):
    assert hostpkgs.evrcmp("dpkg", a, b) == want


def test_rpm_evr():
    assert hostpkgs.evrcmp("rpm", "0:3.0.7-24.el9", "0:3.0.7-25.el9_3") == -1
    assert hostpkgs.evrcmp("rpm", "1:1.0-1", "0:9.9-9") == 1


def test_ecosystems_for():
    assert hostpkgs.ecosystems_for("ubuntu", "22.04") == ["Ubuntu:22.04:LTS"]
    assert hostpkgs.ecosystems_for("debian", "12") == ["Debian:12"]
    assert hostpkgs.ecosystems_for("rocky", "9.4")[0] == "Rocky Linux:9"
    assert hostpkgs.ecosystems_for("rhel", "10.1") == ["Red Hat:enterprise_linux:10.0", "Red Hat:enterprise_linux:10.1"]
    assert hostpkgs.ecosystems_for("amzn", "2023", "rhel fedora") == []   # ID_LIKE 로 가짜 RHEL 2023 이 되지 않게
    assert hostpkgs.ecosystems_for("alpine", "3.19") == []


def test_kernel_running():
    assert hostpkgs.kernel_running("rpm", "kernel-core", "0:5.14.0-427.el9", "5.14.0-427.el9.x86_64") is True
    assert hostpkgs.kernel_running("rpm", "kernel-core", "0:5.14.0-300.el9", "5.14.0-427.el9.x86_64") is False
    assert hostpkgs.kernel_running("dpkg", "linux-image-6.1.0-18-amd64", "6.1.76-1", "6.1.0-18-amd64") is True
    assert hostpkgs.kernel_running("rpm", "openssl", "1:3.0.7-24.el9", "5.14.0-427.el9.x86_64") is None


DEB_TXT = """PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
ID=debian
VERSION_ID="12"
---
6.1.0-18-amd64
---
libssl3\t3.0.11-1~deb12u2\topenssl
bash\t5.2.15-2+b2\t
linux-image-6.1.0-18-amd64\t6.1.76-1\tlinux-signed-amd64
"""


def _pack(tmp_path, monkeypatch, top, idx, kev=()):
    (tmp_path / "osv").mkdir()
    with gzip.open(tmp_path / "osv" / f"osv_{top}.json.gz", "wt", encoding="utf-8") as f:
        json.dump(idx, f)
    (tmp_path / "kev.json").write_text(json.dumps({"vulnerabilities": [{"cveID": c} for c in kev]}), encoding="utf-8")
    monkeypatch.setattr(offline, "DATA", tmp_path)
    offline._CACHE.clear()


def _v(id_, eco, name, fixed, aliases=()):
    return {"id": id_, "aliases": list(aliases), "summary": "", "severity": [], "database_specific": {"severity": ""},
            "affected": [{"package": {"name": name, "ecosystem": eco},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}], "versions": []}]}


def test_scan_source_name_eco_and_kev(tmp_path, monkeypatch):
    _pack(tmp_path, monkeypatch, "Debian", {
        "openssl": [_v("DSA-1", "Debian:12", "openssl", "3.0.13-1~deb12u1", ["CVE-2024-1"]),
                    _v("DSA-2", "Debian:11", "openssl", "9.9-1", ["CVE-2024-2"])],   # 다른 판: 무시
        "bash": [_v("DLA-3", "Debian:12", "bash", "5.2.15-2+b1")]}, kev=["CVE-2024-1"])   # 이미 고친 판
    r = hostpkgs.scan(DEB_TXT)
    assert r["ecos"] == ["Debian:12"] and r["mgr"] == "dpkg" and not r["notes"]
    top = r["rows"][0]
    assert top["name"] == "libssl3" and top["status"] == "취약"
    assert [v["id"] for v in top["vulns"]] == ["DSA-1"] and top["vulns"][0]["kev"] and top["vulns"][0]["fixed"] == "3.0.13-1~deb12u1"
    by = {x["name"]: x for x in r["rows"]}
    assert by["bash"]["status"] == "양호"
    assert by["linux-image-6.1.0-18-amd64"]["kernel"] is True


def test_scan_without_index_is_not_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(offline, "DATA", tmp_path)
    offline._CACHE.clear()
    r = hostpkgs.scan(DEB_TXT)
    assert {x["status"] for x in r["rows"]} == {"조회 안 함"} and "Debian" in r["notes"][0]


def test_rpm_parse_source():
    h = hostpkgs.parse("ID=rocky\nVERSION_ID=9.4\n---\n5.14.0-427.el9.x86_64\n---\n"
                       "openssl-libs\t1:3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm\ngpg-pubkey\t(none):3228467c-613798eb\t(none)\n")
    assert h["mgr"] == "rpm"
    assert h["pkgs"][0] == {"name": "openssl-libs", "evr": "1:3.0.7-27.el9", "source": "openssl"}
    assert h["pkgs"][1]["evr"].startswith("0:")


def test_parse_rejects_other_text():
    with pytest.raises(ValueError):
        hostpkgs.parse("hello")
