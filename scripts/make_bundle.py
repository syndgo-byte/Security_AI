"""[인터넷 PC] 폐쇄망 반입용 설치 묶음 만들기.

결과 폴더(-o):
  wheels/        진단기 + 필요한 부품 (pip 휠, 인터넷 없이 설치)
  update.zip     취약점 DB · 점검 규칙 (--pack 을 주면 복사)
  설치방법.txt   폐쇄망 PC 설치 명령 (배치 파일은 반입 불가라 안 만듦)
  진단기.pyw     두 번 누르면 진단기 창 (단계별 진단 → 엑셀 보고서)

폐쇄망 PC 에는 파이썬 3.11 이상이 있어야 한다 (휠은 이 PC 와 같은 OS · 파이썬 버전용으로 받음).
사용: python scripts/make_bundle.py -o D:/반입/진단기 [--pack update.zip] [--with-semgrep]
"""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

GUIDE = """소스코드 보안 진단기 — 폐쇄망 PC 설치 (배치 파일 없이 명령 두 줄)

1. 이 폴더에서 명령 프롬프트를 열고:
   py -3 -m pip install --no-index --find-links wheels security bandit openpyxl{extra}
2. 업데이트(취약점 DB · 규칙) 넣기:
   py -3 -m security update-apply update.zip
3. 실행: 진단기.pyw 를 두 번 누르거나  py -3 -m security gui

파이썬 3.11 이상이 있어야 합니다.
"""
# .pyw 는 창 없는 파이썬으로 열려 진단기 창만 뜬다
LAUNCH = "from security import gui\ngui.main()\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--pack", help="update-pack 으로 만든 업데이트 zip")
    ap.add_argument("--with-semgrep", action="store_true", help="Semgrep 도 넣기 (수백 MB)")
    a = ap.parse_args()
    out = Path(a.out)
    wheels = out / "wheels"
    wheels.mkdir(parents=True, exist_ok=True)
    pkgs = [str(ROOT), "bandit", "openpyxl"] + (["semgrep"] if a.with_semgrep else [])
    subprocess.run([sys.executable, "-m", "pip", "wheel", "-w", str(wheels), *pkgs], check=True)
    if a.pack:
        shutil.copy(a.pack, out / "update.zip")
    (out / "설치방법.txt").write_text(GUIDE.format(extra=" semgrep" if a.with_semgrep else ""), encoding="utf-8-sig")
    (out / "진단기.pyw").write_text(LAUNCH, encoding="utf-8")
    print(f"묶음: {out} (휠 {len(list(wheels.glob('*.whl')))}개)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
