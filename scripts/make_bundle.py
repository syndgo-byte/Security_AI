"""[인터넷 PC] 폐쇄망 반입용 설치 묶음 만들기.

결과 폴더(-o):
  wheels/        진단기 + 필요한 부품 (pip 휠, 인터넷 없이 설치)
  update.zip     취약점 DB · 점검 규칙 (--pack 을 주면 복사)
  설치.bat       폐쇄망 PC 에서 한 번 실행
  진단기.bat     진단기 창 열기

폐쇄망 PC 에는 파이썬 3.11 이상이 있어야 한다 (휠은 이 PC 와 같은 OS · 파이썬 버전용으로 받음).
사용: python scripts/make_bundle.py -o D:/반입/진단기 [--pack update.zip] [--with-semgrep]
"""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

INSTALL = r"""@echo off
chcp 65001 >nul
py -3 -m pip install --no-index --find-links "%~dp0wheels" security bandit %EXTRA% || goto :err
if exist "%~dp0update.zip" py -3 -m security update-apply "%~dp0update.zip"
echo 설치 끝. 진단기.bat 을 실행하세요.
pause & exit /b 0
:err
echo 설치 실패: 파이썬 3.11 이상이 있는지 확인하세요.
pause & exit /b 1
"""
RUN = "@echo off\r\nstart \"\" py -3 -m security gui\r\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--pack", help="update-pack 으로 만든 업데이트 zip")
    ap.add_argument("--with-semgrep", action="store_true", help="Semgrep 도 넣기 (수백 MB)")
    a = ap.parse_args()
    out = Path(a.out)
    wheels = out / "wheels"
    wheels.mkdir(parents=True, exist_ok=True)
    pkgs = [str(ROOT), "bandit"] + (["semgrep"] if a.with_semgrep else [])
    subprocess.run([sys.executable, "-m", "pip", "wheel", "-w", str(wheels), *pkgs], check=True)
    if a.pack:
        shutil.copy(a.pack, out / "update.zip")
    (out / "설치.bat").write_text(INSTALL.replace("%EXTRA%", "semgrep" if a.with_semgrep else "").replace("\n", "\r\n"), encoding="utf-8")
    (out / "진단기.bat").write_text(RUN, encoding="utf-8")
    print(f"묶음: {out} (휠 {len(list(wheels.glob('*.whl')))}개)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
