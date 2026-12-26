# Security_AI
마지막 업데이트: 2026-12-26 12:17 (Asia/Seoul)
AI 모델들로 CVE, 개인정보, 웹 등 취약점 수집 및 MCP 허브 연결 후 다른 서비스 전체 점검 및 딸깍 조치

마지막 업데이트: 2026-12-19 22:00

## 구성
- 진단 6종 (`security/scanners/`)
  - `sast` — 코드 취약점 (Python AST · JS 패턴: eval, 셸 실행, SQL 조립, yaml.load, verify=False, innerHTML 등)
  - `deps` — 의존성 CVE (requirements · pyproject · package.json 을 OSV 에 조회. 패키지명·버전만 전송)
  - `secrets` — 키 · 토큰 · 비밀번호 하드코딩, .env 커밋/미제외, 웹 소스(JS/TS/Vue/HTML) 키·비밀번호 대입, .env.* 변형 커밋, VITE_·NEXT_PUBLIC_ 공개 변수의 비밀값, 빌드 결과물(dist·build·.next) 속 토큰
  - `config` — DEBUG, CORS, 쿠키 속성, 로그 비밀값, 고유식별정보 평문 저장 (개인정보보호법 제24조)
  - `hardening` — 실행 권한 · 외부 노출 · 백도어 흔적 (root 실행, privileged, cap_add, 0.0.0.0 바인딩, raw 소켓/BPF)
  - `legal` — 「개인정보의 안전성 확보조치 기준」 기술 항목: 접속기록 보관(제8조①) · 세션 만료(제6조④) · 관리자 추가 인증(제6조②) · 비밀번호 일방향 암호화(제7조①). 정적 분석이라 '없다는 증거'일 뿐이어서 제목에 '확인 필요', 심각도 medium 이하
- AI (`security/ai/`) — Claude · Gemini · OpenAI 중 키가 있는 모델을 **모두 동시에** 쓰고 결과를 합의로 합친다
  - `intel` — 최신 위협 수집: CISA KEV(실제 악용 중) + NVD 최근 CVE + KISA 보호나라 보안공지(`INTEL-KISA`, 해결 버전 포함) → 서비스 의존성과 대조해 AI 가 해당하는 것만 추림 (패키지명·버전과 공개 CVE 설명만 전송)
  - `review` — AI 코드 검토: 인가 누락 · IDOR · 경로 조작 · SSRF 등 규칙으로 못 잡는 것. 모델이 짚은 줄이 실제와 다르면 버림, 한 모델만 지목하면 심각도 한 단계 낮춤
  - `triage` — 기존 결과를 모델 다수결로 실제/오탐 판정(표시만, 자동 무시 안 함), 자동 수정 없는 항목엔 AI 수정안 작성 → 승인 후 적용
  - 코드를 보내는 review · triage 는 `--allow-code`(API `allow_code=true`) 또는 `SECURITY_AI_SEND_CODE=1` 동의가 있어야 하고, 보내기 전 비밀값을 가린다
- `web` — 실행 중인 웹 서비스 **가벼운 점검** (GET 몇 번, 공격 페이로드 없음): 보안 헤더 · 쿠키 속성 · CORS · HTTPS · `.env`/`.git` 노출 · 인증서 만료
- 조치 정책 (`security/policy.py`) — 항목마다 처리 주체를 정한다
  | 구분 | 조건 | 처리 |
  |---|---|---|
  | 넘김 `escalate` | critical, 또는 수정안 없는 high | 사람에게 넘김 (새로 생기면 허브 이벤트로 한 번 보고) |
  | 자동 `auto` | 규칙 기반 수정이 있고 동작을 안 바꾸는 것 (yaml.safe_load, verify 켜기, .gitignore 등) | 모듈이 조치안을 바로 만들어 허브로 |
  | 승인 `approve` | AI 수정안 · 의존성 업그레이드 · 비밀값 이동 · CORS | 허브에서 승인하면 조치안으로 |
  | 직접 `manual` | 수정안 없는 medium 이하 | 안내만 |
- 조치는 **허브가 관리** (`remediate.prepare_patches`) — 모듈은 서비스 코드를 읽기만 하고 조치안(diff)을 만든다: 열림 → 조치안 준비됨(`ready`, `GET /patches`) → 허브가 반영하면 `delivered` → 다음 진단에서 안 나오면 해결로 정리. 코드가 바뀌어 조치안이 안 맞으면 다시 열림. 서비스 로컬 파일 · git 은 건드리지 않는다
  (예외: `SECURITY_AUTO_FIX_MODE=branch` 로 켜면 저장소에 `security/auto-*` 브랜치 커밋)
- 상시 진단 (`security/watch.py`) — 허브에 연결된 서비스는 계속: 코드 30분 · 웹 6시간 · 위협 수집 하루 주기, 코드 진단 뒤 자동 조치
- 수동 승인 조치 (`security/remediate.py`) — 줄 단위 패치(diff)를 보여주고 **승인해야만** 적용. 적용 전 `.backups/` 에 원본 백업, 이후 파일이 안 바뀌었으면 되돌리기 가능
- MCP Hub 연동 — `security/__init__.py` 의 `manifest()` 를 허브가 읽어 등록, 허브 웹 '보안 진단' 탭이 `/security` → 8200 으로 호출

## 커널 하드닝 (host)

호스트 커널을 점검하고, 백업 후 하드닝 → 베이스라인 저장 → 핵심 징후 감시 순서로 운용한다 (리눅스 전용).

```
python -m security kernel audit
python -m security kernel harden [--apply] [--block-userns|--allow-userns]
python -m security kernel rollback
python -m security kernel baseline
python -m security kernel monitor [--once] [--interval 60]
```

- `audit` — 커널 버전 기준 CVE 노출 가능성 · sysctl · 위험 모듈 점검. 배포판 백포트 여부는 별도 확인
  - 커널 CVE 는 내장 2건 + KISA 공지의 Linux Kernel 영향 버전 표 (`security/kisa.py`)
  - `CII-U-*` — KISA 주요정보통신기반시설 Unix 항목 중 파일로 판정 가능한 것: U-01 root 원격 접속, U-05 UID 0, U-10 동일 UID, U-16·U-18 passwd/shadow 권한
  - `THREAT-BPFDOOR-*` — KISA TR-01 BPFDoor 흔적(빈 pid/lock, sysconfig 자동 실행, BPF 매직넘버, 삭제된 /dev/shm 실행 파일, 셸 환경변수, 이름 위장). 자동 조치 없음 → 신고 안내
  - `THREAT-ROOTKIT` — KISA TR-02 공식 점검 스크립트 경로를 `KISA_ROOTKIT_SCANNER` 로 주면 실행해 `[ALERT]` 만 읽음
  - KISA 데이터 출처: KESE-KIT(cdppcorp/KESE-KIT, MIT) `advisories.json` 을 하루 캐시(`.backups/kisa_advisories.json`). 주소는 `KISA_ADVISORIES_URL` 로 변경
- `harden` — 기본은 **dry-run** (변경 diff만 출력). `--apply` 때 설정을 백업하고 sysctl.d · modprobe.d 및 런타임에 적용
- 이미 로드된 모듈은 블랙리스트에 넣지 않는다. 컨테이너 런타임이 감지되면 userns 차단은 기본 제외 (`--block-userns`로 강제 차단, `--allow-userns`로 제외)
- `rollback` — 마지막 백업으로 설정 · 런타임 원복. `baseline` — 조치 후 상태 스냅샷 저장
- `monitor` — 기본 60초마다 설정 drift 복구 · 차단 모듈 로드 감시. 시스템콜 · 권한 상승 탐지는 **auditd 필요**, 없으면 drift 감시만 동작. 이벤트가 있을 때만 JSON 한 줄 출력, `--once`는 한 번 점검하고 결과 출력

API: `GET /kernel/audit`, `POST /kernel/harden?dry_run=true` (`userns=true|false`, 생략 시 자동),
`POST /kernel/rollback`, `GET /kernel/baseline` (저장된 스냅샷, 없으면 404), `POST /kernel/monitor` (한 번 점검 · 알림 저장).
API도 `dry_run=true`가 기본이며 실제 적용은 `dry_run=false`.

## 사용
```
pip install -e .[dev]
python -m security scan [--service EMSv3] [--offline]
python -m security audit-zip 코드.zip [-o 진단서.html] [--offline]   # 압축 소스 정적 진단 (안의 코드는 실행 안 함)
python -m security audit-zip 코드.zip --url http://10.0.0.5:8000           # + 동적 진단: 이미 실행 중인 서비스에 읽기 요청(GET)만 보내 코드 판정과 대조 (여러 서비스면 이름=주소)
python -m security audit-zip 코드.zip --url http://10.0.0.5:8000 --passive # 공격 문자열(따옴표 · 스크립트 표식 · ../) 요청 빼고 동적 진단
# audit-zip 은 Bandit · Semgrep 이 있으면 함께 돌린다 (pip install bandit semgrep). 폐쇄망: Semgrep 공식 규칙 yaml 을 data/semgrep-rules/<언어>/ 에 반입 (git 제외, 라이선스상 재배포 안 함, SEMGREP_RULES 로 경로 변경 가능)
python -m security list [--severity high] [--status open]   # --json: 기계용 출력(ops/compliance 가 읽음)
python -m security targets                      # 진단 대상 목록 JSON (code · web)
python -m security show <id>                # 상세 + diff
python -m security apply <id> --by 홍길동    # 승인 후 적용
python -m security rollback <id>
python -m security serve --port 8200        # API (허브 웹이 사용)

python -m security ai-status                # 사용 가능한 모델
python -m security intel [--days 14]        # 최신 위협 수집
python -m security review --allow-code [--service EMSv3] [--max-files 15]
python -m security triage --allow-code [--limit 30] [--redo]

python -m security web [--service EMSv3]    # 웹 가벼운 점검
python -m security auto-fix [--service x]   # 간단한 항목 → 브랜치 커밋
python -m security escalations              # 사람에게 넘긴 항목
python -m security watch [--once]           # 상시 진단
python -m security serve --watch            # API + 상시 진단
```

AI 모델: Claude 는 설치된 Claude Code CLI(claude-opus-5-5, 키 불필요), 그 외 `GEMINI_API_KEY`(또는 `GOOGLE_API_KEY`) · `OPENAI_API_KEY` 가 있으면 같이 쓴다.
모델 바꾸기: `SECURITY_AI_GEMINI_MODEL` · `SECURITY_AI_OPENAI_MODEL`, 일부만 쓰기: `SECURITY_AI_PROVIDERS=claude,gemini`.
정책 · 주기 설정은 `.env.example` 참고.
NVD 수집이 느리면 `NVD_API_KEY` 를 주면 빨라진다.

API: `GET /ai/status`, `POST /ai/intel?days=`, `POST /ai/review?allow_code=true&service=`, `POST /ai/triage?allow_code=true&service=`,
`POST /web/scan`, `POST /auto-fix`(조치안 준비), `GET /patches`, `POST /findings/{id}/approve|cancel|delivered`, `GET /escalations`, `GET /watch`, `GET /findings?action=auto|approve|manual|escalate`

진단 대상은 `targets.json` (서비스 id → 저장소 경로, 또는 `{"root": 경로, "url": "http://127.0.0.1:8000"}` — url 은 목록도 가능, root 없이 url 만 있으면 웹 점검만). `HUB_URL` 을 주면 허브에 등록된 서비스도 자동으로 대상에 넣고, 심각/높음 결과를 허브 모니터링 이벤트로 보고한다.

허브 등록: `python scripts/register_hub.py --hub http://127.0.0.1:8100`

## 테스트
```
python -m pytest -q
```

## 폐쇄망 업데이트 · 자산 목록

| 어디서 | 명령 | 하는 일 |
|---|---|---|
| 인터넷 PC | `python -m security update-pack -o pack.zip` | OSV DB(PyPI·npm) · CISA KEV · `data/semgrep-rules` 를 zip 하나로 (서비스 정보 전송 없음) |
| 폐쇄망 | `python -m security update-apply pack.zip` | sha256 검증 후 `data/` 에 넣기. 하나라도 틀리면 아무것도 안 바꿈 |
| 폐쇄망 | `python -m security update-status` | 반입 데이터 날짜 |
| 어디서나 | `python -m security inventory [-o 목록.html]` | 서비스별 API · 포트(코드 × 실제 LISTEN) · 외부 주소 |

## 소스코드 진단 모듈 (폐쇄망 PC 단독)

Hub 는 연결된 서비스를 직접 진단한다. 이 모듈은 받은 소스 압축 파일을 따로 진단할 때 쓴다. 서버를 띄우지 않고, 코드는 실행하지 않고 읽기만 한다.

| 어디서 | 명령 | 하는 일 |
|---|---|---|
| 인터넷 PC | `python scripts/make_bundle.py -o 반입폴더 --pack pack.zip` | 휠 · 업데이트 · `설치방법.txt` · `진단기.pyw` 묶음 (배치 파일은 반입 불가라 안 넣음) (폐쇄망 PC 에 파이썬 3.11+ 필요) |
| 폐쇄망 PC | `python -m security gui` | 작은 창에서 폴더 · zip 고르기(+ 선택: 사설망 서비스 주소, GET 만) → 진단 시작 → `이름_진단서.html` · `.xlsx` 를 바탕화면에 만들고 브라우저로 연다. 진단서는 프로그램 하나에 탭 8개: 요약(단계별 결과) · API 계통(계통도 · 묶음 · 포트 · 프록시 설정) · API 목록(`API-001 이름` 명세 · 필터 · 코드 펼침) · 고칠 것 · 점검 내역(정적 · 동적) · 법령 · 부품(SBOM) · (서버 부품 목록을 줬을 때) 서버 부품 · 사고 추적. 탭마다 '맞음 / 틀림 / 메모'(이 PC 브라우저에만 저장). 엑셀은 같은 내용을 시트로 (법령 · 부품(SBOM) · 서버 부품 시트 포함) |
| 서버 (담당자가 직접) | rpm 계열: `{ cat /etc/os-release; echo ---; uname -r; echo ---; rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n'; } > pkgs.txt` · dpkg 계열: `{ cat /etc/os-release; echo ---; uname -r; echo ---; dpkg-query -W -f '${Package}\t${Version}\t${source:Package}\n'; } > pkgs.txt` | 서버 OS 패키지 목록을 파일 하나로. 진단기는 서버에 접속하지 않는다. 진단기 창의 '서버 부품 목록 고르기'(또는 `zipaudit --host-pkgs pkgs.txt`) → **서버 부품 탭**: KEV 먼저 · 고친 버전 · 안 쓰는 커널은 흐리게. 색인이 없으면 '조회 안 함'(깨끗하다고 안 보임). 색인은 인터넷 PC 에서 `update-pack -o pack.zip --eco PyPI --eco npm --eco Debian --eco "Red Hat"` 처럼 배포판을 붙여 반입 (Ubuntu · "Rocky Linux" · AlmaLinux · SUSE · openSUSE 도 같은 식). 대상: RHEL · Rocky · Alma · CentOS · Oracle · Debian · Ubuntu · SLES · openSUSE Leap (Alpine 은 아직 안 됨). 배포판→생태계 맵 · 커널 판별은 [pkgscope](https://github.com/kodex-sec/pkgscope)(MIT, 6f7924e) 에서 가져오고, rpm · dpkg 버전 비교는 공식 테스트 벡터로 검증 |
| 어디서나 | `python -m security merge-reports --static -o 묶음.html a_진단서.html b_진단서.html` | 진단서 여러 개 → 한 파일 (위에서 대상 고르기). 진단기 창이 만드는 진단서도 같음: 스크립트가 안 도는 핸드폰 · 카톡에서도 보이는 판이 같은 파일에 들어 있음 (Edge 필요, 탭 · 대상은 링크로 넘김, 맞음/틀림 · 필터 · 사고 추적은 PC 에서) |
| 폐쇄망 PC | `python -m security ai-gate open --url http://10.x.x.x:11434 --model 이름 --minutes 60` | 사내 AI 통로 열기. 사설망 IP 만, 시간 지나면 자동으로 닫힘. `close` · `status` |
| 폐쇄망 PC | `python -m security audit-zip a.zip --offline --ai` | 통로가 열려 있으면 고칠 것마다 AI 의견을 붙임 (항목 이름 · 위치만 보냄, 코드 원문 안 보냄) |

**API 번호표** (`data/api_registry.json`, `inventory` · 진단기 창이 갱신): API 마다 바뀌지 않는 번호(API-001…), 묶음(G01…) = 서비스 × 위험도 4가지(관리자용 · 내부용 · 로그인 필요 · 공개)마다 내부 포트(18100~, 코드 포트와 안 겹침). 한번 준 번호는 바꾸지 않고, 사라진 API 번호는 다시 쓰지 않는다. 사고 때 장비 흐름 기록의 내부 포트 → 묶음 → 프록시 기록의 API 번호 → 코드 위치 · 진단 결과로 잇는 용도. 파일을 지우면 번호가 새로 매겨지므로 백업할 것.

`python -m security api-proxy -o 폴더 [--service 이름] [--host 서비스IP]` (진단서 API 계통 탭의 프록시 설정과 같음): 번호표로 nginx 설정 두 장. `이름_front.conf` = 앞단 프록시, 요청마다 API 번호 · 묶음 · 나간 크기 · 요청 ID · 사용자 번호(서비스가 붙인 `X-User-Id`, 밖으로는 지움)를 JSON 한 줄로 기록하고 묶음별 내부 포트로 보냄. `이름_stream.conf` = 서비스 PC, 내부 포트 → 앱 포트. 파일만 만들고 적용은 담당자가 한다. 프록시와 서비스가 같은 PC 면 내부 구간이 네트워크 장비에 안 보인다.

**사고 추적** (진단서 HTML 의 `사고 추적` 탭, 파일은 브라우저 안에서만 읽음): 앞단 프록시 기록 파일을 넣으면 (API 번호, 계정 번호, IP) 묶음별로 횟수 · 실패 · 내보낸 양 · 로그인 확인 코드 유무 · 코드 위치를 보여준다. 위험 = 로그인이 필요한 API 가 계정 없이 성공 / 관리자·내부용에 바깥 IP. 확인 필요 = 번호표에 없는 주소 · 코드에서 사라진 API. 기록은 읽기만 한다.

판정은 규칙이 기본이다 ('고칠 것' / '문제없다고 본 이유'). AI 의견은 참고용으로 덧붙기만 한다. 통로는 듣는 포트가 없고, 프록시 · 리다이렉트를 따르지 않는다.

`--offline` 진단도 `data/osv` 가 있으면 의존성 CVE 를 로컬로 대조한다.
Hub: `GET /security/inventory` (JSON), `GET /security/ui/inventory` (화면, JS 없음), `GET /security/offline/status`.
