# ⚡ ASUS 듀얼 WAN 원클릭 도우미 (`asus-dualwan-helper`)

ASUS 공유기(ASUSWRT)의 **듀얼 WAN 부하 분산(Load Balance)** 환경에서 일부 은행·결제·온라인 게임(`attachAuth` 등) 세션 불일치 오류가 발생할 때, 누구나 클릭 한 번으로 회선을 고정·해제할 수 있는 **초간단 Windows Rust GUI 프로그램**입니다.

---

## 주요 기능

- **🛡️ 은행·게임 안전 모드 / 🚀 초고속 2기가 모드 원클릭 전환**
  - 내 PC(`IPv4`)만 1번 회선(기본 WAN)으로 고정하거나, 다시 듀얼 WAN 부하 분산 모드로 복귀합니다.
  - **⚡ 0.1초 즉시 전환:** `ip rule`(동적 `fwmark` 우선순위 처리) + `ip route flush cache`와 NVRAM 저장을 동시에 처리해 인터넷 끊김 없이 바로 전환할 수 있습니다(필요 시 `service restart_wan` 자동 폴백).
- **🔍 지금 켜진 게임·프로그램 자동 잡기**
  - 현재 PC에서 외부 TCP 서버와 통신 중인 프로세스(예: 게임 클라이언트)의 대역을 자동으로 `/24` CIDR로 묶어 1번 회선 고정 규칙으로 추가할 수 있습니다.
- **🏦 원클릭 프리셋 & 직접 추가**
  - 던파 모바일(DNFM·넥슨), 주요 은행, 정부·결제, 라이엇 게임즈 등 프리셋과 사용자 지정 도메인/IP/CIDR 추가를 지원합니다(ASUSWRT 최대 32개 제한 준수).
- **🔒 안전한 LAN SSH 연결 & 암호화 저장**
  - 공유기 관리자 웹 로그인 캡차를 건드리지 않고, 공유기의 공식 **LAN SSH** 경로를 통해 동작합니다(검은 터미널 창 미노출).
  - 비밀번호 기억하기 선택 시 **Windows DPAPI (`CryptProtectData`)** 로 암호화하여 `%APPDATA%\asus-dualwan-helper\config.json`에 저장합니다(평문 저장 없음).

---

## 사전 준비 (ASUS 공유기)

1. 공유기 관리자 페이지 → **WAN → 듀얼 WAN**: `듀얼 Wan 활성화 = ON`, `듀얼 WAN 모드 = 부하 분산`, `라우팅 규칙 활성화 = 예` 설정
2. 공유기 관리자 페이지 → **관리 → 시스템**: `SSH 활성화 = LAN 전용` 설정(포트 확인)

---

## 실행 및 빌드 방법 (Windows)

### 1) 미리 빌드된 실행 파일 사용
[Releases](../../releases) 페이지에서 `asus-dualwan-helper.exe`를 내려받아 바로 실행하세요.

### 2) 소스에서 직접 빌드 (Rust 1.80+ / `x86_64-pc-windows-msvc`)
```powershell
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```
빌드된 실행 파일은 `target\release\asus-dualwan-helper.exe`에 생성됩니다.

---

## 라이선스

[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE)
