# HandRel

> 개인용 클라우드 스토리지의 용량은 부족하고, USB는 번거로우신가요?

**딸깍 한번으로 서버, 저장장치 없이 공유 폴더처럼 사용하기 위한**

P2P 형식의 파일 백업·복원 및 **작업 인계(Handoff)** 를 지원하는 원격 동기화 CLI·TUI 도구.

[Quick start guide](simple_guide.md)


## Feature

- 두 PC 사이 직접 SSH/SFTP 인계·가져오기, 공통 Baseline 충돌 보호와 SHA-256 완료 검증
- 지정된 여러 로컬 경로에 백업하고 SHA-256으로 파일 검증
- 백업 manifest를 이용한 검증 복원, 빈 디렉토리 보존
- 로컬 파일을 원격 PC 실시간 동기화
- 로컬·원격 전체 비교 후 업로드 또는 다운로드
- 실패한 전송 기록 및 재시작 후 재시도

## 터미널 대시보드

```sh
handrel tui
handrel --profile office tui
handrel --config ./config.toml tui
```

기본 빌드는 CLI와 TUI를 `handrel` 실행 파일 하나에 포함합니다. 키 입력이 가능한 터미널(최소 64열 × 20행)에서 실행하세요.
스크립트와 `--json` 출력에는 기존 CLI 명령을 사용하세요.

- `Tab` / `Shift+Tab`: 대시보드, 프로필, 현재 세션의 작업 기록, 설정 보기. 프로필은 ↑↓로 골라 `Enter`로 전환합니다. 파일 수정 후 `F5`로 다시 읽습니다.
- `H` 인계, `P` 가져오기, `W` 연결 대기 전환. `Y`로 실행하고 최초 인계 시 변경 목록을 확인한 뒤 다시 `Y`로 승인합니다. TUI는 PC 종료를 요청하지 않습니다.
- `S` 실시간 감시, `A` 전체 비교 후 감시. 차이가 있으면 `1` 업로드, `2` 다운로드, `3` 건너뛰기 중 선택합니다. 이후 감시는 로컬 → 원격입니다.
- `B` 백업, `R` 복원. 설정이 없어도 경로를 직접 입력할 수 있습니다. `Tab` 필드 이동, `Ctrl+U` 지우기, 백업 대상은 `Insert`/`Delete`로 추가·제거합니다. `Enter`로 경로를 검토하고 `Y`로 실행합니다.
- `Esc` 대화창 닫기, `Ctrl+C` 실행 중인 작업 취소, 대시보드에서 `Q` 작업 취소 후 종료. 동시에 한 작업만 실행합니다.

## Setting-Guide

| OS | 기본 설정 파일 |
|---|---|
| Linux | `$XDG_CONFIG_HOME/handrel/config.toml` (미설정·빈 값·상대 경로면 `~/.config/handrel/config.toml`) |
| macOS | `~/Library/Application Support/HandRel/config.toml` |
| Windows | `%LOCALAPPDATA%\HandRel\config.toml` |

> 로컬 백업·복원만 쓴다면 경로를 CLI 인자로 지정해 설정 없이 사용할 수 있습니다.

- 원격 동기화 설정 : `[source]`, `[target]`, `[system]`
- 로컬 백업 설정 :  `[backup]`
- 인계·가져오기 설정 : `[handoff]` (`config.toml.sample` 주석 참고)

```toml
# Example config.toml

[source]
working_dir = "./workspace"            # 기본 경로
path_list = ["./data"]                  # working_dir 아래의 대상 경로 (여러 개 가능)
reflect_temporary_file = false          # 임시 파일 & 스왑 파일 감시 여부
reflect_delete = false                  # 로컬 삭제 파일, 원격 삭제 여부
pending_delete_time = "1h"              # (reflect_delete = true 시)원격 삭제 반영까지 유예 시간

[target]
target_ip = "192.168.~.~"               # 원격 서버 주소
target_user = "backup"                  # SSH/SFTP 인증 사용자
# target_password = "password"          # 비밀번호를 명시하면 키보다 우선
target_ssh_key = "~/.ssh/id_ed25519"
target_working_dir = "./files"          # 원격 동기화 위치

[system]
applier_thread = 3                      # 병렬 처리 스레드 수

[backup]
source = "./source"
targets = ["./backup1", "./backup2"]

[handoff]
# 상대 state_dir는 설정 파일의 위치 기준.
state_dir = "./.handrel"
reconnect_interval = "30s"

# 전송 제외 패턴. 예: ["**/.cache/**", "**/node_modules/**", "**/*.swp"]
exclude = []
conflict_policy = "abort"

# "tracked-only": 이전에 함께 확인한 파일의 삭제만 반영. 받는 쪽이 수정했다면 충돌.
# "none": 보내는 쪽에서 지워도 받는 쪽에서 지우지 않음.
delete_policy = "tracked-only"

allow_source_shutdown = true
# Linux: /usr/bin/systemctl --no-ask-password poweroff;
# macOS: /sbin/shutdown -h now.
# Windows: 기본 shutdown.exe /s /t 0.

# 보호 경로는 기본 거부. true여도 권한 상승하지 않으며 일반 작업 폴더에는 false 권장.
allow_protected_paths = false
```

### 기기별 프로필과 SSH 비밀번호

`handrel --profile office config path`가 표시하는 폴더를 만들고, 그 경로에 `config.toml`을 저장합니다.
`--profile`을 생략하면 기존 기본 파일을 그대로 사용합니다. `--config`와 `--profile`은 함께 쓸 수 없습니다.
프로필 이름에는 문자·숫자·`-`·`_`를 사용할 수 있습니다. 각 프로필은 기본 인계 상태와 동기화 대기열을 별도로 보관합니다.
작업 폴더의 상대 경로는 계속 실행 디렉토리 기준입니다.

```sh
handrel config profiles
handrel --profile office handoff
handrel --profile office sync --all
```

비밀번호를 설정 파일에 넣지 않으려면 `[target]`에서 `target_password`를 제거하고 `target_use_keyring = true`로 설정합니다.
`handrel --profile office credential set`에서 화면에 표시되지 않는 비밀번호를 입력합니다.
`credential delete`로 삭제할 수 있습니다. 같은 호스트·포트·사용자 조합의 프로필은 비밀번호를 공유합니다.
저장소를 사용할 수 없거나 항목이 없어도 다른 인증 방법으로 전환하지 않습니다.
Windows 자격 증명 관리자, macOS 키체인, Linux 커널 키링을 사용합니다. Linux에서는 로그아웃 후 만료되거나 재부팅 시 사라질 수 있습니다.

### 전송 옵션

- `pending_delete_time`: 빈 값은 즉시, `30s`·`5m`·`1h` 사용 가능. 단위 없는 숫자는 분
- `applier_thread`: 로컬 백업 워커 수. 원격 전송은 단일 워커
- `target_password` & `target_ssh_key` : 로그인 옵션 택1, 비밀번호가 있으면 키보다 우선하며, 실패해도 키 인증으로 전환하지 않습니다.

업로드에는 SFTP 서버의 `fsync@openssh.com` 지원이 필요합니다. 기존 파일 교체에는 `posix-rename@openssh.com`도 필요합니다.
교체를 지원하지 않는 서버에서도 새 파일은 전송할 수 있지만, 기존 파일을 먼저 삭제해 덮어쓰지는 않습니다.
SSH 포트와 서버 신뢰 파일은 `target_port`, `target_known_hosts`로 지정할 수 있습니다(기본 22, 현재 사용자 홈의 `.ssh/known_hosts`).

## Detail-Useage

### 로컬 백업·복원

```sh
handrel backup --source ./data --targets ./backup1 ./backup2
handrel restore --backup-path ./backup1 --restore-to ./recovered
```

`[backup]`을 설정했다면 `handrel backup`만 실행해도 됩니다.
`--source`와 `--targets`는 해당 기본값을 각각 덮어쓰며, 대상 목록은 병합하지 않습니다.

백업은 매번 별도 `.handrel-generation-*` 디렉토리에 전체 복사본을 만듭니다.
검증·저장이 끝나면 루트 `.handrel-manifest.json`을 교체해 최신 세대를 선택합니다.

`--backup-path ./backup1`은 최신 성공 세대, `--backup-path ./backup1/.handrel-generation-이름`은
지정한 과거 세대를 복원합니다. 기존 평면 구조의 manifest 백업도 복원할 수 있습니다.
manifest가 없는 이전 백업은 원본에서 다시 백업해야 합니다.

### PC 간 인계

보내거나 가져오는 PC 한 곳에만 HandRel을 설치하고 `[source]`, `[target]`, `[system]`을 설정합니다.
`[source]`는 로컬 폴더, `[target]`은 SSH로 접속할 원격 폴더입니다.
전송하는 동안 파일 조작은 권장되지 않습니다.
파일별 검증·교체는 하지만, 디랙토리에 lock을 걸지 않기 때문입니다.

```sh
handrel handoff                             # 로컬 source → 원격 target
handrel handoff --approve-initial <출력된_승인_값>
handrel pull                                # 원격 target → 로컬 source
handrel pull --approve-initial <출력된_승인_값>
handrel handoff --wait
handrel handoff  --wait --shutdown-source   # 전송 후 로컬 PC 종료 요청
handrel pull --shutdown-source              # 전송 검증 후 원격 PC 종료 요청
handrel --json handoff                      # 최종 결과만 JSON으로 stdout에 출력
```

`--wait`는 예약 접수나 백그라운드 서비스가 아닙니다. **현재 터미널에서 계속 실행**하며
일시적인 연결·전송 실패만 다시 시도하고, 완료하면 종료합니다. **Ctrl+C**로 중단합니다.

원격 종료는 `handrel pull --shutdown-source`를 명시했을 때 SSH 계정 권한으로 요청합니다.
별도 허용 파일은 필요하지 않습니다. Windows 원격 종료는 Windows 빌드에서만 지원합니다.
Linux·macOS 빌드는 `uname -s`로 상대 OS를 확인할 수 없으면 PowerShell을 호출하지 않고 종료 요청만 거부합니다.
Linux는 `/usr/bin/systemctl --no-ask-password poweroff`,
macOS는 `/sbin/shutdown -h now`
Windows는 `shutdown.exe /s /t 0`

종료 코드: `1` 연결·전송 실패, `2` 설정 오류, `3` 승인 필요·충돌, `4` 검증 실패,
`5` 취소, `6` 종료 요청 문제, `130` Ctrl+C.

### 원격 동기화

```sh
# 실행 이후의 변경만 반영
handrel sync

# 기존 파일을 먼저 비교한 뒤 감시 시작 (-a도 동일)
handrel sync --all
```

`--all`은 감시 범위 안의 파일을 SHA-256으로 비교합니다.
차이가 있으면 `1 source [Enter]`로 업로드, `2 target`으로 다운로드,
`3 skip`으로 전체 동기화를 생략합니다. 한쪽에만 있는 파일은 삭제하지 않습니다.
어느 쪽을 선택해도 이후 감시는 **로컬 → 원격 단방향**입니다.

미완료 작업은 기본적으로 실행 디렉토리의 `.handrel-sync-queue.json`에 남고 재시작 시 재시도합니다.
`--profile` 사용 시에는 해당 프로필의 설정 파일 옆에 보관합니다.
재시도는 기록 당시가 아닌 현재 로컬 파일을 전송합니다.
강제 종료 직전의 미기록 이벤트나 중단 중 변경은 자동 복구되지 않으므로 `--all`로 다시 비교하세요.


## 설치

```sh
cargo install --path crates/handrel-cli --locked
# 설치하지 않고 빌드만 할 경우 (결과: target/release/handrel 또는 handrel.exe)
cargo build --release --locked
# TUI 의존성이 없는 CLI 전용 빌드
cargo build --release --locked -p handrel-cli --no-default-features
```

Windows에서는 Rust MSVC, Visual Studio C++ 빌드 도구(Windows SDK 포함), [Strawberry Perl](https://strawberryperl.com/)이 필요합니다.
Ed25519 인증을 위해 OpenSSL을 함께 빌드합니다. Git Bash의 Perl 대신 Windows용 Perl을 사용하세요.
외부 vcpkg가 설치되어 있다면 PowerShell에서 설치 전에 `$env:VCPKGRS_DISABLE = "1"`을 설정하세요.

Linux는 OpenSSL을 vendored 방식으로 빌드합니다. Rust 외에 C 컴파일러, make, Perl, pkg-config가 필요합니다
(Debian/Ubuntu 예: `build-essential perl pkg-config`). 별도 시스템 OpenSSL 개발 패키지는 필수가 아닙니다.

## Planned-Development

현재 미지원 기능 중 개선 후보입니다.

- 증분 백업과 세대 보관 정책
- legacy `sync`의 프로세스 중단 중 발생한 변경 자동 탐색
- 암호가 설정된 SSH 개인 키 지원
