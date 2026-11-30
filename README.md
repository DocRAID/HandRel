# HandRel

> Cloud의 용량은 부족하고, USB는 번거로우신가요?

**딸깍 한번으로 서버, 저장장치 없이 공유 폴더처럼 사용하기 위한**

P2P 형식의 파일 백업·복원 및 **작업 인계(Handoff)** 를 지원하는 원격 동기화 CLI 도구.

[Quick start guide](simple_guide.md)


## Feature

- 두 PC 사이 직접 SSH/SFTP 인계·가져오기, 공통 Baseline 충돌 보호와 SHA-256 완료 검증
- 지정된 여러 로컬 경로에 백업하고 SHA-256으로 파일 검증
- 백업 manifest를 이용한 검증 복원, 빈 디렉토리 보존
- 로컬 파일을 원격 PC 실시간 동기화
- 로컬·원격 전체 비교 후 업로드 또는 다운로드
- 실패한 전송 기록 및 재시작 후 재시도

## Setting-Guide

> 로컬 백업·복원만 쓴다면 경로를 CLI 인자로 지정해 설정 없이 사용할 수 있습니다.

기본 설정은 실행 디렉토리의 `config.toml`이며 `--config <PATH>`로 다른 파일을 지정합니다.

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
```

- `pending_delete_time`: 빈 값은 즉시, `30s`·`5m`·`1h` 사용 가능. 단위 없는 숫자는 분
- `applier_thread`: 로컬 백업 워커 수. 원격 전송은 단일 워커
- `target_password` & `target_ssh_key` : 로그인 옵션 택1, 비밀번호가 있으면 키보다 우선하며, 실패해도 키 인증으로 전환하지 않습니다.

대상 서버는 OpenSSH `posix-rename@openssh.com`, `fsync@openssh.com` 지원이 필요합니다.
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
handrel handoff                         # 로컬 source → 원격 target
handrel handoff --approve-initial <출력된_승인_값>
handrel pull                            # 원격 target → 로컬 source
handrel pull --approve-initial <출력된_승인_값>
handrel handoff --wait
handrel handoff --shutdown-source        # 전송 검증 후 로컬 PC 종료 요청
handrel pull --shutdown-source           # 전송 검증 후 원격 PC 종료 요청
handrel --json handoff                   # 최종 결과만 JSON으로 stdout에 출력
```

`--wait`는 예약 접수나 백그라운드 서비스가 아닙니다. **현재 터미널에서 계속 실행**하며
일시적인 연결·전송 실패만 다시 시도하고, 완료하면 종료합니다. **Ctrl+C**로 중단합니다.
터미널을 닫거나 프로세스를 종료하면 자동으로 다시 실행하지 않습니다.
인증·서버 키 오류, 충돌, 승인 필요, 검증 실패는 기다려도 자동 해결하지 않습니다.

원격 종료는 원격 폴더 루트의 `.handrel-shutdown.toml`을 **원격 사용자 본인이** 준비해야 합니다: 
???

```toml
allow_shutdown = true
os = "linux" # linux, macos, windows 중 실제 원격 OS
```

일반 파일이어야 하며 심볼릭 링크나 다른 사용자가 쓸 수 있는 파일은 거부합니다(Unix 권장 권한 `0600`).
Windows에서는 허용 파일의 소유자가 SSH 사용자 또는 SYSTEM이어야 합니다.

SFTP만 허용한 SSH 계정으로는 원격 종료할 수 없습니다. 해당 계정에 고정된 OS 종료 명령의 SSH 실행과
실제 종료 권한이 필요합니다. 원격 Linux는 `/usr/bin/systemctl --no-ask-password poweroff`,
원격 macOS는 `/sbin/shutdown -h now`를 실행하므로 SSH 계정에 해당 명령의 종료 권한이 있어야 합니다.
전송 최종 검증 후에만 요청하며, 종료 거부·실패·응답 유실은 코드 `6`으로 별도 보고합니다.
종료 응답을 잃어도 자동 재요청하지 않으며, 이미 검증된 전송을 취소하지 않습니다.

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

미완료 작업은 `.handrel-sync-queue.json`에 남고 재시작 시 재시도합니다.
재시도는 기록 당시가 아닌 현재 로컬 파일을 전송합니다.
강제 종료 직전의 미기록 이벤트나 중단 중 변경은 자동 복구되지 않으므로 `--all`로 다시 비교하세요.


## 설치

```sh
cargo install --path . --locked
```

Linux는 OpenSSL을 vendored 방식으로 빌드합니다. Rust 외에 C 컴파일러, make, Perl, pkg-config가 필요합니다
(Debian/Ubuntu 예: `build-essential perl pkg-config`). 별도 시스템 OpenSSL 개발 패키지는 필수가 아닙니다.

## Planned-Development

현재 미지원 기능 중 개선 후보입니다.

- 증분 백업과 세대 보관 정책
- legacy `sync`의 프로세스 중단 중 발생한 변경 자동 탐색
- 암호가 설정된 SSH 개인 키 지원
