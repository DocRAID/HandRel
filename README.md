# HandRel

> Cloud의 용량은 부족하고, USB는 번거로우신가요?

**딸깍 한번으로 서버, 저장장치 없이 공유 폴더처럼 사용하기 위한**

SSH 기반의 파일 백업·복원 및 **작업 인계(Handoff)** 를 지원하는 원격 동기화 CLI 도구.

실행 명령은 `handrel`입니다. `cargo install --path . --locked`로 설치할 수 있습니다.
이름 변경 시 양쪽 PC를 같은 버전으로 교체하고 전용 SSH forced command와 자동 시작 작업을 새 실행 파일로 다시 설정하세요.
이름 변경 이전의 백업·대기열·인계 상태 파일은 자동으로 인식하거나 이관하지 않습니다. 기존 데이터는 별도 보관하고 새 백업을 만든 뒤 사용하세요.

## Feature

- 두 PC의 Agent 사이 Push/Pull 인계, 공통 Baseline 충돌 보호와 SHA-256 완료 검증
- 여러 로컬 경로에 백업하고 SHA-256으로 파일 검증
- 백업 manifest를 이용한 검증 복원, 빈 디렉토리 보존
- 로컬 파일을 원격 서버에 실시간 동기화
- 로컬·원격 전체 비교 후 업로드 또는 다운로드
- 실패한 전송 기록 및 재시작 후 재시도

## Setting-Guide

> 로컬 백업·복원만 쓴다면 경로를 CLI 인자로 지정해 설정 없이 사용할 수 있습니다.

기본 설정은 실행 디렉토리의 `config.toml`이며 `--config <PATH>`로 다른 파일을 지정합니다.

- 원격 동기화 필수 : `[source]`, `[target]`, `[system]`
- 로컬 백업 설정 :  `[backup]`
- Handoff Peer/Profile 설정 : `config.toml.sample` 주석 참고

양쪽에서 `agent run`을 실행하고, 한쪽 Connector의 전용 SSH 키를 상대 OpenSSH의 `agent serve --peer <기기 ID>` forced command에 바인딩합니다. forwarding·PTY·임의 shell은 금지하며 경로/인자는 서버 OS 문법으로 인용합니다.
`status`, `sessions`, `cancel <SESSION_ID>`는 내구 상태 조회·취소 요청입니다. `--json` stdout은 JSON 전용입니다.

`sync`는 설정 파일이 없거나 읽기·파싱에 실패하면 오류를 출력하고 실패 코드로 종료합니다.
경로를 모두 지정한 로컬 백업·복원은 설정 파일 없이 실행할 수 있습니다.

```toml
# Example config.toml

[source]
working_dir = "./workspace"            # 기본 경로
path_list = ["./data"]                  # 감시 대상 (working_dir의 상대 경로로 기입이 가능하며 여러 파일을 지정할 수 있습니다.
reflect_temporary_file = false          # 임시 파일 & 스왑 파일 감시 여부
reflect_delete = false                  # 로컬 삭제 파일, 원격 삭제 여부
pending_delete_time = "1h"              # (reflect_delete = true 시)원격 삭제 반영까지 유예 시간

[target]
target_ip = "192.168.~.~"               # 원격 서버 주소
target_user = "backup"                  # ssh/ftp 인증 유저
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

대상 서버는 OpenSSH `posix-rename@openssh.com`, `fsync@openssh.com` 지원이 필요합니다. 로컬 게시도 OS sync/write-through 실패 시 성공으로 처리하지 않습니다.
SSH 포트와 서버 신뢰 파일은 `target_port`, `target_known_hosts`로 지정할 수 있습니다(기본 22, 현재 사용자 홈의 `.ssh/known_hosts`).

## Detail-Useage

### 로컬 백업·복원

```sh
cargo run backup --source ./data --targets ./backup1 ./backup2
cargo run restore --backup-path ./backup1 --restore-to ./recovered
```

`[backup]`을 설정했다면 `cargo run backup`만 실행해도 됩니다.
`--source`와 `--targets`는 해당 기본값을 각각 덮어쓰며, 대상 목록은 병합하지 않습니다.

백업은 매번 별도 `.handrel-generation-*` 디렉토리에 전체 복사본을 만듭니다.
검증·저장이 끝나면 루트 `.handrel-manifest.json`을 교체해 최신 세대를 선택합니다.
실패하거나 강제 종료돼도 이전 성공 세대는 덮어쓰지 않습니다.
대상이 여러 개일 때 최신 세대 전환은 대상별이며, 전체 대상이 한 번에 전환되지는 않습니다.

`--backup-path ./backup1`은 최신 성공 세대, `--backup-path ./backup1/.handrel-generation-이름`은
지정한 과거 세대를 복원합니다. 기존 평면 구조의 manifest 백업도 복원할 수 있습니다.
manifest가 없는 이전 백업은 원본에서 다시 백업해야 합니다.
과거 세대는 자동 삭제하지 않으므로 전체 복사본을 보관할 여유 공간이 필요합니다.
강제 종료로 남은 미완료 세대는 최신 백업으로 선택되지 않으며, manifest가 없으면 복원할 수 없습니다.
심볼릭 링크·특수파일·UTF-8이 아닌 상대 경로와 원본·대상 경로 중첩은 지원하지 않습니다.

### PC 간 인계

```sh
handrel --config pc-a.toml agent run  # 양쪽 PC에서 각각 실행
handrel push dev                     # local Source → peer Target
handrel push dev --approve-initial <출력된 SHA-256 digest>
handrel pull dev                     # peer Source → local Target
handrel handoff dev --wait           # 오프라인 예약 접수, 완료와 구분
handrel handoff dev --shutdown-source # Source의 로컬 승인도 필요, 기본 비활성
handrel verify dev                   # 파일/Baseline 변경 없이 전체 비교
handrel --json status
handrel cancel <SESSION_ID>
handrel --config pc-a.toml agent install   # 현재 사용자 로그인 후 자동 복구
handrel --config pc-a.toml agent uninstall
```

첫 인계는 snapshot digest 승인이 필요합니다. 독립적인 Target 변경·출처 불명 파일은 덮거나 삭제하지 않습니다. 양쪽 앱·Git 작업을 멈춘 뒤 실행하세요. 파일시스템/Git의 원자적 snapshot은 아닙니다. UID/GID·ACL·xattr·Windows 속성/ADS·하드링크 관계는 전송하지 않으며 POSIX 권한은 양쪽 지원 시만 비교합니다. 완료는 OS sync/write-through 성공 기준이며 물리 전원 장애의 절대 보장은 아닙니다.
SHA 검증 손상 등 영구 실패의 Abort 결과는 재시작 후에도 실패로 남습니다. Source snapshot 변경에만 새 attempt를 만들며, 이미 Source ACK를 기록한 인계는 되돌리지 않습니다.
`--wait`는 요청을 내구적으로 저장하고 `WAITING_FOR_PEER`/0으로 반환합니다. 양쪽 Agent가 시작되면 재입력 없이 처리하며 첫 Baseline 승인은 여전히 필요합니다. 자동 시작은 로그인 뒤 사용자 Agent이며 원격 부팅·영구 절전 설정 변경은 하지 않습니다.
종료는 Source의 `allow_source_shutdown=true`, 명시 옵션, 현재 연결의 양측 최종 검증이 모두 있어야 요청합니다. 종료 실패·응답 유실은 전송 완료와 별도로 6/unknown으로 보고하며 재시작 후 자동 반복하지 않습니다.
네이티브 검증 workflow는 Linux/macOS 및 hosted Windows 빌드와, 별도 Windows 11 ordinary-user SSH lab을 구분합니다. 수동 `cross_lab`은 사전 구성한 실제 3×3 OS 환경에서만 실행합니다. 각 `handoff-<source>-<target>` environment의 `HANDOFF_CONFIG`(절대 경로), `HANDOFF_PROFILE`(기본 dev), 실행 중인 양쪽 Agent와 승인된 Baseline이 필요합니다. 전용 단일 mapping의 양쪽 루트에 `.handrel-lab` 파일(`HandRel native lab v1` + LF)을 두고 다른 사용자 데이터는 넣지 마세요. 이 검증은 종료를 허용하지 않습니다.
오류에는 OS/아키텍처·오류 종류·가능한 OS 오류 코드와 원인 체인을 출력합니다. Agent 실패는 peer/profile/단계/attempt/config/state 경로를 내구 기록에 남기며 `--json status`/`sessions`에서도 확인할 수 있습니다. 네이티브 명령 실패는 명령·종료 상태·stdout/stderr를 보존합니다. Windows/macOS 실기 수용 검증은 아직 미실행입니다.

### 원격 동기화

```sh
# 실행 이후의 변경만 반영
cargo run sync

# 기존 파일을 먼저 비교한 뒤 감시 시작 (-a도 동일)
cargo run sync --all
```

`--all`은 감시 범위 안의 파일을 SHA-256으로 비교합니다.
차이가 있으면 `1 source [Enter]`로 업로드, `2 target`으로 다운로드,
`3 skip`으로 전체 동기화를 생략합니다. 한쪽에만 있는 파일은 삭제하지 않습니다.
어느 쪽을 선택해도 이후 감시는 **로컬 → 원격 단방향**입니다.

미완료 작업은 `.handrel-sync-queue.json`에 남고 재시작 시 재시도합니다.
재시도는 기록 당시가 아닌 현재 로컬 파일을 전송합니다.
강제 종료 직전의 미기록 이벤트나 중단 중 변경은 자동 복구되지 않으므로 `--all`로 다시 비교하세요.


## Planned-Development

현재 미지원 기능 중 개선 후보입니다.

- 증분 백업과 세대 보관 정책
- legacy `sync`의 프로세스 중단 중 발생한 변경 자동 탐색
- 암호가 설정된 SSH 개인 키 지원
