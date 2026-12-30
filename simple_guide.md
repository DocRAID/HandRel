# HandRel simple guide

실행 명령은 `handrel`입니다.

저장소 루트에서 `cargo install --path crates/handrel-cli --locked` 로 설치할 수 있습니다.
`handrel tui`로 대화형 화면을 열거나 아래 CLI 명령을 사용하세요. [대시보드 단축키](README.md#터미널-대시보드)


Windows는 Rust MSVC, Visual Studio C++ 빌드 도구와 Windows SDK, Strawberry Perl이 필요합니다.
로컬 경로는 `working_dir = "C:/work"`처럼 지정하세요. UNC 경로, 정션 및 기타 재분석 지점은 지원하지 않습니다.

Linux에서는 OpenSSL을 vendored 방식으로 빌드하므로 C 컴파일러, make, Perl, pkg-config도 필요합니다
(Debian/Ubuntu: `build-essential perl pkg-config`). 시스템 OpenSSL 개발 패키지는 필수가 아닙니다.

- **Handoff**: PC에서 하던 작업을 다른 PC에서 이어 하고 싶을 때 사용합니다.
- **Sync**: PC에서 파일을 고칠 때마다 다른 PC에도 보내고 싶을 때 사용합니다.

## 설정 파일 위치

```sh
handrel config path
```

파일이 없어도 사용할 설정 파일의 절대 경로가 표시됩니다. 상위 폴더를 만든 뒤
[설정 예시](config.toml.sample)를 출력된 위치에 `config.toml`로 복사해 편집하세요.

| OS | 기본 설정 파일 |
|---|---|
| Linux | `$XDG_CONFIG_HOME/handrel/config.toml` (미설정·빈 값·상대 경로면 `~/.config/handrel/config.toml`) |
| macOS | `~/Library/Application Support/HandRel/config.toml` |
| Windows | `%LOCALAPPDATA%\HandRel\config.toml` |

기존 작업 폴더의 설정을 계속 쓰려면 `handrel --config ./config.toml handoff`처럼 `--config`로 지정하세요.
지정한 경로는 `handrel --config ./config.toml config path`로 확인할 수 있습니다.

## 1. Handoff — 다른 PC에서 작업 이어 하기

### 시작 전에

- 상대 PC에 OpenSSH 서버와 SFTP가 필요합니다. 업로드에는 `fsync@openssh.com`, 기존 파일 교체에는 `posix-rename@openssh.com` 지원도 필요합니다.
- 두 PC가 SSH로 연결할 수 있어야 하며, `--wait` 옵션은 연결이 되기까지 기다리는 옵션입니다.
- 위에서 확인한 `config.toml`에 `[source]`, `[target]`, `[system]`을 설정합니다.
- `[source]`는 **이 PC의 폴더**, `[target]`은 **접속할 원격 PC와 폴더**입니다.

### 1.1 이 PC의 파일을 원격 PC로 보내기

```sh
handrel handoff
```

처음 전송할 때 승인을 요구하면 경로와 방향을 확인합니다. 화면의 긴 승인 값을 복사해 다시 실행합니다.

```sh
handrel handoff --approve-initial <화면에_표시된_승인_값>
```

### 1.2 원격 PC의 파일을 이 PC로 가져오기

```sh
handrel pull
```

처음 가져올 때 승인을 요구하면 다음처럼 실행합니다.

```sh
handrel pull --approve-initial <화면에_표시된_승인_값>
```

삭제를 전혀 반영하지 않으려면 `[handoff]`에 `delete_policy = "none"`을 적습니다.

해시 검증용 파일을 내려받지 않으려면 `[target]`에 `remote_hash = "required"`를 넣으세요. 상대 PC에는 HandRel이 필요 없지만 SSH 명령 실행은 가능해야 합니다. 기본값 `auto`는 원격 해시 명령을 사용할 수 없을 때 경고 후 파일을 읽습니다.

중단 후 `handrel session inspect`로 남은 작업을 확인합니다. 원본을 수정했다면 `handrel session replan` 후 같은 방향으로 재실행하세요. `handrel session abort --yes`는 미완료 계획만 취소하며 이미 반영한 파일은 되돌리지 않습니다.
중단 복구에 필요한 로컬 `.handrel` 상태 폴더와 전송용 `.handrel-transfer-*.tmp` 임시 파일은 작업 중 지우지 마세요.

### 1.3 연결을 기다리기

```sh
handrel handoff --wait
handrel pull --wait
```

**터미널에서 명령이 계속 실행된 상태**로 연결을 기다리며, 일시적 실패만 다시 시도합니다.
전송이 완료되면 종료합니다. **Ctrl+C**로 중단할 수 있습니다.
예약 접수나 백그라운드 실행이 아니므로 터미널을 닫으면 나중에 자동 전송하지 않습니다.
인증 오류·서버 키 오류·충돌·승인 필요·검증 실패는 자동 재시도하지 않습니다.

### 1.4 검증 완료 후 보내는 PC 종료하기

```sh
# 이 PC의 파일을 보낸 뒤 이 PC 종료 요청
handrel handoff --wait --shutdown-source

# 원격 PC의 파일을 가져온 뒤 원격 PC 종료 요청
handrel pull --shutdown-source
```

종료 옵션을 쓰지 않으면 종료를 요청하지 않습니다.
이 PC를 종료하려면 설정의 `[handoff]`에 `allow_source_shutdown = true`도 필요합니다.
원격 PC 종료에는 `handrel pull --shutdown-source` 옵션과 SSH 계정의 실행·종료 권한이 필요합니다.
Windows PC에 대한 원격 종료 요청은 Windows 빌드에서만 가능합니다. 일반 파일 전송에는 이 제한이 없습니다.

## 2. Sync — 내 파일의 변경을 계속 보내기

### 시작 전에

- **Sync는 받는 PC(target)에는 HandRel을 설치하지 않아도 됩니다.**
- **보내는 PC에서만** 위에서 확인한 `config.toml`에 `[source]`, `[target]`, `[system]`을 설정합니다.

> Handoff와 Sync 모두 명령을 실행하는 PC에서 직접 SSH/SFTP로 연결합니다.

### 2.1 지금부터 바뀌는 파일 보내기

```sh
handrel sync
```

실행한 뒤 내 PC에서 만들거나 고친 파일을 상대 PC로 보냅니다.

### 2.2 기존 파일도 먼저 맞추고 시작하기

```sh
handrel sync --all
```

파일 차이가 있으면 화면에서 방향을 고릅니다.

- `1` 입력 후 Enter: **내 PC → 상대 PC**로 보냅니다.
- `2` 입력 후 Enter: **상대 PC → 내 PC**로 가져옵니다.
- `3` 입력 후 Enter: 처음 파일 맞추기를 건너뜁니다.

**어느 번호를 골라도, 그 이후에는 내 PC의 변경만 상대 PC로 보냅니다.** 상대 PC에서 고친 파일이 계속 내 PC로 들어오는 기능은 아닙니다.

### 2.3 종료 및 기타

- **Ctrl+C**로 감시를 멈춥니다.
- 내 PC에서 지운 파일도 상대 PC에서 지울지는 설정의 `reflect_delete`로 정합니다. 삭제를 원하지 않으면 `false`로 둡니다.
- 감시를 멈춘 뒤 `handrel sync --status`로 실패한 경로를 확인합니다. 원인을 해결한 다음 `handrel sync --retry-failed` 후 `handrel sync`를 실행합니다.

## 3. 삭제한 파일 되찾기

삭제를 반영한 파일은 기본적으로 받은 PC의 휴지통에 보관됩니다. `pull`에서 사라진 파일은 아래 명령의 `trash` 다음에 `--local`을 붙이세요.

```sh
handrel trash list
handrel trash restore <목록의_ID>
handrel trash clean --dry-run
```

복원은 받은 PC의 원래 경로에 파일을 돌려놓습니다. 같은 이름의 파일이 있으면 덮어쓰지 않습니다. `--dry-run`은 정책상 정리할 목록만 보여줍니다. 실제 정리는 `handrel trash clean`입니다.

이틀 후에만 정리하려면 아래 설정을 사용합니다. 감시가 꺼져 있다면 이틀이 지난 뒤 **다음 실행 때** 점검합니다.

```toml
[retention]
policy = "time"
retention_time = "48h"
heartbeat_interval = "5m"
```

공간이 부족할 때만 정리하려면 `on-demand`, 사용률이 90% 이상일 때 오래된 항목을 정리하려면 `threshold`를 사용합니다. 기본 `hybrid`는 48시간을 보장하고 평소에는 30일간 보존합니다. 로컬 백업 세대 정리는 별도 `[backup.retention]`을 설정한 경우만 실행합니다.
