# HandRel simple guide

실행 명령은 `handrel`입니다.

`cargo install --path . --locked` 로 설치할 수 있습니다.


Linux에서는 OpenSSL을 vendored 방식으로 빌드하므로 C 컴파일러, make, Perl, pkg-config도 필요합니다
(Debian/Ubuntu: `build-essential perl pkg-config`). 시스템 OpenSSL 개발 패키지는 필수가 아닙니다.

- **Handoff**: PC에서 하던 작업을 다른 PC에서 이어 하고 싶을 때 사용합니다.
- **Sync**: PC에서 파일을 고칠 때마다 다른 PC에도 보내고 싶을 때 사용합니다.

## 1. Handoff — 다른 PC에서 작업 이어 하기

### 시작 전에

- **명령을 실행할 PC에만 HandRel을 설치**합니다. 상대 PC에는 일반 OpenSSH 서버와 SFTP만 필요합니다.
- 두 PC가 켜져 있고 SSH로 연결할 수 있어야 합니다. 서버 키도 확인해 `known_hosts`에 등록합니다.
- [설정 예시](config.toml.sample)의 `[source]`, `[target]`, `[system]`을 이 PC의 `config.toml`에 적습니다.
- `[source]`는 **이 PC의 폴더**, `[target]`은 **접속할 원격 PC와 폴더**입니다. 별명 인자는 쓰지 않습니다.
- `[handoff]`는 선택 사항입니다. 처음에는 기본값 그대로 두어도 됩니다.

### 1.1 이 PC의 파일을 원격 PC로 보내기

```sh
handrel handoff
```

처음 전송할 때 승인을 요구하면 경로와 방향을 확인합니다. 화면의 긴 승인 값을 복사해 다시 실행합니다.

```sh
handrel handoff --approve-initial <화면에_표시된_승인_값>
```

### 1.2 원격 PC의 파일을 이 PC로 가져오기

같은 설정으로 실행합니다. 원격 PC에서 HandRel을 실행할 필요가 없습니다.

```sh
handrel pull
```

처음 가져올 때 승인을 요구하면 다음처럼 실행합니다.

```sh
handrel pull --approve-initial <화면에_표시된_승인_값>
```

양쪽에서 따로 수정한 파일은 조용히 덮어쓰지 않고 충돌로 멈춥니다.
받는 폴더에만 있던 출처 불명 파일도 자동 삭제하지 않습니다.
이전에 함께 확인한 파일의 삭제는 기본적으로 반영하지만, 받는 쪽이 수정했다면 충돌로 보호합니다.
삭제를 전혀 반영하지 않으려면 `[handoff]`에 `delete_policy = "none"`을 적습니다.
중단 복구에 필요한 로컬 `.handrel` 상태 폴더와 전송용 `.handrel-transfer-*.tmp` 임시 파일은 작업 중 지우지 마세요.
중단 후 보내는 폴더를 바꾸면 복구가 멈춥니다. 중단 당시 내용으로 되돌린 뒤 같은 명령으로 다시 실행하세요.
전송 중에는 **양쪽 폴더를 편집하지 마세요.** 파일별로 검증해 교체하지만 외부 프로그램을 잠그거나
폴더 전체를 한 번에 바꾸는 기능은 아닙니다.
옮기고 검증하는 것은 파일 내용과 폴더 구조입니다. 수정 시각·소유자·ACL·확장 속성·하드 링크 관계·
실행 비트 보존은 보장하지 않습니다. 새 임시 파일은 `0600`으로 만들고 다운로드는 기존 대상 권한을 유지합니다.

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

기본적으로 종료는 거부합니다.
이 PC를 종료하려면 설정의 `[handoff]`에 `allow_source_shutdown = true`도 필요합니다.
원격 PC 종료는 **원격 사용자가 직접** 원격 폴더 루트에 `.handrel-shutdown.toml`을 준비해야 합니다.

```toml
allow_shutdown = true
os = "linux" # 원격 PC에 맞게 linux, macos, windows 중 선택
```

이 파일은 심볼릭 링크가 아닌 일반 파일이고, 다른 사용자가 쓸 수 없게 보호해야 합니다(Unix `0600` 권장).
Windows에서는 소유자를 SSH 사용자 또는 SYSTEM으로 지정하고, 권한 상속과 다른 허용 항목을 제거해
SSH 사용자와 SYSTEM만 접근할 수 있게 해야 합니다.
HandRel은 허용 파일을 자동 생성·수정하지 않습니다.
종료 직전에 원격 허용 파일을 다시 읽어 확인합니다.
SSH 계정에는 파일 전송 외에 고정된 OS 종료 명령을 실행할 권한과 실제 종료 권한도 있어야 합니다.
원격 Linux에서는 `/usr/bin/systemctl --no-ask-password poweroff`, 원격 macOS에서는 `/sbin/shutdown -h now`를
실행하므로 해당 SSH 계정이 실제로 PC를 종료할 권한도 가져야 합니다.
SFTP만 허용한 계정은 전송은 가능하지만 원격 종료는 못 합니다.
종료 거부·실패·응답 유실은 코드 `6`으로 보고하며, 이미 검증된 파일 전송은 유지합니다.
종료 응답을 잃어도 자동으로 다시 종료 요청하지 않습니다.

이전 버전의 로그인 자동 실행 등록은 OS 설정에서 직접 해제하세요.
새 버전은 백그라운드 프로그램을 설치·실행하지 않고, 이전 예약·상태를 자동 이전하거나 삭제하지 않습니다.

## 2. Sync — 내 파일의 변경을 계속 보내기

### 시작 전에

- **Sync는 받는 PC(target)에는 HandRel을 설치하지 않아도 됩니다.**
- **보내는 PC에서만** [설정 예시](config.toml.sample)의 `[source]`, `[target]`, `[system]`을 참고해 `config.toml`을 준비합니다.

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
