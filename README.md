# fileDRust - 다목적 백업 도구

Rust로 작성된 로컬 백업·복원 및 로컬 → 원격 실시간 동기화 CLI입니다.

## 로컬 백업·복원

```sh
cargo run --locked -- backup --source ./source --targets ./backup1 ./backup2
cargo run --locked -- restore --backup-path ./backup1 --restore-to ./recovered
```

- 각 백업 루트의 `.filedrust-manifest.json`에 상대 경로와 SHA-256을 저장합니다.
- 백업 복사본을 검증하고, 복원은 manifest와 모든 백업 파일을 검증한 뒤 시작합니다.
- 파일은 같은 디렉토리의 임시 파일에서 검증을 마친 뒤 교체합니다. 전체 백업·복원이 하나의 트랜잭션인 것은 아닙니다.
- 빈 디렉토리를 보존합니다. 심볼릭 링크·특수파일·UTF-8이 아닌 상대 경로와 원본·대상 경로 중첩은 거부합니다.
- manifest가 없는 이전 백업은 검증 복원을 지원하지 않습니다. 원본에서 다시 백업해야 합니다.
- manifest는 서명되지 않으며, 악의적인 동시 파일시스템 변경을 방어하는 스냅샷 기능은 없습니다.
- 파일 내용·디렉토리 구조를 다루며 버전 이력·증분 백업·소유권·ACL 보존 기능은 없습니다.

### 기본 백업 설정

실행 디렉토리의 `config.toml`에 선택적 `[backup]`을 지정하면 인자 없이 백업할 수 있습니다.
기존 `[source]`, `[target]`, `[system]` 테이블도 필요합니다.

```toml
[backup]
source = "./TEMP"
targets = ["./backup1", "./backup2"]
```

```sh
cargo run --locked -- backup
cargo run --locked -- backup --source ./other
cargo run --locked -- backup --targets ./other-backup
```

CLI 인자는 원본과 대상 설정을 각각 덮어씁니다. 대상 목록은 병합하지 않습니다.
상대 경로는 실행 디렉토리 기준이며, 최종 원본·대상이 없으면 오류로 종료합니다.

## 실시간 원격 동기화

```sh
cargo run --locked -- sync
```

실행 디렉토리의 `config.toml`에서 `[source]`, `[target]`, `[system]`을 읽습니다.
SSH/SFTP로 시작 이후의 로컬 파일 이벤트를 원격에 반영합니다. 최초 전체 복사나 양방향 동기화는 하지 않습니다.
`reflect_delete`는 삭제 반영, `reflect_temporary_file`은 에디터 임시 파일 반영을 제어합니다.
`pending_delete_time`은 삭제 지연이며 빈 값은 즉시, 단위 없는 숫자는 분입니다. `30s`, `5m`, `1h`처럼 지정할 수 있습니다.

### 원격 전송 안전성

- 비밀번호 인증 전에 `$HOME/.ssh/known_hosts`의 서버 키를 확인합니다. 미등록·변경된 키는 거부하며 자동 등록하지 않습니다. 서버 키 지문을 별도 신뢰 경로로 확인한 뒤 등록하세요.
- 업로드는 권한 `0600`의 임시 파일에 쓰고 SFTP fsync·close를 완료한 뒤 SSH 명령 `mv -fT --`로 교체합니다.
- 원격 서버는 SSH 명령 실행, GNU 호환 `mv`, `fsync@openssh.com`을 지원해야 합니다. 지원하지 않으면 오류이며 기존 파일에 직접 쓰는 대체 경로는 없습니다.
- 원격 삭제는 심볼릭 링크 자체를 지우며 링크가 가리키는 디렉토리를 재귀 탐색하지 않습니다.

백업·복원은 기존 파일을 교체하고, 삭제 반영을 켠 동기화는 원격 디렉토리를 재귀 삭제할 수 있습니다. 실제 데이터 대신 별도 시험 경로에서 먼저 확인하세요.