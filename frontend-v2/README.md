# Chronos Vault 송금 화면

Bitcoin Testnet4 지갑의 잔액, 최근 거래, 공동 서명 송금을 제공하는 로컬 앱입니다. 테스트 소유자는 지갑별로 얼굴을 한 번 등록합니다. 서버를 다시 시작한 뒤에도 같은 저장 폴더를 사용하면 바로 얼굴 인증을 진행할 수 있습니다. 이전 버전에서 메모리에 등록한 얼굴은 업데이트 후 한 번 다시 등록합니다.

서버는 기본적으로 실행 계정의 홈 디렉터리 아래 `.chronos-vault/face-enrollments/`에 128차원 얼굴 특징 벡터를 AES-256-GCM으로 암호화한 `<지갑 공동 공개키>.face` 파일과 암호화 키 `enrollment.key`를 보관합니다. 별도 영구 디스크를 사용하려면 서버 실행 전에 `CHRONOS_FACE_ENROLLMENT_DIR`을 해당 디스크의 전용 폴더 절대 경로로 설정하세요. 기존 등록을 옮길 때는 키와 `.face` 파일을 함께 옮겨야 합니다.

특정 지갑의 등록을 초기화하려면 서버를 종료하고 해당 지갑의 `.face` 파일만 삭제한 뒤 다시 등록하세요. 같은 폴더의 다른 지갑도 암호화 키를 사용합니다.

## 송금 방식

| 방식 | 기기에서 여는 파일 | 승인 |
|---|---|---|
| U + S 일반 송금 | U의 `secrets.cvparty`, `…-party-1.key`, `peer-2.json` | 소유자 얼굴 인증 후 일반 송금 티켓 |
| U + R 비상 송금 | U의 조각·키·`peer-3.json`, R의 조각·키·`peer-1.json` | 기기에서 두 조각으로 서명 |
| S + R 기기 분실 복구 | R의 `secrets.cvparty`, `…-party-3.key`, `peer-2.json` | 소유자 얼굴 인증 후 복구 티켓 |

**지갑 → 새 지갑 만들기**에서 임계 키 생성 절차를 실행합니다. 공개키와 입금 주소가 만들어지면 새 지갑이 열립니다. 로컬 앱은 사용자 기기로 옮길 U, 서명 서버용 S, 별도 복구 기기로 옮길 R을 역할별로 준비합니다. 기본 저장 위치는 `~/.chronos-vault/wallets`이며 `CHRONOS_WALLET_HOME`으로 바꿀 수 있습니다. 생성된 U와 R 폴더는 각각 해당 기기에 보관하세요. 한 컴퓨터에서 실행하는 개발 모드의 폴더 구분 자체는 기기 간 격리를 제공하지 않습니다.

**지갑 → 서명키 불러오기 → 키 불러오기**에서 현재 기기가 담당하는 역할의 폴더를 선택합니다. U+S 송금은 U 파일만 연결하고 S는 서버에서 참여합니다. 기존 지갑에서 여러 역할의 파일을 함께 선택하는 방식도 지원합니다.

기존 파일 연결도 계속 사용할 수 있습니다. Chrome은 지갑별 파일 접근 핸들을 저장합니다. 권한이 만료되면 같은 상위 폴더를 다시 선택하세요. 파일 핸들을 저장할 수 없는 환경에서는 현재 탭 동안 연결이 유지됩니다.

**송금**에서 U·R·S 중 두 참여자를 선택합니다. 선택한 조합의 파일 연결을 확인한 후 수령 주소와 송금액을 입력하고 **미서명 거래 만들기**를 누릅니다. 거래를 검토하고 S가 참여하면 얼굴 인증을 거칩니다. **공동 서명**을 누르면 연결한 파일을 자동으로 사용합니다. 서명 결과를 확인한 뒤 **Testnet4에 전송**을 눌러야 전송됩니다.

**지갑**에서 잔액을 확인하고 입금 주소를 복사할 수 있습니다. **입금 QR 보기**를 누르면 다른 기기에서 같은 주소를 스캔할 수 있습니다. **거래 내역**은 해당 주소의 최근 온체인·미확정 거래를 조회합니다. 금액은 각 거래에서 이 주소가 받은 금액에서 사용한 금액을 뺀 잔액 변동입니다. 자기 지갑으로 보낸 거래에는 수수료만큼의 감소가 표시됩니다.

macOS에서는 레포 루트에서 `bash scripts/start-mvp-macos.sh`로 실행합니다. U+R만 사용할 때는 `bash scripts/start-mvp-macos.sh --without-signer`로 웹앱만 시작할 수 있습니다. U+R 서명은 S 서버와 얼굴 인증 없이 동작하며, 거래 준비·전송·블록 조회에는 Testnet4 네트워크 연결이 필요합니다.

## Windows에서 실행

레포 루트에서 생체인증 의존성과 모델을 준비합니다.

```powershell
npm.cmd --prefix frontend-v2 ci
cd biometrics
npm.cmd ci
npm.cmd run fetch-models
cd ..
cd bitcoin
cargo build --release --locked --features threshold-runner --example threshold-runner --example testnet4
cd ..
```

[`bitcoin/SIGNING_SERVER.md`](../bitcoin/SIGNING_SERVER.md)의 안내에 따라 S 서명 서버를 시작합니다. 기본 주소는 `http://127.0.0.1:8787`입니다. 다른 주소를 쓰면 프론트 실행 전에 `CHRONOS_SIGNER_URL`을 설정합니다.

별도 PowerShell에서 서명 서버와 일치하는 테스트 지갑의 공동 공개키 파일과 인증용 Ed25519 개인키 경로를 설정합니다.

```powershell
$env:CHRONOS_TEST_WALLET_PUBLIC_KEY_PATH = '<테스트 지갑의 public-key.json 절대 경로>'
$env:CHRONOS_AUTH_PRIVATE_KEY_PATH = '<인증용 Ed25519 PEM 절대 경로>'
node .\biometrics\node_modules\vite\bin\vite.js --config .\frontend-v2\vite.config.mjs --configLoader native
```

[송금 화면](http://127.0.0.1:5181/#send)에서 원하는 방식을 선택합니다. U+R만 쓸 때는 웹 서버에 `CHRONOS_TEST_WALLET_PUBLIC_KEY_PATH`를 설정하고 Vite를 실행하면 됩니다.

지갑 파일, 개인키, AES 키, 모델 바이너리 및 테스트 거래 파일은 별도로 준비합니다.
