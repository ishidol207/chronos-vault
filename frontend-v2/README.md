# Chronos Vault 일반 송금 화면

Bitcoin Testnet4 일반 송금(U+S)용 로컬 연동 앱입니다. 테스트 소유자는 지갑별로 얼굴을 한 번 등록합니다. 서버를 다시 시작한 뒤에도 같은 저장 폴더를 사용하면 바로 얼굴 인증을 진행할 수 있습니다. 이전 버전에서 메모리에 등록한 얼굴은 업데이트 후 한 번 다시 등록합니다.

서버는 기본적으로 실행 계정의 홈 디렉터리 아래 `.chronos-vault/face-enrollments/`에 128차원 얼굴 특징 벡터를 AES-256-GCM으로 암호화한 `<지갑 공동 공개키>.face` 파일과 암호화 키 `enrollment.key`를 보관합니다. 별도 영구 디스크를 사용하려면 서버 실행 전에 `CHRONOS_FACE_ENROLLMENT_DIR`을 해당 디스크의 전용 폴더 절대 경로로 설정하세요. 기존 등록을 옮길 때는 키와 `.face` 파일을 함께 옮겨야 합니다.

특정 지갑의 등록을 초기화하려면 서버를 종료하고 해당 지갑의 `.face` 파일만 삭제한 뒤 다시 등록하세요. 같은 폴더의 다른 지갑도 암호화 키를 사용합니다.

## 반복 시연

**수령 주소 (선택)** 칸에는 현재 테스트 지갑 주소가 흐리게 표시됩니다. 비워 두면 그 주소로 보내고, 다른 Testnet4 주소를 입력하면 입력한 주소로 보냅니다. **송금액 (sat)**을 확인하고 **미서명 거래 만들기**를 누르면 웹 서버가 최신 미사용 출력과 권장 수수료로 거래를 준비합니다. 검토 화면에서 **수령 주소·송금액 변경**으로 다시 준비하거나, 내용이 맞으면 **얼굴 인증 시작**을 누르세요. **payment.json 저장**으로 미서명 파일을 받을 수 있습니다.

Chrome에서 처음 공동 서명할 때 **서명 파일 연결 설정**에서 `bitcoin/party-demo/party-1/` 폴더와 `bitcoin/party-keys/`의 `<공동공개키>-party-1.key` 파일을 선택합니다. 다음 거래부터 같은 브라우저와 주소에서 **U 서명 파일 불러오기**를 누르면 세 칸이 채워집니다. 브라우저에는 지갑별 파일 접근 핸들을 보관합니다. 각 거래의 얼굴 인증과 서명 버튼은 기존 절차대로 진행합니다.

## Windows에서 실행

레포 루트에서 생체인증 의존성과 모델을 준비합니다.

```powershell
cd biometrics
npm.cmd ci
npm.cmd run fetch-models
cd ..
cd bitcoin
cargo build --release --locked --example testnet4
cd ..
```

[`bitcoin/SIGNING_SERVER.md`](../bitcoin/SIGNING_SERVER.md)의 안내에 따라 S 서명 서버를 시작합니다. 기본 주소는 `http://127.0.0.1:8787`입니다. 다른 주소를 쓰면 프론트 실행 전에 `CHRONOS_SIGNER_URL`을 설정합니다.

별도 PowerShell에서 서명 서버와 일치하는 테스트 지갑의 공동 공개키 파일과 인증용 Ed25519 개인키 경로를 설정합니다.

```powershell
$env:CHRONOS_TEST_WALLET_PUBLIC_KEY_PATH = '<테스트 지갑의 public-key.json 절대 경로>'
$env:CHRONOS_AUTH_PRIVATE_KEY_PATH = '<인증용 Ed25519 PEM 절대 경로>'
node .\biometrics\node_modules\vite\bin\vite.js --config .\frontend-v2\vite.config.mjs --configLoader native
```

1. `http://127.0.0.1:5181/#send`에서 송금액을 확인하고 **미서명 거래 만들기**를 누릅니다. 기본 송금액은 1,000 sat입니다.
2. 처음 사용하는 지갑은 테스트 소유자 얼굴을 등록합니다. 이후에는 **얼굴 인증 시작**을 선택합니다.
3. U의 `secrets.cvparty`, `*-party-1.key`, `peer-2.json`을 선택해 공동 서명합니다.
4. 수신 주소와 금액을 확인한 뒤 Testnet4에 전송하고 거래번호와 확인 상태를 조회합니다.

지갑 파일, 개인키, AES 키, 모델 바이너리 및 테스트 거래 파일은 별도로 준비합니다.
