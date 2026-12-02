#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
if [[ ! -f frontend-v2/vite.config.mjs ]]; then
  echo '송금 웹앱을 먼저 받으세요: git pull --ff-only origin main' >&2
  exit 1
fi

wallet="$repo/bitcoin/party-demo"
export CHRONOS_PARTY_2_KEY_DIR="$repo/bitcoin/party-keys"
export CHRONOS_TEST_WALLET_PUBLIC_KEY_PATH="$wallet/public-key.json"
export CHRONOS_SIGNER_URL=http://127.0.0.1:8787
ports=(5181)
legacy_signer=false
case "${1:-}" in
  --without-signer) ;;
  '')
    if [[ -r "$wallet/public-key.json" && -r "$wallet/party-2/secrets.cvparty" ]]; then
      legacy_signer=true
      ports+=(8787)
    fi ;;
  *) echo '사용법: start-mvp-macos.sh [--without-signer]' >&2; exit 1 ;;
esac
for port in "${ports[@]}"; do
  if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null; then
    echo "포트 $port 에 이미 서버가 실행 중입니다. 기존 서버의 터미널을 확인하세요." >&2
    exit 1
  fi
done

if ! npm --prefix biometrics ls --depth=0 >/dev/null 2>&1; then
  npm --prefix biometrics ci
fi
if ! npm --prefix frontend-v2 ls --depth=0 >/dev/null 2>&1; then
  npm --prefix frontend-v2 ci
fi
start_web() {
  node biometrics/node_modules/vite/bin/vite.js --config frontend-v2/vite.config.mjs \
    --configLoader native --host 127.0.0.1 --port 5181 --strictPort
}
if [[ ${1:-} == --without-signer ]]; then
  (cd bitcoin && cargo build --release --locked --features threshold-runner --example threshold-runner --example testnet4)
  start_web
  exit 0
fi

npm --prefix biometrics run fetch-models
(cd bitcoin && cargo build --release --locked --features threshold-runner --example threshold-runner --example testnet4)

if [[ $legacy_signer == false ]]; then
  start_web
  exit 0
fi

# The auth service and signer share a fresh verifier identity for this run.
umask 077
auth_dir=$(mktemp -d "${TMPDIR:-/tmp}/chronos-mvp.XXXXXXXX")
export CHRONOS_AUTH_PRIVATE_KEY_PATH="$auth_dir/auth-verifier.pem"
signer_pid=''
cleanup() {
  if [[ -n "$signer_pid" ]]; then
    kill "$signer_pid" 2>/dev/null || true
    wait "$signer_pid" 2>/dev/null || true
  fi
  rm -f "$CHRONOS_AUTH_PRIVATE_KEY_PATH"
  rmdir "$auth_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
CHRONOS_AUTH_PUBLIC_KEY=$(node --input-type=module <<'JS'
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
writeFileSync(process.env.CHRONOS_AUTH_PRIVATE_KEY_PATH,
  privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600, flag: 'wx' });
console.log(Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('hex'));
JS
)
export CHRONOS_AUTH_PUBLIC_KEY
"$repo/bitcoin/target/release/examples/threshold-runner" serve "$wallet" --listen 127.0.0.1:8787 &
signer_pid=$!
for ((attempt=0; attempt<100; attempt++)); do
  kill -0 "$signer_pid" 2>/dev/null || { wait "$signer_pid"; exit 1; }
  if [[ $(curl -fsS --max-time 1 "$CHRONOS_SIGNER_URL/health" 2>/dev/null) == ok ]]; then
    echo '서명 서버 준비 완료. 아래 Vite 시작 메시지가 뜨면 http://127.0.0.1:5181/#send 를 여세요.'
    start_web
    exit 0
  fi
  sleep 0.2
done
echo '서명 서버가 준비되지 않았습니다. 위의 서버 출력을 확인하세요.' >&2
exit 1
