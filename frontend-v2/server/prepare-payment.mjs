import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { pairs } from '../signing-pairs.mjs';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { fetchSigningContext } from '../../biometrics/server/signing-session.mjs';

const run = promisify(execFile);
const binary = fileURLToPath(new URL(
  '../../bitcoin/target/release/examples/testnet4' + (process.platform === 'win32' ? '.exe' : ''), import.meta.url
));

function fail(response, status, message) {
  response.statusCode = status;
  response.end(JSON.stringify({ error: message }));
}

export async function preparePayment(request, response, next, walletFile = process.env.CHRONOS_TEST_WALLET_PUBLIC_KEY_PATH) {
  const path = request.url?.split('?')[0];
  const walletAddressOnly = path === '/api/testnet4/wallet-address';
  if (!walletAddressOnly && path !== '/api/testnet4/prepare') return next();
  response.setHeader('Content-Type', 'application/json; charset=utf-8');
  response.setHeader('Cache-Control', 'no-store');
  if (request.method !== 'GET') {
    response.setHeader('Allow', 'GET');
    return fail(response, 405, 'GET 요청이 필요합니다.');
  }
  const params = new URL(request.url, 'http://localhost').searchParams;
  const pair = params.get('pair') ?? 'us';
  if (!Object.hasOwn(pairs, pair)) return fail(response, 400, '지원하지 않는 서명 조합입니다.');
  const amount = params.get('amountSat');
  if (!walletAddressOnly && (!amount || !/^[1-9]\d{0,15}$/.test(amount) || Number(amount) > 2100000000000000)) {
    return fail(response, 400, '송금액을 양의 정수 sat 단위로 입력하세요.');
  }
  let recipient = params.get('recipient')?.trim();
  const invalidAddress = '유효한 Bitcoin Testnet4 수령 주소를 입력하세요.';
  if (!walletAddressOnly && (!recipient || !/^[A-Za-z0-9]{1,90}$/.test(recipient))) return fail(response, 400, invalidAddress);

  let publicKey;
  try {
    if (walletFile || pair === 'ur') {
      const raw = (await readFile(walletFile || new URL('../../bitcoin/party-local-test/public-key.json', import.meta.url), 'utf8')).trim();
      publicKey = raw.startsWith('"') ? JSON.parse(raw) : raw;
    } else {
      const signer = process.env.CHRONOS_SIGNER_URL || 'http://127.0.0.1:8787';
      ({ publicKey } = await fetchSigningContext(signer, (url, options) =>
        fetch(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(3000) })));
    }
    if (!/^(02|03)[a-f0-9]{64}$/i.test(publicKey)) throw new Error('Invalid wallet');
  } catch (error) {
    if (walletAddressOnly && error.code === 'ENOENT') {
      response.statusCode = 404;
      return response.end(JSON.stringify({ code: 'WALLET_NOT_CREATED', error: '먼저 지갑을 만들어 주세요.' }));
    }
    return fail(response, 503, '테스트 지갑의 공동 공개키를 읽을 수 없습니다. 지갑 연결 설정을 확인하세요.');
  }

  try {
    if (walletAddressOnly) {
      const { stdout } = await run(binary, ['address', publicKey], { timeout: 3000 });
      recipient = stdout.trim();
      return response.end(JSON.stringify({ address: recipient, publicKey: publicKey.toLowerCase() }));
    }
    const { stdout } = await run(binary, [
      'prepare', '--public-key', publicKey, '--party-a', String(pairs[pair].ids[0]), '--party-b', String(pairs[pair].ids[1]),
      '--recipient', recipient, '--amount-sat', amount
    ], { timeout: 60000, maxBuffer: 8 * 1024 * 1024 });
    response.end(stdout);
  } catch (error) {
    if (error.code === 'ENOENT') return fail(response, 503, 'testnet4 실행 파일이 필요합니다. 실행 안내에 따라 빌드하세요.');
    const detail = error.stderr || '';
    if (detail.includes('invalid Testnet4 recipient address')) return fail(response, 400, invalidAddress);
    const minimum = detail.match(/below the minimum of (\d+) sat/);
    if (minimum) return fail(response, 422, `최소 송금액은 ${minimum[1]} sat입니다.`);
    const available = detail.match(/available (\d+) sat cannot cover/);
    if (available) return fail(response, 422, `현재 ${available[1]} sat로는 송금액과 수수료를 충당할 수 없습니다.`);
    if (detail.includes('no UTXOs')) return fail(response, 422, '현재 이 지갑에서 사용할 수 있는 Testnet4 입력이 없습니다.');
    return fail(response, 502, 'Testnet4 잔액·수수료 또는 원거래를 조회할 수 없습니다. 잠시 후 다시 시도하세요.');
  }
}
