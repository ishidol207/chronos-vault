import { execFile, spawn } from 'node:child_process';
import { request as httpRequest } from 'node:http';
import { createPublicKey, generateKeyPairSync } from 'node:crypto';
import { access, mkdir, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { createFaceChallengeMiddleware } from './face-challenge.mjs';
import { preparePayment } from './prepare-payment.mjs';

const run = promisify(execFile);
const bin = fileURLToPath(new URL('../../bitcoin/target/release/examples/', import.meta.url));
const exe = name => join(bin, name + (process.platform === 'win32' ? '.exe' : ''));
const validId = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const roles = ['U', 'S', 'R'];
function reply(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(data));
}
async function walletInfo(base, id) {
  const root = join(base, id);
  const meta = JSON.parse(await readFile(join(root, 'wallet.json'), 'utf8'));
  return { ...meta, id };
}
async function generate(base, id) {
  try { return await walletInfo(base, id); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  await mkdir(base, { recursive: true, mode: 0o700 });
  const staging = await mkdtemp(join(base, '.creating-'));
  try {
    const env = { ...process.env };
    for (const [idx, role] of roles.entries()) {
      await mkdir(join(staging, role), { mode: 0o700 });
      delete env['CHRONOS_PARTY_' + (idx + 1) + '_STORE_DIR'];
      env['CHRONOS_PARTY_' + (idx + 1) + '_KEY_DIR'] = join(staging, role, 'keys');
    }
    const serviceWallet = join(staging, 'S', 'wallet');
    const generated = await run(exe('threshold-runner'), ['keygen', serviceWallet], { env, timeout: 120000 });
    const publicKey = generated.stdout.trim();
    if (!/^(02|03)[a-f0-9]{64}$/.test(publicKey)) throw new Error('공동 공개키 생성 실패');
    for (const [role, folder] of [['U','party-1'], ['R','party-3']]) {
      await rename(join(serviceWallet, folder), join(staging, role, folder));
    }
    const { stdout } = await run(exe('testnet4'), ['address', publicKey], { timeout: 4000 });
    const { privateKey } = generateKeyPairSync('ed25519');
    await writeFile(join(staging, 'S', 'verifier.pem'), privateKey.export({ format:'pem', type:'pkcs8' }), { mode:0o600 });
    await writeFile(join(staging, 'wallet.json'), JSON.stringify({ address: stdout.trim(), publicKey }), { mode:0o600 });
    try { await rename(staging, join(base, id)); }
    catch (e) { if (!['EEXIST','ENOTEMPTY'].includes(e.code)) throw e; }
    return await walletInfo(base, id);
  } finally { await rm(staging, { recursive: true, force: true }); }
}

async function launchSigner(root, origin, children) {
  const signerDir = join(root, 'S');
  const wallet = join(signerDir, 'wallet');
  const privateKeyPath = join(signerDir, 'verifier.pem');
  const publicKey = createPublicKey(await readFile(privateKeyPath)).export({ format:'jwk' });
  const env = { ...process.env, CHRONOS_AUTH_PUBLIC_KEY:Buffer.from(publicKey.x,'base64url').toString('hex'),
    CHRONOS_PARTY_2_KEY_DIR:join(signerDir, 'keys') };
  delete env.CHRONOS_PARTY_2_STORE_DIR;
  const child = spawn(exe('threshold-runner'), ['serve', wallet, '--listen','127.0.0.1:0'], { env, stdio:['ignore','ignore','pipe'] });
  children.add(child);
  child.once('close', () => children.delete(child));
  const signerUrl = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { child.kill(); reject(new Error('서명 서버 준비 시간 초과')); }, 10000);
    const finish = fn => value => { clearTimeout(timer); fn(value); };
    child.once('error', finish(reject));
    child.once('exit', finish(() => reject(new Error('서명 서버 종료'))));
    let log = '';
    child.stderr.on('data', buf => {
      log = (log + buf).slice(-512);
      const match = log.match(/listening on (127\.0\.0\.1:\d+)\s/);
      if (match) finish(resolve)('http://' + match[1]);
    });
  });
  return { child, signerUrl, face:createFaceChallengeMiddleware({
    signerUrl, walletKeyFile: join(wallet,'public-key.json'), privateKeyPath,
    enrollmentDir:join(signerDir, 'face'), allowedOrigins:[origin]
  }) };
}

export function localWallets(server) {
  const base = process.env.CHRONOS_WALLET_HOME || join(homedir(), '.chronos-vault', 'wallets');
  const pending = new Map(), services = new Map(), children = new Set();
  server.httpServer?.once('close', () => { for (const child of children) child.kill(); });
  return async (req, res, next) => {
    const path = req.url?.split('?')[0] || '';
    const management = ['/api/local-wallet/create', '/api/local-wallet/select'].includes(path);
    const face = path.startsWith('/api/vault/face/');
    const steps = path === '/v1/signing/steps';
    const payment = ['/api/testnet4/wallet-address', '/api/testnet4/prepare'].includes(path);
    if (!management && !face && !steps && !payment) return next();
    const host = req.headers.host || '';
    const origin = 'http://' + host;
    const cookie = 'chronosWallet' + (host.split(':')[1] || '80');
    const id = (req.headers.cookie || '').split(';').map(t => t.trim()).find(t => t.startsWith(cookie+'='))?.slice(cookie.length+1);
    if (!management && !id) return next();
    if (!/^(?:localhost|127\.0\.0\.1)(?::\d+)?$/.test(host) ||
        (req.method !== 'GET' && req.headers.origin !== origin)) return reply(res, 403, { error:'이 기기의 지갑 화면에서 요청하세요.' });
    try {
      if (management) {
        if (req.method !== 'POST' || req.headers['content-type'] !== 'application/json') return reply(res,400,{error:'JSON POST 요청이 필요합니다.'});
        let raw = '';
        for await (const chunk of req) { raw += chunk; if (raw.length > 256) return reply(res,413,{error:'요청이 너무 큽니다.'}); }
        let selected;
        try { selected = JSON.parse(raw).id; } catch { return reply(res,400,{error:'잘못된 지갑 선택입니다.'}); }
        const creating = path.endsWith('/create');
        if (!(selected === '' && !creating) && !validId.test(selected)) return reply(res,400,{error:'잘못된 지갑 선택입니다.'});
        let meta = {};
        if (selected && creating) {
          if (!pending.has(selected)) pending.set(selected, generate(base, selected).finally(() => pending.delete(selected)));
          meta = await pending.get(selected);
        } else if (selected) meta = await walletInfo(base, selected);
        res.setHeader('Set-Cookie', cookie+'='+selected+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+(selected ? 31536000 : 0));
        return reply(res,200,meta);
      }
      if (!validId.test(id)) return reply(res,400,{error:'잘못된 지갑 선택입니다.'});
      const root = join(base,id);
      const walletKeyFile = join(root,'S','wallet','public-key.json');
      await access(walletKeyFile);
      if (payment) return await preparePayment(req,res,next,walletKeyFile);
      const serviceKey = id + '/' + origin;
      if (!services.has(serviceKey)) {
        const ready = launchSigner(root,origin,children).then(s => {
          s.child.once('close', () => services.delete(serviceKey));
          return s;
        }).catch(e => { services.delete(serviceKey); throw e; });
        services.set(serviceKey,ready);
      }
      const service = await services.get(serviceKey);
      if (face) return await service.face(req,res,next);
      if (req.method !== 'POST') return reply(res,405,{error:'POST가 필요합니다.'});
      const upstream = httpRequest(service.signerUrl+path,{method:'POST',headers:{'Content-Type':'application/json', ...(req.headers.authorization ? { Authorization: req.headers.authorization } : {})}}, r => {
        res.writeHead(r.statusCode,{'Content-Type':'application/json','Cache-Control':'no-store'}); r.pipe(res);
      });
      upstream.on('error', () => { if (!res.headersSent) reply(res,502,{error:'서명 서버에 연결할 수 없습니다.'}); else res.destroy(); });
      req.pipe(upstream);
    } catch (e) {
      reply(res,503,{error:e.code === 'ENOENT' ? '지갑 파일 또는 실행 파일을 찾을 수 없습니다. 지갑 실행 안내를 확인하세요.' : '지갑 작업을 완료하지 못했습니다. 다시 시도하세요.'});
    }
  };
}
