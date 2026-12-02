import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { createFaceChallengeMiddleware } from './face-challenge.mjs';

async function post(server, action, packageJson, payload) {
  const request = Readable.from([Buffer.from(JSON.stringify({ packageJson, payload }))]);
  request.url = '/api/vault/face/' + action;
  request.method = 'POST';
  request.headers = { origin: 'http://127.0.0.1:5181', 'content-type': 'application/json' };
  const response = {
    writeHead(status) { this.status = status; },
    end(data) { this.body = JSON.parse(data); }
  };
  await server(request, response, () => assert.fail('Face route not handled'));
  return response;
}

test('wallet enrollment survives an auth server restart and rejects replacement', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'chronos-face-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const enrollmentDir = join(directory, 'enrollments');
  const walletKeyFile = join(directory, 'public-key.json');
  const privateKeyPath = join(directory, 'auth.pem');
  const vaultId = '02' + '11'.repeat(32);
  await writeFile(walletKeyFile, JSON.stringify(vaultId));
  const packageJson = JSON.stringify({ public_key: vaultId, signers: [1, 2] });
  const owner = Array(128).fill(0);
  const other = Array(128).fill(0);
  owner[0] = 1;
  other[1] = 1;
  const registration = { vaultId, role: 'owner', embedding: owner };
  const approvals = [];
  function server(instance) {
    return createFaceChallengeMiddleware({
      walletKeyFile, privateKeyPath, enrollmentDir,
      async fetchImpl(url, options) {
        if (url.endsWith('/context')) return Response.json({ instance_id: instance, public_key: vaultId });
        assert.ok(url.endsWith('/sessions'));
        approvals.push(JSON.parse(JSON.parse(options.body).authorization));
        return Response.json({ ticket: 'test-ticket', expires_in_seconds: 60 });
      }
    });
  }
  const first = server('before');
  const writes = await Promise.all([
    post(first, 'enroll', packageJson, registration),
    post(server('concurrent'), 'enroll', packageJson, registration)
  ]);
  assert.deepEqual(writes.map(result => result.status).sort(), [200, 409]);

  const restarted = server('after');
  const { privateKey } = generateKeyPairSync('ed25519');
  await writeFile(privateKeyPath, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  const duplicate = await post(restarted, 'enroll', packageJson, { ...registration, embedding: other });
  assert.equal(duplicate.status, 409);
  async function verify(embedding, raw = packageJson, purpose = 'normal_sign') {
    const challenge = await post(restarted, 'challenge', raw);
    assert.equal(challenge.status, 200);
    return post(restarted, 'verify', raw, {
      ...registration, embedding, purpose, publicKey: vaultId,
      signingPackageHash: challenge.body.packageSha256, challengeNonce: challenge.body.challengeNonce
    });
  }
  assert.equal((await verify(other)).status, 403);
  const verified = await verify(owner);
  assert.equal(verified.status, 200);
  assert.equal(verified.body.ticket, 'test-ticket');

  const recovery = JSON.stringify({ public_key: vaultId, signers: [3, 2] });
  assert.equal((await verify(owner, recovery, 'normal_sign')).status, 400);
  assert.equal((await verify(other, recovery, 'recovery')).status, 403);
  assert.equal((await verify(owner, recovery, 'recovery')).body.ticket, 'test-ticket');
  assert.deepEqual(approvals.map(a => [a.purpose, a.role]), [['normal_sign', 'owner'], ['recovery', 'owner']]);
  for (const signers of [[1, 3], [2, 2], [1, 2, 3]]) {
    const raw = JSON.stringify({ public_key: vaultId, signers });
    assert.equal((await post(restarted, 'challenge', raw)).status, 400);
  }

  const recordPath = join(enrollmentDir, vaultId + '.face');
  const record = await readFile(recordPath);
  assert.ok(!record.includes(Buffer.from(JSON.stringify(owner))));
  record[record.length - 1] ^= 1;
  await writeFile(recordPath, record);
  assert.equal((await verify(owner)).status, 503);
  assert.equal((await post(restarted, 'enroll', packageJson, registration)).status, 409);
});
