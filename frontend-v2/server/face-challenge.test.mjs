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
  function server(instance) {
    return createFaceChallengeMiddleware({
      walletKeyFile, privateKeyPath, enrollmentDir,
      async fetchImpl(url) {
        if (url.endsWith('/context')) return Response.json({ instance_id: instance, public_key: vaultId });
        assert.ok(url.endsWith('/sessions'));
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
  async function verify(embedding) {
    const challenge = await post(restarted, 'challenge', packageJson);
    assert.equal(challenge.status, 200);
    return post(restarted, 'verify', packageJson, {
      ...registration, embedding, purpose: 'normal_sign', publicKey: vaultId,
      signingPackageHash: challenge.body.packageSha256, challengeNonce: challenge.body.challengeNonce
    });
  }
  assert.equal((await verify(other)).status, 403);
  const verified = await verify(owner);
  assert.equal(verified.status, 200);
  assert.equal(verified.body.ticket, 'test-ticket');

  const recordPath = join(enrollmentDir, vaultId + '.face');
  const record = await readFile(recordPath);
  assert.ok(!record.includes(Buffer.from(JSON.stringify(owner))));
  record[record.length - 1] ^= 1;
  await writeFile(recordPath, record);
  assert.equal((await verify(owner)).status, 503);
  assert.equal((await post(restarted, 'enroll', packageJson, registration)).status, 409);
});
