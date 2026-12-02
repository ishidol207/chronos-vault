import assert from 'node:assert/strict';
import test from 'node:test';
import { discoverSigningLinks } from './signing-folder.js';

const publicKey = '02' + '11'.repeat(32);
const otherKey = '03' + '22'.repeat(32);

function file(path, contents) {
  const result = new File([contents], path.split('/').at(-1));
  Object.defineProperty(result, 'webkitRelativePath', { value: path });
  return result;
}

function share(parent, party, key = publicKey) {
  const prefix = `${parent}/party-${party}/`;
  return [
    file(prefix + 'secrets.cvparty', 'envelope'),
    file(prefix + 'peer-2.json', JSON.stringify({ public_key: key, party_id: party, peer_id: 2 }))
  ];
}

function aes(party, parent = 'bitcoin/party-keys', size = 32) {
  return file(`${parent}/${publicKey}-party-${party}.key`, new Uint8Array(size));
}

test('matches nested U and R shares with sibling keys for the active wallet', async () => {
  const user = share('bitcoin/demo', 1);
  const recovery = share('bitcoin/demo', 3);
  const userKey = aes(1);
  const recoveryKey = aes(3);
  const { links, issues } = await discoverSigningLinks([
    ...share('bitcoin/unrelated', 1, otherKey), ...share('bitcoin/target/copy', 3),
    ...user, ...recovery, userKey, recoveryKey, aes(2)
  ], publicKey);
  assert.deepEqual(issues, []);
  assert.deepEqual([...links.keys()], [1, 3]);
  assert.equal(links.get(1).directory.get('secrets.cvparty'), user[0]);
  assert.equal(links.get(3).directory.get('peer-2.json'), recovery[1]);
  assert.equal(links.get(1).aesKey, userKey);
  assert.equal(links.get(3).aesKey, recoveryKey);
});

test('a missing or invalid key leaves the other role usable', async () => {
  const { links, issues } = await discoverSigningLinks([
    ...share('root', 1), ...share('root', 3), aes(1), aes(3, 'root/keys', 16)
  ], publicKey);
  assert.deepEqual([...links.keys()], [1]);
  assert.match(issues.join(' '), /party-3\.key/);
});

test('rejects ambiguous copies and shares belonging to another wallet', async () => {
  const { links, issues } = await discoverSigningLinks([
    ...share('root/current', 1), ...share('root/backup', 1),
    ...share('root/current', 3, otherKey), aes(1), aes(3)
  ], publicKey);
  assert.equal(links.size, 0);
  assert.match(issues[0], /사본/);
  assert.match(issues[1], /party-3/);
});
