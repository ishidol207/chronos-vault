// Enumerate names locally. Only matching U/R key files and party folders become links.
const parties = [1, 3];
const skipped = new Set(['party-2', 'node_modules', 'target', 'dist', 'build', 'sessions', 'batches', 'spent-nonces']);

function skipDirectory(name) {
  return name.startsWith('.') || skipped.has(name);
}

export async function folderFile(folder, name) {
  if (folder.kind === 'directory') return (await folder.getFileHandle(name)).getFile();
  const file = folder.get(name);
  if (!file) throw new DOMException(name, 'NotFoundError');
  return file;
}

async function readPeer(folder, peer) {
  const file = await folderFile(folder, `peer-${peer}.json`);
  return { file, meta: JSON.parse(await file.text()) };
}

function matches(meta, publicKey, party, peer) {
  return meta?.public_key === publicKey && meta.party_id === party && meta.peer_id === peer;
}

export async function peerFile(folder, publicKey, party, peer) {
  const { file, meta } = await readPeer(folder, peer);
  if (!matches(meta, publicKey, party, peer)) throw new Error(`현재 지갑의 party-${party} 폴더를 확인하세요.`);
  return file;
}

export async function keyFile(value, publicKey, party) {
  const file = value.kind === 'file' ? await value.getFile() : value;
  if (file.name !== `${publicKey}-party-${party}.key` || file.size !== 32) {
    throw new Error(`현재 지갑의 …-party-${party}.key 파일을 확인하세요.`);
  }
  return file;
}

async function matchesFolder(folder, publicKey, party) {
  try {
    await folderFile(folder, 'secrets.cvparty');
    let matched = false;
    for (const peer of [2, party === 1 ? 3 : 1]) {
      try {
        const { meta } = await readPeer(folder, peer);
        if (!matches(meta, publicKey, party, peer)) return false;
        matched = true;
      } catch (error) {
        if (error.name !== 'NotFoundError') throw error;
      }
    }
    return matched;
  } catch (error) {
    if (error.name === 'NotFoundError' || error instanceof SyntaxError) return false;
    throw error;
  }
}

export async function discoverSigningLinks(root, publicKey) {
  const folders = { 1: new Map(), 3: new Map() };
  const keys = { 1: [], 3: [] };
  const keyNames = new Map(parties.map(id => [`${publicKey}-party-${id}.key`, id]));

  function indexFile(path, name, file, directory) {
    const keyParty = keyNames.get(name);
    if (keyParty) keys[keyParty].push(file);
    const parent = path.at(-1);
    if (parent !== 'party-1' && parent !== 'party-3') return;
    if (name !== 'secrets.cvparty' && !['peer-1.json', 'peer-2.json', 'peer-3.json'].includes(name)) return;
    const candidates = folders[Number(parent.slice(-1))];
    const location = path.join('/');
    if (!candidates.has(location)) candidates.set(location, directory ?? new Map());
    if (!directory) candidates.get(location).set(name, file);
  }

  async function walk(directory, path) {
    for await (const entry of directory.values()) {
      if (entry.kind === 'file') indexFile(path, entry.name, entry, directory);
      else if (!skipDirectory(entry.name)) await walk(entry, [...path, entry.name]);
    }
  }

  if (root.kind === 'directory') {
    await walk(root, [root.name]);
  } else {
    // webkitdirectory supplies paths relative to the selected root, including its name.
    for (const file of root) {
      const path = file.webkitRelativePath.split('/');
      const name = path.pop();
      if (!path.slice(1).some(skipDirectory)) indexFile(path, name, file);
    }
  }

  const links = new Map();
  const issues = [];
  for (const party of parties) {
    const role = party === 1 ? 'U' : 'R';
    const validFolders = [];
    for (const folder of folders[party].values()) {
      if (await matchesFolder(folder, publicKey, party)) validFolders.push(folder);
    }
    const validKeys = [];
    for (const key of keys[party]) {
      const file = key.kind === 'file' ? await key.getFile() : key;
      if (file.size === 32) validKeys.push(key);
    }
    if (validFolders.length > 1 || validKeys.length > 1) {
      issues.push(`${role} 파일 사본이 여러 개입니다. 사용할 사본만 있는 상위 폴더를 선택하세요.`);
    } else if (validFolders.length && validKeys.length) {
      links.set(party, { directory: validFolders[0], aesKey: validKeys[0] });
    } else if (folders[party].size || keys[party].length) {
      const missing = [];
      if (!validFolders.length) missing.push(`party-${party} 서명 파일`);
      if (!validKeys.length) missing.push(`…-party-${party}.key 복호화 키`);
      issues.push(`${role} · 선택한 폴더에서 현재 지갑의 ${missing.join(' 및 ')}를 찾지 못했습니다.`);
    }
  }
  if (!links.size && !issues.length) issues.push('이 지갑의 U 또는 R 서명 파일을 찾을 수 없습니다.');
  return { links, issues };
}
