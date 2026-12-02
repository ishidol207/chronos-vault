import { discoverSigningLinks, folderFile, keyFile, peerFile } from './signing-folder.js';

// Persist only read handles. Browsers without file pickers keep selected Files in this tab.
const tabLinks = new Map();
const localParties = { 1: 'U', 3: 'R' };
let database;

function openDatabase() {
  if (!database) {
    database = new Promise((resolve, reject) => {
      const request = indexedDB.open('chronos-signing-file-links', 1);
      request.onupgradeneeded = () => request.result.createObjectStore('handles');
      request.onerror = () => reject(request.error);
      request.onsuccess = () => resolve(request.result);
    }).catch(error => { database = undefined; throw error; });
  }
  return database;
}

// Keep the original per-wallet keys so previously connected U and R handles still work.
function linkKey(publicKey, party, part) {
  return (party === 1 ? publicKey : publicKey + '/party-' + party) + '/' + part;
}

async function readLinks(publicKey, party) {
  const parts = ['directory', 'aesKey'];
  const keys = parts.map(part => linkKey(publicKey, party, part));
  const saved = await openDatabase().then(db => new Promise((resolve, reject) => {
    const tx = db.transaction('handles', 'readonly');
    const reads = keys.map(key => tx.objectStore('handles').get(key));
    tx.oncomplete = () => resolve(reads.map(read => read.result));
    tx.onabort = () => reject(tx.error);
  })).catch(() => []);
  return keys.map((key, i) => tabLinks.get(key) ?? saved[i]);
}

async function saveLinks(publicKey, links) {
  const entries = [];
  for (const [party, parts] of links) {
    for (const [part, value] of Object.entries(parts)) entries.push([linkKey(publicKey, party, part), value]);
  }
  const persistent = entries.every(([, value]) => value.kind) && await openDatabase().then(db =>
    new Promise((resolve, reject) => {
      const tx = db.transaction('handles', 'readwrite');
      try {
        for (const [key, value] of entries) tx.objectStore('handles').put(value, key);
      } catch (error) { tx.abort(); reject(error); }
      tx.oncomplete = () => resolve(true);
      tx.onabort = () => reject(tx.error);
    })).catch(() => false);
  for (const [key, value] of entries) {
    if (persistent) tabLinks.delete(key);
    else tabLinks.set(key, value);
  }
}

async function canRead(value) {
  if (!value) return false;
  if (!value.queryPermission) return true;
  return value.queryPermission({ mode: 'read' }).then(state => state === 'granted', () => false);
}

async function partyFiles(publicKey, party, peer) {
  const role = localParties[party];
  const [folder, key] = await readLinks(publicKey, party);
  if (!folder || !key) throw new Error(`${role} 서명 파일을 먼저 연결하세요.`);
  if (!(await canRead(folder)) || !(await canRead(key))) throw new Error(`${role} 파일을 읽으려면 상위 폴더를 다시 연결하세요.`);
  try {
    const [envelope, identity, aesKey] = await Promise.all([
      folderFile(folder, 'secrets.cvparty'), peerFile(folder, publicKey, party, peer), keyFile(key, publicKey, party)
    ]);
    return { envelope, identity, aesKey };
  } catch (error) {
    if (error.name === 'NotFoundError') throw new Error(`${role}의 secrets.cvparty, peer-${peer}.json과 복호화 키 연결을 확인하세요.`);
    throw error;
  }
}

export async function signingFiles(publicKey, ids) {
  const files = {};
  for (const party of ids.filter(id => id !== 2)) {
    files[party] = await partyFiles(publicKey, party, ids.find(id => id !== party));
  }
  return files;
}

export function renderFileSettings(container, publicKey) {
  const panel = document.getElementById('folder-links').content.cloneNode(true);
  const button = panel.querySelector('button');
  const input = panel.querySelector('input');
  const summary = panel.querySelector('[data-summary]');
  const status = panel.querySelector('[role="status"]');
  let usePicker = typeof window.showDirectoryPicker === 'function';
  container.replaceChildren(panel);

  async function refresh() {
    const states = await Promise.all([1, 3].map(async party => {
      const [folder, key] = await readLinks(publicKey, party);
      if (!folder || !key) return '';
      return localParties[party] + ((await canRead(folder)) && (await canRead(key)) ? ' 연결됨' : ' 권한 필요');
    }));
    summary.textContent = states.filter(Boolean).join(' · ');
  }

  async function connect(root) {
    status.textContent = '현재 지갑의 서명 파일을 찾고 있습니다.';
    const { links, issues } = await discoverSigningLinks(root, publicKey);
    if (links.size) await saveLinks(publicKey, links);
    await refresh();
    status.textContent = issues.join(' ');
  }

  async function select(action) {
    button.disabled = true;
    try { await action(); }
    catch (error) {
      if (error.name !== 'AbortError') status.textContent = '연결을 확인하세요. ' + error.message;
    } finally { button.disabled = false; }
  }
  input.onchange = () => {
    const files = input.files;
    if (!files.length) return;
    void select(async () => {
      try { await connect(files); } finally { input.value = ''; }
    });
  };
  button.onclick = () => {
    if (!usePicker) return input.click();
    void select(async () => {
      let root;
      try { root = await window.showDirectoryPicker({ id: 'chronos-wallet-folder', mode: 'read' }); }
      catch (error) {
        if (error.name !== 'SecurityError') throw error;
        usePicker = false;
        input.click();
        return;
      }
      await connect(root);
    });
  };
  void select(refresh);
}
