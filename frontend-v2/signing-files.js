// Only File System Access handles are persisted. Key bytes are opened on the user's device.
const storeName = 'handles';
let database;

function openDatabase() {
  if (!database) {
    database = new Promise((resolve, reject) => {
      const request = indexedDB.open('chronos-signing-file-links', 1);
      request.onupgradeneeded = () => request.result.createObjectStore(storeName);
      request.onerror = () => reject(request.error);
      request.onsuccess = () => resolve(request.result);
    });
  }
  return database;
}

async function storedHandle(key, value) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, value ? 'readwrite' : 'readonly');
    const store = tx.objectStore(storeName);
    const request = value ? store.put(value, key) : store.get(key);
    tx.oncomplete = () => resolve(request.result);
    tx.onabort = () => reject(tx.error ?? new Error('파일 연결을 저장할 수 없습니다.'));
  });
}

async function ownerFiles(directory, publicKey) {
  const identityHandle = await directory.getFileHandle('peer-2.json');
  const identity = await identityHandle.getFile();
  const peer = JSON.parse(await identity.text());
  if (peer.party_id !== 1 || peer.peer_id !== 2 || peer.public_key !== publicKey) {
    throw new Error('현재 거래 지갑의 party-1 폴더를 선택하세요.');
  }
  const envelopeHandle = await directory.getFileHandle('secrets.cvparty');
  return { envelope: await envelopeHandle.getFile(), identity };
}

function actionButton(label) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'secondary';
  button.textContent = label;
  return button;
}

export async function addSigningFileLoader(form, inputs, publicKey) {
  const box = document.createElement('fieldset');
  box.className = 'file-links';
  const load = actionButton('U 서명 파일 불러오기');
  const settings = document.createElement('details');
  const summary = document.createElement('summary');
  summary.textContent = '서명 파일 연결 설정';
  const directoryButton = actionButton('party-1 폴더 선택');
  const keyButton = actionButton('U의 .key 파일 선택');
  const message = document.createElement('p');
  message.setAttribute('role', 'status');
  settings.append(summary, directoryButton, keyButton);
  box.append(load, settings, message);
  form.prepend(box);
  load.disabled = true;
  box.disabled = true;

  let [directory, aesKey] = await Promise.all(['directory', 'aesKey'].map(part =>
    storedHandle(publicKey + '/' + part).catch(() => undefined)));
  if (!form.isConnected || form.querySelector('button[type="submit"]').disabled) return;
  box.disabled = false;

  function refresh() {
    load.disabled = !directory || !aesKey;
    directoryButton.textContent = directory ? 'party-1 폴더 변경' : 'party-1 폴더 선택';
    keyButton.textContent = aesKey ? 'U의 .key 파일 변경' : 'U의 .key 파일 선택';
    settings.open = load.disabled;
  }
  refresh();
  if (load.disabled) message.textContent = '처음 한 번, party-1 폴더와 party-keys 안의 U 키를 연결하세요.';

  async function fillInputs() {
    const files = await ownerFiles(directory, publicKey);
    files.aesKey = await aesKey.getFile();
    if (files.aesKey.size !== 32) throw new Error('U의 32바이트 AES 키 파일을 선택하세요.');
    if (!form.isConnected) return;
    for (const input of inputs) {
      const transfer = new DataTransfer();
      transfer.items.add(files[input.name]);
      input.files = transfer.files;
    }
    message.textContent = 'U 서명 파일 3개를 불러왔습니다. 공동 서명을 진행하세요.';
  }

  async function connect(part) {
    let handle;
    if (part === 'directory') {
      handle = await window.showDirectoryPicker({ id: 'chronos-owner', mode: 'read' });
      await ownerFiles(handle, publicKey);
      directory = handle;
    } else {
      [handle] = await window.showOpenFilePicker({
        id: 'chronos-owner-key',
        types: [{ description: 'U 서명 파일 복호화 키', accept: { 'application/octet-stream': ['.key'] } }]
      });
      if (handle.name !== publicKey + '-party-1.key' || (await handle.getFile()).size !== 32) {
        throw new Error('party-keys에서 현재 지갑의 …-party-1.key 파일을 선택하세요.');
      }
      aesKey = handle;
    }
    for (const input of inputs) input.value = '';
    const saved = await storedHandle(publicKey + '/' + part, handle).then(() => true, () => false);
    refresh();
    if (directory && aesKey) await fillInputs();
    else message.textContent = directory ? '이제 U의 .key 파일을 선택하세요.' : '이제 party-1 폴더를 선택하세요.';
    if (!saved) message.textContent += ' 브라우저에 연결을 저장할 수 없어 다음 거래에서 다시 선택해야 합니다.';
  }

  function onClick(button, action) {
    button.addEventListener('click', async () => {
      box.disabled = true;
      const submit = form.querySelector('button[type="submit"]');
      submit.disabled = true;
      try {
        await action();
      } catch (error) {
        if (error.name !== 'AbortError') {
          settings.open = true;
          message.textContent = `파일을 불러올 수 없습니다. ${error.message} 연결 설정이나 아래 파일 선택을 이용하세요.`;
        }
      } finally {
        box.disabled = false;
        submit.disabled = false;
      }
    });
  }
  onClick(directoryButton, () => connect('directory'));
  onClick(keyButton, () => connect('aesKey'));
  onClick(load, async () => {
    for (const handle of [directory, aesKey]) {
      if (await handle.requestPermission({ mode: 'read' }) !== 'granted') {
        throw new Error('파일 읽기 권한이 필요합니다.');
      }
    }
    await fillInputs();
  });
}
