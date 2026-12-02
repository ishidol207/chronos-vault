const key = 'chronos-created-wallets-v1';
const pendingKey = 'chronos-pending-wallet-v1';

async function request(action, id) {
  const r = await fetch('/api/local-wallet/' + action, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id }), signal: AbortSignal.timeout(130000)
  });
  const result = await r.json();
  if (!r.ok) throw new Error(result.error || '지갑을 열 수 없습니다.');
  return result;
}

export function renderWalletManager(panel) {
  const button = panel.querySelector('#create-wallet');
  const select = panel.querySelector('select');
  const status = panel.querySelector('[role="status"]');
  let wallets = [];
  try { wallets = JSON.parse(localStorage.getItem(key) || '[]'); } catch {}
  const current = localStorage.getItem('chronos-current-wallet') || '';
  select.add(new Option('기본 지갑', ''));
  for (const w of wallets) select.add(new Option(w.address, w.id));
  select.value = current;
  panel.querySelector('label').hidden = !wallets.length;
  function activate(id) {
    localStorage.setItem('chronos-current-wallet', id);
    location.hash = 'wallet';
    location.reload();
  }
  select.onchange = async () => {
    button.disabled = select.disabled = true;
    try { await request('select', select.value); activate(select.value); }
    catch (e) { status.textContent = e.message; select.value = current; button.disabled = select.disabled = false; }
  };
  button.onclick = async () => {
    button.disabled = select.disabled = true;
    status.textContent = '';
    button.textContent = '지갑 생성 중…';
    const id = sessionStorage.getItem(pendingKey) || crypto.randomUUID();
    sessionStorage.setItem(pendingKey, id);
    try {
      const w = await request('create', id);
      const saved = JSON.parse(localStorage.getItem(key) || '[]');
      localStorage.setItem(key, JSON.stringify([...saved.filter(item => item.id !== id), { id, address: w.address }]));
      sessionStorage.removeItem(pendingKey);
      activate(id);
    } catch (e) { status.textContent = e.message; button.textContent = '새 지갑 만들기'; button.disabled = select.disabled = false; }
  };
}
