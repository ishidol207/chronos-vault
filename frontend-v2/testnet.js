import qrcode from 'qrcode-generator';
import { renderFileSettings } from './signing-files.js';

const path = '/api/testnet4/tx';

export async function broadcastTransaction(signed, fetchImpl = fetch) {
  const response = await fetchImpl(path, {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain' },
    body: signed.raw_tx_hex,
    signal: AbortSignal.timeout(15000)
  });
  const body = (await response.text()).trim();
  if (!response.ok) {
    if (/bad-txns-inputs-missingorspent|already in block chain|txn-already-(?:known|in-mempool)/i.test(body)) {
      const known = await fetchImpl(`${path}/${encodeURIComponent(signed.txid)}`, {
        cache: 'no-store',
        signal: AbortSignal.timeout(15000)
      });
      if (known.ok) {
        const tx = await known.json();
        if (tx.txid !== signed.txid || typeof tx.status?.confirmed !== 'boolean') {
          throw new Error('거래번호 또는 거래 상태를 확인할 수 없습니다.');
        }
        return tx.status.confirmed;
      }
      if (known.status === 404 && /bad-txns-inputs-missingorspent/i.test(body)) {
        throw new Error('아직 생성되지 않았거나 이미 사용된 입력입니다. 새 거래 만들기를 눌러 현재 잔액으로 다시 준비하세요.');
      }
    }
    throw new Error(body.slice(0, 250) || `HTTP ${response.status}`);
  }
  if (body.toLowerCase() !== signed.txid.toLowerCase()) {
    throw new Error('서버가 반환한 거래번호가 로컬 거래번호와 다릅니다.');
  }
  return false; // Newly accepted, awaiting block confirmation.
}

export async function transactionConfirmed(txid, fetchImpl = fetch) {
  const response = await fetchImpl(`${path}/${encodeURIComponent(txid)}/status`, {
    cache: 'no-store',
    signal: AbortSignal.timeout(15000)
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const status = await response.json();
  if (typeof status.confirmed !== 'boolean') throw new Error('거래 상태 응답이 올바르지 않습니다.');
  return status.confirmed;
}

export const btc = sats => `${(sats / 100_000_000).toFixed(8)} BTC`;

async function readJson(path) {
  const response = await fetch(path, { cache: 'no-store', signal: AbortSignal.timeout(12000) });
  if (!response.ok) {
    const detail = await response.json().catch(() => ({}));
    const error = new Error(detail.error || `HTTP ${response.status}`);
    error.code = detail.code;
    throw error;
  }
  return response.json();
}

export async function walletInfo(pair = 'us') {
  const { address, publicKey } = await readJson('/api/testnet4/wallet-address?pair=' + encodeURIComponent(pair));
  if (!/^tb1[a-z0-9]{11,87}$/.test(address) || !/^(02|03)[a-f0-9]{64}$/.test(publicKey)) {
    throw new Error('지갑 정보를 확인할 수 없습니다.');
  }
  return { address, publicKey };
}

function sumOutputs(outputs) {
  if (!Array.isArray(outputs)) throw new Error('거래 출력 목록을 확인할 수 없습니다.');
  return outputs.reduce((sum, output) => {
    if (!Number.isSafeInteger(output.value) || output.value < 0 || !Number.isSafeInteger(sum + output.value)) {
      throw new Error('거래 금액을 확인할 수 없습니다.');
    }
    return sum + output.value;
  }, 0);
}

export function renderWallet(panel, settings, pair) {
  const balance = panel.querySelector('#balance');
  const status = panel.querySelector('#wallet-status');
  const deposit = panel.querySelector('#deposit');
  const addressText = panel.querySelector('#deposit-address');
  const copy = panel.querySelector('#copy-address');
  const qrImage = panel.querySelector('#deposit-qr');
  const toggleQr = panel.querySelector('#toggle-qr');
  const refresh = panel.querySelector('#refresh-wallet');
  function showQr(visible) {
    qrImage.hidden = !visible;
    toggleQr.setAttribute('aria-expanded', String(visible));
    toggleQr.textContent = visible ? '입금 QR 닫기' : '입금 QR 보기';
  }
  toggleQr.onclick = () => {
    if (!qrImage.hasAttribute('src')) {
      const qr = qrcode(0, 'M');
      qr.addData(addressText.textContent);
      qr.make();
      qrImage.src = qr.createDataURL(6);
    }
    showQr(qrImage.hidden);
  };
  copy.onclick = async () => {
    try {
      await navigator.clipboard.writeText(addressText.textContent);
      status.textContent = '입금 주소를 복사했습니다.';
    } catch {
      status.textContent = '위 입금 주소를 선택해 복사하세요.';
    }
  };
  async function load() {
    refresh.disabled = true;
    deposit.hidden = true;
    settings.textContent = '지갑 연결 확인 중…';
    showQr(false);
    qrImage.removeAttribute('src');
    status.textContent = '';
    balance.textContent = '조회 중…';
    try {
      const { address, publicKey } = await walletInfo(pair);
      renderFileSettings(settings, publicKey);
      addressText.textContent = address;
      deposit.hidden = false;
      const sats = sumOutputs(await readJson(`/api/testnet4/address/${address}/utxo`));
      const unit = document.createElement('small');
      unit.textContent = 'BTC';
      balance.replaceChildren((sats / 100_000_000).toFixed(8) + ' ', unit);
    } catch (error) {
      if (error.code === 'WALLET_NOT_CREATED') {
        panel.hidden = true;
        settings.closest('details').hidden = true;
        return;
      }
      if (deposit.hidden) settings.textContent = '현재 지갑을 확인할 수 없습니다. 잔액 새로고침을 눌러 다시 시도하세요.';
      balance.textContent = '조회 실패';
      status.textContent = `잔액을 불러올 수 없습니다. ${error.message}`;
    } finally { refresh.disabled = false; }
  }
  refresh.onclick = load;
  void load();
}

export function renderHistory(panel) {
  const list = panel.querySelector('#history-list');
  const refresh = panel.querySelector('#refresh-history');
  async function load() {
    refresh.disabled = true;
    list.textContent = 'Testnet4 거래를 조회 중입니다.';
    try {
      const { address } = await walletInfo();
      const transactions = await readJson(`/api/testnet4/address/${address}/txs`);
      if (!Array.isArray(transactions)) throw new Error('거래 목록을 확인할 수 없습니다.');
      const rows = transactions.map(tx => {
        if (!/^[a-f0-9]{64}$/.test(tx.txid) || typeof tx.status?.confirmed !== 'boolean') {
          throw new Error('거래 정보를 확인할 수 없습니다.');
        }
        const owned = out => out?.scriptpubkey_address === address;
        const received = sumOutputs(tx.vout.filter(owned));
        const spent = sumOutputs(tx.vin.map(input => input.prevout).filter(owned));
        const delta = received - spent;
        const row = document.createElement('article');
        const amount = document.createElement('strong');
        amount.textContent = `잔액 변동 ${delta > 0 ? '+' : ''}${btc(delta)}`;
        const state = document.createElement('span');
        state.textContent = tx.status.confirmed ? '블록 확인 완료' : '블록 확인 대기';
        const link = document.createElement('a');
        link.href = 'https://mempool.space/testnet4/tx/' + tx.txid;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = tx.txid;
        row.append(amount, state, link);
        return row;
      });
      list.replaceChildren(...rows);
      if (!rows.length) list.textContent = '이 주소의 거래가 아직 없습니다.';
    } catch (error) {
      list.textContent = `거래 내역을 불러올 수 없습니다. ${error.message}`;
    } finally { refresh.disabled = false; }
  }
  refresh.onclick = load;
  void load();
}
