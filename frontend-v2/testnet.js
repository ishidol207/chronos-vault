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
