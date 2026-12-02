export const pairs = {
  us: { label: '일반 송금', pair: 'U + S', ids: [1, 2], purpose: 'normal_sign' },
  ur: { label: '비상 송금', pair: 'U + R', ids: [1, 3], purpose: null },
  sr: { label: '기기 분실 복구', pair: 'S + R', ids: [3, 2], purpose: 'recovery' }
};

export function pairKeyFor(signers) {
  if (!Array.isArray(signers) || signers.length !== 2) return;
  return Object.keys(pairs).find(key => pairs[key].ids.every(id => signers.includes(id)));
}

export function pairFor(signers) {
  return pairs[pairKeyFor(signers)];
}
