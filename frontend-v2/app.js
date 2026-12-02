import { renderWalletManager } from './wallet-manager.js';
import { pairs, pairFor, pairKeyFor } from './signing-pairs.mjs';
import { signingFiles } from './signing-files.js';
import { btc, broadcastTransaction, transactionConfirmed, renderHistory, renderWallet, walletInfo } from './testnet.js';

const app = document.querySelector('#app');
const titles = { wallet: '메인 지갑', send: '송금', history: '거래 내역' };
let stage = 'empty';
let selectedParties = [];
let faceSession;
let signingSession;
let payment;
let amountDraft;
let recipientDraft = '';

function updateProgress(index) {
  const items = app.querySelectorAll('.progress li');
  items[1].hidden = (payment?.pair ?? pairKeyFor(selectedParties)) === 'ur';
  items.forEach((item, position) => {
    item.classList.toggle('done', position < index);
    if (position === index) item.setAttribute('aria-current', 'step');
    else item.removeAttribute('aria-current');
  });
}

function createPaymentForm(description, controls) {
  const form = document.getElementById('prepare-payment').content.firstElementChild.cloneNode(true);
  const options = [...form.querySelectorAll('[name="party"]')];
  const amount = form.elements.amountSat;
  const recipient = form.elements.recipient;
  const submit = form.querySelector('[type="submit"]');
  const pairStatus = form.querySelector('#pair-status');
  let wallet;
  let revision = 0;

  recipient.value = recipientDraft;
  if (amountDraft !== undefined) amount.value = amountDraft;
  amount.oninput = () => { amountDraft = amount.value; };
  recipient.oninput = () => { recipientDraft = recipient.value; };

  async function updateSelection() {
    const current = ++revision;
    selectedParties = options.filter(input => input.checked).map(input => Number(input.value));
    const key = pairKeyFor(selectedParties);
    const policy = pairs[key];
    for (const input of options) input.disabled = Boolean(policy) && !input.checked;
    submit.disabled = true;
    wallet = undefined;
    updateProgress(0);
    if (!policy) {
      pairStatus.textContent = '';
      return;
    }
    pairStatus.textContent = '';
    try {
      const info = await walletInfo(key);
      if (current !== revision || !form.isConnected) return;
      await signingFiles(info.publicKey, policy.ids);
      if (current !== revision || !form.isConnected) return;
      wallet = info;
      pairStatus.textContent = '';
      submit.disabled = false;
    } catch (error) {
      if (current === revision) pairStatus.textContent = error.message;
    }
  }

  for (const input of options) {
    input.checked = selectedParties.includes(Number(input.value));
    input.onchange = updateSelection;
  }
  void updateSelection();
  form.onsubmit = event => {
    event.preventDefault();
    const pair = pairKeyFor(selectedParties);
    if (!wallet || !pair || submit.disabled || !form.reportValidity()) return;
    const sats = amount.valueAsNumber;
    if (!Number.isSafeInteger(sats)) return;
    void preparePayment(pair, sats, recipient.value.trim(), wallet, description, controls);
  };
  return form;
}

function showStep(index, title, message, buttons) {
  updateProgress(index);
  const step = app.querySelector('#step');
  const heading = document.createElement('h2');
  heading.tabIndex = -1;
  heading.textContent = title;
  const description = document.createElement('p');
  description.textContent = message;
  description.setAttribute('role', 'status');
  const controls = document.createElement('div');
  controls.className = 'controls';
  buttons.forEach(([label, next, secondary]) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = label;
    if (secondary) button.className = 'secondary';
    button.addEventListener('click', () => transition(next));
    controls.append(button);
  });
  if (stage === 'empty') controls.prepend(createPaymentForm(description, controls));
  if (stage === 'review' && payment) {
    const edit = document.createElement('button');
    edit.type = 'button';
    edit.className = 'secondary';
    edit.textContent = '송금 정보 변경';
    edit.addEventListener('click', () => transition('empty'));
    controls.append(edit);
    const download = document.createElement('button');
    download.type = 'button';
    download.className = 'secondary';
    download.textContent = 'payment.json 저장';
    const unsigned = payment.packageJson;
    download.addEventListener('click', () => {
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([unsigned], { type: 'application/json' }));
      link.download = 'payment.json';
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    });
    controls.append(download);
  }
  const stepHeading = step.querySelector('#step-heading');
  stepHeading.classList.toggle('result', index === 3);
  stepHeading.replaceChildren(heading, description);
  if (index === 3) {
    const total = document.createElement('strong');
    total.className = 'result-amount';
    total.textContent = btc(payment.review.sent_sat);
    stepHeading.prepend(total);
    const close = document.createElement('a');
    close.className = 'secondary close-result';
    close.href = '#wallet';
    close.textContent = '닫기';
    controls.append(close);
  }
  step.querySelector('#step-controls').replaceChildren(controls);
  if (stage === 'sign') controls.prepend(createSignButton(description));
  if (['real-signed', 'real-pending', 'real-confirmed'].includes(stage)) {
    const txid = document.createElement('code');
    txid.className = 'signed-txid';
    txid.textContent = payment.signed.txid;
    stepHeading.append(txid);
    controls.prepend(createBroadcastControls(description));
  }
  return heading;
}

function createBroadcastControls(status) {
  const controls = document.createElement('div');
  controls.className = 'broadcast-controls';
  const current = payment;
  const button = document.createElement('button');
  button.type = 'button';
  const sending = stage === 'real-signed';
  button.textContent = sending ? 'Testnet4에 전송' : '거래 상태 새로고침';
  button.addEventListener('click', async () => {
    if (current.broadcastBusy) return;
    current.broadcastBusy = true;
    button.disabled = true;
    status.textContent = sending ? 'Testnet4에 거래를 전송 중입니다.' : '블록 확인 상태를 조회 중입니다.';
    try {
      const confirmed = sending
        ? await broadcastTransaction(current.signed)
        : await transactionConfirmed(current.signed.txid);
      current.chainStage = confirmed ? 'real-confirmed' : 'real-pending';
    } catch (error) {
      status.textContent = `Testnet4 요청 실패: ${error.message}`;
      return;
    } finally {
      current.broadcastBusy = false;
      button.disabled = false;
      if (payment === current && !status.isConnected && location.hash === '#send') {
        const activeButton = app.querySelector('.broadcast-controls button');
        if (activeButton) activeButton.disabled = false;
      }
    }
    if (payment === current && location.hash === '#send' &&
        ['real-signed', 'real-pending', 'real-confirmed'].includes(stage)) transition(current.chainStage);
  });
  button.disabled = Boolean(current.broadcastBusy);
  controls.append(button);
  if (sending) return controls;
  const explorer = document.createElement('a');
  explorer.className = 'close-result';
  explorer.href = `https://mempool.space/testnet4/tx/${current.signed.txid}`;
  explorer.target = '_blank';
  explorer.rel = 'noopener noreferrer';
  explorer.textContent = 'Testnet4 탐색기에서 보기';
  controls.append(explorer);
  return controls;
}

function createSignButton(status) {
  const current = payment;
  const policy = pairs[current.pair];
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = policy.pair + ' 공동 서명';
  button.onclick = async () => {
    if (signingSession) return;
    const ticket = current.ticket;
    if (policy.purpose && !ticket) {
      status.textContent = '거래 확인 화면으로 돌아가 다시 인증해 주세요.';
      return;
    }
    const controller = new AbortController();
    signingSession = controller;
    button.disabled = true;
    try {
      status.textContent = '연결된 서명 파일을 확인하고 있습니다.';
      const files = await signingFiles(current.publicKey, policy.ids);
      const signerUrl = '/browser-signer/signer.js';
      const { signWithServer, signOffline } = await import(/* @vite-ignore */ signerUrl);
      if (controller.signal.aborted) return;
      delete current.ticket;
      status.textContent = '공동 서명을 진행하고 있습니다.';
      const args = { packageJson: current.packageJson, signal: controller.signal };
      const signed = policy.purpose
        ? await signWithServer({ ...args, purpose: policy.purpose, ticket, files: files[policy.ids[0]] })
        : await signOffline({ ...args, userFiles: files[1], recoveryFiles: files[3] });
      if (controller.signal.aborted) return;
      current.signed = signed;
      transition('real-signed');
    } catch (error) {
      if (controller.signal.aborted) return;
      const needsAuth = policy.purpose && !current.ticket;
      status.textContent = '공동 서명 실패 · ' + error.message + (needsAuth ? ' 거래 확인 화면에서 다시 인증하세요.' : '');
      const settings = document.createElement('a');
      settings.href = '#wallet-files';
      settings.className = 'settings-link';
      settings.textContent = '서명키 불러오기';
      status.append(' ', settings);
      button.disabled = Boolean(needsAuth);
    } finally {
      if (signingSession === controller) signingSession = undefined;
    }
  };
  return button;
}

const steps = {
  empty: [0, '송금 정보 입력', '', []],
  review: [0, '송금 정보 확인', '', [['얼굴 인증 시작', 'camera'], ['소유자 얼굴 등록', 'enroll', true]]],
  camera: [1, '카메라로 얼굴 확인', '카메라를 준비하고 있습니다.', [['취소', 'review', true]]],
  enroll: [1, '소유자 얼굴 등록', '카메라 준비 중…', [['취소', 'review', true]]],
  enrolled: [1, '얼굴 등록 완료', '', [['거래 확인으로 돌아가기', 'review']]],
  sign: [2, '공동 서명', '', [['거래 확인으로 돌아가기', 'review', true]]],
  'real-signed': [2, '공동 서명 검증 완료', '', [['새 거래 만들기', 'empty', true], ['거래 확인으로 돌아가기', 'review', true]]],
  'real-pending': [3, 'Testnet4 전송 접수', '블록 확인을 기다리는 중입니다.', [['새 거래 만들기', 'empty', true]]],
  'real-confirmed': [3, 'Testnet4 블록 확인 완료', '', [['새 거래 만들기', 'empty', true]]],
};

function transition(next) {
  faceSession?.abort();
  signingSession?.abort();
  if (next === 'empty') {
    if (stage !== 'review') recipientDraft = '';
    payment = undefined;
  }
  stage = next;
  if (next === 'review' && payment) delete payment.ticket;
  renderSend().focus();
  if (next === 'camera' || next === 'enroll') void startFaceCapture(next);
}

async function preparePayment(pair, amountSat, recipient, wallet, status, controls) {
  if (controls.inert) return;
  controls.inert = true;
  status.textContent = 'Testnet4 잔액과 수수료를 조회하고 있습니다.';
  try {
    const params = new URLSearchParams({ amountSat, pair, recipient });
    const response = await fetch(`/api/testnet4/prepare?${params}`, {
      cache: 'no-store', signal: AbortSignal.timeout(70000)
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      throw new Error(detail.error || `HTTP ${response.status}`);
    }
    const packageJson = await response.text();
    const signerUrl = '/browser-signer/signer.js';
    const { reviewPayment } = await import(/* @vite-ignore */ signerUrl);
    const review = await reviewPayment(packageJson);
    const { signers, public_key: publicKey } = JSON.parse(packageJson);
    if (pairFor(signers) !== pairs[pair]) throw new Error('거래의 서명 조합이 선택한 방식과 다릅니다.');
    if (publicKey.toLowerCase() !== wallet.publicKey || wallet.address !== review.sender_address) {
      throw new Error('기본 지갑 주소가 바뀌었습니다. 주소를 확인하고 다시 시도하세요.');
    }
    if (review.sent_sat !== amountSat || review.recipient_address !== recipient) {
      throw new Error('생성된 거래가 요청한 송금액 또는 수신 주소와 다릅니다.');
    }
    if (!controls.isConnected) return;
    payment = { packageJson, review, pair, publicKey: wallet.publicKey };
    transition('review');
  } catch (error) {
    if (!controls.isConnected) return;
    payment = undefined;
    stage = 'empty';
    renderSend().focus();
    app.querySelector('#step-heading [role="status"]').textContent =
      `거래를 만들 수 없습니다. ${error.message}`;
  } finally {
    controls.inert = false;
  }
}

async function startFaceCapture(mode) {
  const controller = new AbortController();
  faceSession = controller;
  const container = app.querySelector('#step');
  const status = container.querySelector('[role="status"]');
  const video = document.createElement('video');
  video.className = 'face-preview';
  video.setAttribute('aria-label', '얼굴 인증 카메라 미리보기');
  status.after(video);
  try {
    const { captureFace } = await import('./face-capture.js');
    const result = await captureFace(video, controller.signal, message => {
      if (!controller.signal.aborted) status.textContent = message;
    }, { action: mode === 'enroll' ? 'enroll' : 'verify', packageJson: payment?.packageJson });
    if (controller.signal.aborted) return;
    if (result?.enrolled) transition('enrolled');
    else if (result?.verified && result.ticket) {
      payment.ticket = result.ticket;
      transition('sign');
    } else throw new Error('서명 티켓을 받지 못했습니다.');
  } catch (error) {
    if (!controller.signal.aborted) {
      status.textContent = `얼굴 확인을 완료하지 못했습니다. 카메라 권한을 확인하고 다시 시도해 주세요. (${error.message})`;
      video.remove();
    }
  } finally {
    if (faceSession === controller) faceSession = undefined;
  }
}

function renderSend() {
  const summary = app.querySelector('.summary');
  summary.hidden = !payment || stage === 'camera' || stage === 'enroll';
  if (payment) {
    const { review, pair } = payment;
    app.querySelector('#pair-summary').textContent = pairs[pair].pair + ' · ' + pairs[pair].label;
    app.querySelector('#recipient').textContent = review.recipient_address;
    app.querySelector('#amount').textContent = btc(review.sent_sat);
    app.querySelector('#fee').textContent = btc(review.fee_sat);
    const selfTransfer = review.recipient_address === review.sender_address;
    app.querySelector('#total').textContent = btc(selfTransfer ? review.fee_sat : review.sent_sat + review.fee_sat);
  }
  if (stage === 'review' && !pairs[payment.pair].purpose) {
    return showStep(0, '송금 정보 확인', '', [['공동 서명으로 이동', 'sign']]);
  }
  return showStep(...steps[stage]);
}

function renderRoute() {
  faceSession?.abort();
  signingSession?.abort();
  if (stage === 'camera' || stage === 'enroll' || (stage === 'sign' && pairs[payment.pair].purpose && !payment.ticket)) stage = 'review';
  const hash = location.hash.slice(1);
  const page = Object.hasOwn(titles, hash) ? hash : 'wallet';
  if (page === 'send' && ['real-signed', 'real-pending', 'real-confirmed'].includes(stage) && payment?.chainStage) {
    stage = payment.chainStage;
  }
  const header = document.createElement('header');
  header.className = 'heading';
  const title = document.createElement('h1');
  title.textContent = titles[page];
  title.tabIndex = -1;
  header.append(title);
  app.replaceChildren(header, document.getElementById(page).content.cloneNode(true));
  document.querySelectorAll('nav a').forEach(link => {
    if (link.dataset.page === page) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  if (page === 'send') renderSend();
  if (page === 'history') renderHistory(app.querySelector('.history'));
  if (page === 'wallet') {
    renderWalletManager(app.querySelector('#wallet-manager'));
    const settings = app.querySelector('#wallet-files');
    settings.open = hash === 'wallet-files';
    renderWallet(app.querySelector('.balance'), settings.querySelector('#linked-parties'), payment?.pair ?? pairKeyFor(selectedParties));
    if (settings.open) return settings.querySelector('summary');
  }
  return title;
}

window.addEventListener('hashchange', () => renderRoute().focus());
window.addEventListener('pagehide', () => {
  faceSession?.abort();
  signingSession?.abort();
});
renderRoute();
