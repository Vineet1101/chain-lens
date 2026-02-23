// ==========================================================================
// Chain Lens — Bitcoin Transaction & Block Visualizer
// ==========================================================================

// ---- Tooltips ----
const TOOLTIPS = {
  input: 'An input references a previous transaction output (UTXO) that is being spent. Think of it as the "source of funds" for this transaction.',
  output: 'An output defines who receives bitcoin and how much. Each output locks funds to a specific address or script.',
  fee: 'The transaction fee is the difference between total inputs and total outputs. Miners collect this fee as an incentive to include the transaction in a block.',
  fee_rate: 'Fee rate is the fee divided by virtual bytes (vbytes). Higher fee rates get priority for block inclusion.',
  vbytes: 'Virtual bytes measure the "effective size" of a transaction for fee purposes. SegWit transactions have lower vbytes than their actual byte size thanks to the witness discount.',
  weight: 'Weight is a measure defined by BIP141. Non-witness bytes count 4x, witness bytes count 1x. A block can hold up to 4,000,000 weight units.',
  segwit: 'Segregated Witness (SegWit) separates signature data (the "witness") from the core transaction. This saves space and fixes transaction malleability.',
  txid: 'Transaction ID — a unique identifier computed by double-SHA256 hashing the non-witness serialization of the transaction.',
  wtxid: 'Witness Transaction ID — includes witness data in the hash. Different from txid for SegWit transactions.',
  op_return: 'OP_RETURN outputs store arbitrary data on the blockchain. They are provably unspendable (value is always 0).',
  rbf: 'Replace-By-Fee (BIP125) allows a transaction to be replaced with a higher-fee version before confirmation. Signaled when any input has sequence < 0xFFFFFFFE.',
  locktime: 'Locktime prevents a transaction from being mined before a specific block height or Unix timestamp.',
  relative_timelock: 'Per-input relative timelock (BIP68) prevents spending an input until a certain time or number of blocks have passed since the referenced output was confirmed.',
  p2pkh: 'Pay-to-Public-Key-Hash — the original Bitcoin address format. Starts with "1" on mainnet.',
  p2sh: 'Pay-to-Script-Hash — allows complex spending conditions hidden behind a hash. Starts with "3" on mainnet.',
  p2wpkh: 'Pay-to-Witness-Public-Key-Hash — native SegWit address for single signatures. Starts with "bc1q" on mainnet.',
  p2wsh: 'Pay-to-Witness-Script-Hash — native SegWit for complex scripts (like multisig). Starts with "bc1q" on mainnet.',
  p2tr: 'Pay-to-Taproot — the newest address type. Uses Schnorr signatures and can hide complex spending conditions. Starts with "bc1p" on mainnet.',
  dust: 'A dust output has such a tiny value that it costs more in fees to spend than it\'s worth. The standard dust limit is 546 satoshis.',
  savings: 'SegWit saves fees by giving a 75% discount to witness data. This shows how much heavier the transaction would be without the discount.',

  // Block-specific tooltips
  block_hash: 'The unique fingerprint of this block, computed by double-SHA256 hashing the 80-byte block header. Miners must find a hash below the target difficulty.',
  prev_block_hash: 'The hash of the previous block in the chain. This links blocks together to form a chronological, tamper-proof chain — the "blockchain".',
  merkle_root: 'A single hash that summarizes all transactions in the block. Built by pairing and hashing transaction IDs into a tree structure. If any transaction is changed, the merkle root will be completely different.',
  merkle_valid: 'Indicates whether the merkle root in the header matches the one computed from the actual transactions. If invalid, the block data may be corrupted or tampered with.',
  block_version: 'The block format version. Miners set version bits to signal support for protocol upgrades (soft forks). Version 1 was used in early Bitcoin.',
  block_timestamp: 'The time the miner claims to have created the block, in Unix time (seconds since Jan 1, 1970). Must be within a certain range around the actual time.',
  bits: 'A compact representation of the target difficulty. The block hash must be less than or equal to this target for the block to be valid. Lower target = harder mining.',
  nonce: 'A 32-bit number that miners increment (try different values) to find a block hash below the target difficulty. Each guess produces a completely different hash.',
  tx_count: 'The total number of transactions included in this block, including the coinbase (reward) transaction.',
  total_fees: 'The sum of all transaction fees paid in this block. Fees = total inputs minus total outputs for each non-coinbase transaction. Miners collect these fees.',
  total_weight: 'The total weight of all transactions in the block. Bitcoin limits each block to 4,000,000 weight units (4 MWU). This replaced the old 1 MB size limit.',
  avg_fee_rate: 'The average fee rate across all transactions in this block, in satoshis per virtual byte (sat/vB). Higher fee-rate transactions get prioritized by miners.',
  bip34_height: 'BIP34 requires the coinbase transaction to encode the block height in its input script. This prevents duplicate coinbase txids across different blocks.',
  coinbase_output: 'The total satoshis the miner awarded themselves in the coinbase transaction. This includes the block subsidy (newly minted coins) plus all collected transaction fees.',
  coinbase_script: 'The raw hex data in the coinbase input script. Miners can put arbitrary data here — for example, the famous "The Times 03/Jan/2009" message from the Genesis block.',
  script_type_dist: 'A breakdown of the different script (address) types used in this block\'s outputs — like P2PKH, P2SH, P2WPKH, P2WSH, P2TR, etc. Shows adoption of newer formats.',
  block_tx: 'Each row is one transaction included in this block. Click to expand and see its inputs, outputs, fee, and other details.',
  coinbase_tx: 'The coinbase transaction is the first transaction in every block. It has no real inputs — instead, the miner creates new bitcoin (the block reward) plus collects all fees.',
};

// ---- OP Codes ----
const OP_CODES = {
  OP_0: 'Pushes an empty array of bytes onto the stack (evaluates to false).',
  OP_1: 'Pushes the number 1 onto the stack (evaluates to true).',
  OP_2: 'Pushes the number 2 onto the stack.',
  OP_3: 'Pushes the number 3 onto the stack.',
  OP_DUP: 'Duplicates the top item on the stack.',
  OP_HASH160: 'Hashes the top item on the stack twice: first with SHA-256, then with RIPEMD-160.',
  OP_EQUAL: 'Returns true if the top two items are exactly equal.',
  OP_EQUALVERIFY: 'Returns true if the top two items are equal. If not, the script fails immediately.',
  OP_CHECKSIG: 'Verifies the signature (top item) against the public key (second item). Returns true if valid.',
  OP_CHECKSIGVERIFY: 'Verifies the signature and fails the script immediately if invalid.',
  OP_CHECKMULTISIG: 'Verifies multiple signatures against a set of public keys (e.g., in a 2-of-3 multisig setup).',
  OP_RETURN: 'Marks the transaction output as provably unspendable. Used to store arbitrary data on the blockchain.',
  OP_IF: 'Executes the following statements if the top stack item is true.',
  OP_ELSE: 'Executes statements if the preceding OP_IF condition was false.',
  OP_ENDIF: 'Ends an OP_IF / OP_ELSE block.',
  OP_DROP: 'Removes the top item from the stack.',
  OP_TRUE: 'Pushes the number 1 onto the stack.',
  OP_FALSE: 'Pushes an empty array onto the stack.'
};

// ---- Script Purposes ----
const SCRIPT_PURPOSE = {
  p2pkh: 'Pay-to-Public-Key-Hash: The classic Bitcoin transaction. Requires a signature and the public key that hashes to the address.',
  p2sh: 'Pay-to-Script-Hash: Requires the spender to provide a script (the redeem script) that hashes to the address, plus signatures to satisfy that script.',
  p2wpkh: 'Pay-to-Witness-Public-Key-Hash: Native SegWit version of P2PKH. Saves fees by moving signature data to the witness section.',
  p2wsh: 'Pay-to-Witness-Script-Hash: Native SegWit version of P2SH (e.g., for multisig).',
  'p2sh-p2wpkh': 'Nested SegWit: A P2WPKH script wrapped inside a P2SH address for backward compatibility with older wallets.',
  'p2sh-p2wsh': 'Nested SegWit: A P2WSH script wrapped inside a P2SH address.',
  p2tr: 'Pay-to-Taproot: The modern standard using Schnorr signatures. Can look like a simple payment but optionally hide complex smart contracts (Tapscript).',
  op_return: 'Data Output: Provably unspendable. Used to anchor data (like messages or asset issuances) into the blockchain.',
  unknown: 'Unknown/Non-standard: A script format that does not match standard templates.'
};

// ---- Theme Toggle ----
const themeToggleBtn = document.getElementById('themeToggle');
const themeIcon = document.getElementById('themeIcon');
if (themeToggleBtn && themeIcon) {
  const currentTheme = localStorage.getItem('theme') || 'dark';
  if (currentTheme === 'light') {
    document.body.classList.add('light-mode');
    themeIcon.textContent = '🌙';
  }

  themeToggleBtn.addEventListener('click', () => {
    document.body.classList.toggle('light-mode');
    const isLight = document.body.classList.contains('light-mode');
    localStorage.setItem('theme', isLight ? 'light' : 'dark');
    themeIcon.textContent = isLight ? '🌙' : '☀️';
  });
}

// ---- Tab Switching ----
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
  });
});

// ---- Health Check ----
async function checkHealth() {
  const badge = document.getElementById('healthBadge');
  const text = document.getElementById('healthText');
  try {
    const res = await fetch('/api/health');
    const data = await res.json();
    if (data.ok) {
      badge.classList.remove('offline');
      text.textContent = 'Server Online';
    } else { throw new Error(); }
  } catch {
    badge.classList.add('offline');
    text.textContent = 'Server Offline';
  }
}
checkHealth();

// ---- File Upload Label ----
function updateFileLabel(input, labelId) {
  const label = document.getElementById(labelId);
  if (input.files.length > 0) {
    label.textContent = input.files[0].name;
    label.style.color = 'var(--green)';
  }
}

// ---- Loading ----
function showLoading(msg) {
  const overlay = document.getElementById('loadingOverlay');
  overlay.querySelector('.loading-text').textContent = msg || 'Analyzing...';
  overlay.classList.add('active');
}
function hideLoading() {
  document.getElementById('loadingOverlay').classList.remove('active');
}

// ---- Error ----
function showError(errOrMsg) {
  const banner = document.getElementById('errorBanner');
  const codeEl = document.getElementById('errorCode');
  const msgEl = document.getElementById('errorMessage');
  const hintEl = document.getElementById('errorHint');

  if (typeof errOrMsg === 'object' && errOrMsg !== null) {
    // Structured error from backend: { code, message, hint }
    if (codeEl) { codeEl.textContent = errOrMsg.code || ''; codeEl.style.display = errOrMsg.code ? '' : 'none'; }
    msgEl.textContent = errOrMsg.message || 'Analysis failed';
    if (hintEl) { hintEl.textContent = errOrMsg.hint || ''; hintEl.style.display = errOrMsg.hint ? '' : 'none'; }
  } else {
    // Plain string fallback
    if (codeEl) { codeEl.style.display = 'none'; }
    msgEl.textContent = errOrMsg;
    if (hintEl) { hintEl.style.display = 'none'; }
  }
  banner.classList.add('active');
}
function hideError() {
  document.getElementById('errorBanner').classList.remove('active');
}

// ---- Analyze Fixture ----
async function analyzeFixture() {
  const fixture = document.getElementById('fixtureInput').value.trim();
  if (!fixture) return;
  hideError();
  showLoading('Analyzing transaction...');
  try {
    const res = await fetch('/api/analyze', { method: 'POST', body: fixture, headers: { 'Content-Type': 'application/json' } });
    const data = await res.json();
    hideLoading();
    if (data.ok) { renderTransaction(data); }
    else { showError(data.error || data.error?.message || 'Analysis failed'); }
  } catch (e) {
    hideLoading();
    showError('Request failed: ' + e.message);
  }
}

// ---- Analyze Raw Tx ----
async function analyzeRaw() {
  const rawTx = document.getElementById('rawTxInput').value.trim();
  const prevoutsStr = document.getElementById('prevoutsInput').value.trim();
  if (!rawTx || !prevoutsStr) { showError('Please provide both raw_tx and prevouts.'); return; }
  hideError();
  try {
    const prevouts = JSON.parse(prevoutsStr);
    const fixture = JSON.stringify({ network: 'mainnet', raw_tx: rawTx, prevouts });
    showLoading('Analyzing transaction...');
    const res = await fetch('/api/analyze', { method: 'POST', body: fixture, headers: { 'Content-Type': 'application/json' } });
    const data = await res.json();
    hideLoading();
    if (data.ok) { renderTransaction(data); }
    else { showError(data.error || data.error?.message || 'Analysis failed'); }
  } catch (e) {
    hideLoading();
    showError('Invalid input: ' + e.message);
  }
}

// ---- Analyze Block ----
async function analyzeBlock() {
  const blkFile = document.getElementById('blkFile').files[0];
  const revFile = document.getElementById('revFile').files[0];
  const xorFile = document.getElementById('xorFile').files[0];
  if (!blkFile || !revFile || !xorFile) { showError('Please select all three files (blk, rev, xor).'); return; }
  hideError();
  showLoading('Analyzing block (this may take a moment)...');
  try {
    const formData = new FormData();
    formData.append('blk', blkFile);
    formData.append('rev', revFile);
    formData.append('xor', xorFile);
    const res = await fetch('/api/analyze-block', { method: 'POST', body: formData });
    const data = await res.json();
    hideLoading();
    if (Array.isArray(data) && data.length > 0 && data[0].ok) { renderBlock(data[0]); }
    else if (data.ok === false) { showError(data.error || data.error?.message || 'Block analysis failed'); }
    else { showError('Unexpected response.'); }
  } catch (e) {
    hideLoading();
    showError('Block analysis failed: ' + e.message);
  }
}

// ---- Load Example ----
function loadExample() {
  const example = {
    "network": "mainnet",
    "raw_tx": "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000",
    "prevouts": [
      {
        "txid": "0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9",
        "vout": 0,
        "value_sats": 5000000000,
        "script_pubkey_hex": "410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac"
      }
    ]
  };
  document.getElementById('fixtureInput').value = JSON.stringify(example, null, 2);
}

// ---- Helpers ----
function formatSats(sats) {
  if (sats === undefined || sats === null) return '0';
  if (sats >= 100000000) return (sats / 100000000).toFixed(8) + ' BTC';
  return sats.toLocaleString() + ' sats';
}
function formatNumber(n) { return n != null ? n.toLocaleString() : '0'; }
function truncHex(hex, len) {
  if (!hex) return '';
  len = len || 12;
  if (hex.length <= len * 2 + 3) return hex;
  return hex.slice(0, len) + '...' + hex.slice(-len);
}
function scriptBadge(type) {
  const cls = 'badge badge-' + (type || 'unknown').replace(/ /g, '');
  return `<span class="${cls}">${(type || 'unknown').toUpperCase()}</span>`;
}
function tt(key, text) {
  return `<span class="tooltip-trigger" data-tooltip="${key}">${text || key}</span>`;
}
function warningIcon(code) {
  const icons = { HIGH_FEE: '💰', DUST_OUTPUT: '🧹', UNKNOWN_OUTPUT_SCRIPT: '❓', RBF_SIGNALING: '🔄' };
  return icons[code] || '⚠️';
}
function warningLabel(code) {
  const labels = {
    HIGH_FEE: 'High Fee — This transaction pays an unusually high fee, which may be a mistake.',
    DUST_OUTPUT: 'Dust Output — One or more outputs are so small they cost more in fees to spend than they\'re worth.',
    UNKNOWN_OUTPUT_SCRIPT: 'Unknown Script — An output uses a non-standard script type that wallets may not recognize.',
    RBF_SIGNALING: 'Replace-By-Fee — This transaction can be replaced with a higher-fee version before confirmation.'
  };
  return labels[code] || code;
}

// ---- Tooltip System ----
const tooltipPopup = document.getElementById('tooltipPopup');
document.addEventListener('mouseover', (e) => {
  const trigger = e.target.closest('.tooltip-trigger, .op-trigger');
  if (trigger) {
    let tip = '';
    if (trigger.classList.contains('op-trigger')) {
      const op = trigger.textContent.trim();
      if (op.startsWith('OP_PUSHBYTES_')) {
        const bytes = op.split('_')[2];
        tip = `Pushes the following ${bytes} bytes of data onto the stack.`;
      } else {
        tip = OP_CODES[op] || 'Bitcoin operation code.';
      }
    } else {
      const key = trigger.dataset.tooltip;
      tip = TOOLTIPS[key] || key;
    }

    tooltipPopup.textContent = tip;
    const rect = trigger.getBoundingClientRect();
    tooltipPopup.style.left = rect.left + 'px';
    tooltipPopup.style.top = (rect.bottom + 8) + 'px';
    tooltipPopup.classList.add('visible');
  }
});
document.addEventListener('mouseout', (e) => {
  if (e.target.closest('.tooltip-trigger, .op-trigger')) tooltipPopup.classList.remove('visible');
});

// ====================================================================
// RENDER TRANSACTION
// ====================================================================
function renderTransaction(tx) {
  document.getElementById('blockResult').classList.remove('active');
  document.getElementById('txResult').classList.add('active');
  const c = document.getElementById('txResultContent');
  c.innerHTML = '';

  // Story View
  const locktimeDesc = tx.locktime_type === 'none' ? 'No locktime set.'
    : tx.locktime_type === 'block_height' ? `Locked until block ${formatNumber(tx.locktime_value)}.`
      : `Locked until ${new Date(tx.locktime_value * 1000).toUTCString()}.`;

  const hasRbf = tx.rbf_signaling;
  const riskItems = [];
  (tx.warnings || []).forEach(w => riskItems.push(warningLabel(w.code)));
  if (riskItems.length === 0) riskItems.push('No warnings — this transaction looks standard.');

  c.innerHTML += `
    <div class="story-steps fade-in">
      <div class="story-card fade-in-delay-1">
        <div class="step-num">Step 1</div>
        <h3>📝 What Happened?</h3>
        <p>A Bitcoin transaction moved value from <strong>${tx.vin.length} ${tt('input', 'input' + (tx.vin.length > 1 ? 's' : ''))}</strong> to <strong>${tx.vout.length} ${tt('output', 'output' + (tx.vout.length > 1 ? 's' : ''))}</strong>. 
        ${tx.segwit ? 'This is a <strong>' + tt('segwit', 'SegWit') + '</strong> transaction.' : 'This is a <strong>legacy</strong> (non-SegWit) transaction.'}</p>
      </div>
      <div class="story-card fade-in-delay-2">
        <div class="step-num">Step 2</div>
        <h3>💸 Who Paid Whom?</h3>
        <p>Total of <strong>${formatSats(tx.total_input_sats)}</strong> went in, and <strong>${formatSats(tx.total_output_sats)}</strong> came out across ${tx.vout.length} output${tx.vout.length > 1 ? 's' : ''}.</p>
      </div>
      <div class="story-card fade-in-delay-3">
        <div class="step-num">Step 3</div>
        <h3>⛏️ What Did It Cost?</h3>
        <p>The miner ${tt('fee', 'fee')} is <strong>${formatSats(tx.fee_sats)}</strong> (${tx.fee_rate_sat_vb.toFixed(2)} ${tt('fee_rate', 'sat/vB')}). The tx weighs <strong>${formatNumber(tx.weight)}</strong> ${tt('weight', 'weight units')} = <strong>${formatNumber(tx.vbytes)}</strong> ${tt('vbytes', 'vbytes')}.</p>
      </div>
      <div class="story-card fade-in-delay-4">
        <div class="step-num">Step 4</div>
        <h3>🛡️ Is Anything Risky?</h3>
        <p>${riskItems.join(' ')}<br>${locktimeDesc}${hasRbf ? ' ' + tt('rbf', 'RBF') + ' is enabled.' : ''}</p>
      </div>
    </div>`;

  // Warnings
  if (tx.warnings && tx.warnings.length > 0) {
    let warnHtml = '<div class="warnings-list fade-in">';
    tx.warnings.forEach(w => {
      warnHtml += `<div class="warning-item warning-${w.code}">${warningIcon(w.code)} ${warningLabel(w.code)}</div>`;
    });
    warnHtml += '</div>';
    c.innerHTML += warnHtml;
  }

  // Flow Diagram
  c.innerHTML += renderFlowDiagram(tx);

  // Stats Grid
  c.innerHTML += `
    <div class="stats-grid fade-in">
      <div class="stat-item"><div class="stat-label">${tt('txid', 'Transaction ID')}</div><div class="stat-value" style="font-size:11px;word-break:break-all">${tx.txid}</div></div>
      ${tx.wtxid ? `<div class="stat-item"><div class="stat-label">${tt('wtxid', 'Witness TXID')}</div><div class="stat-value" style="font-size:11px;word-break:break-all">${tx.wtxid}</div></div>` : ''}
      <div class="stat-item"><div class="stat-label">Version</div><div class="stat-value">${tx.version}</div></div>
      <div class="stat-item"><div class="stat-label">Size</div><div class="stat-value">${formatNumber(tx.size_bytes)} <span class="stat-unit">bytes</span></div></div>
      <div class="stat-item"><div class="stat-label">${tt('weight', 'Weight')}</div><div class="stat-value">${formatNumber(tx.weight)} <span class="stat-unit">WU</span></div></div>
      <div class="stat-item"><div class="stat-label">${tt('vbytes', 'Virtual Bytes')}</div><div class="stat-value">${formatNumber(tx.vbytes)} <span class="stat-unit">vB</span></div></div>
      <div class="stat-item"><div class="stat-label">${tt('fee', 'Fee')}</div><div class="stat-value">${formatSats(tx.fee_sats)}</div></div>
      <div class="stat-item"><div class="stat-label">${tt('fee_rate', 'Fee Rate')}</div><div class="stat-value">${tx.fee_rate_sat_vb.toFixed(2)} <span class="stat-unit">sat/vB</span></div></div>
      <div class="stat-item"><div class="stat-label">${tt('locktime', 'Locktime')}</div><div class="stat-value">${tx.locktime_type === 'none' ? 'None' : tx.locktime_type.replace('_', ' ')}<br><span class="stat-unit">${tx.locktime_value}</span></div></div>
      <div class="stat-item"><div class="stat-label">${tt('rbf', 'RBF')}</div><div class="stat-value" style="color:${tx.rbf_signaling ? 'var(--cyan)' : 'var(--text-muted)'}">${tx.rbf_signaling ? 'Yes' : 'No'}</div></div>
    </div>`;

  // SegWit Savings
  if (tx.segwit_savings) {
    const s = tx.segwit_savings;
    const maxW = Math.max(s.weight_actual, s.weight_if_legacy);
    const actualPct = (s.weight_actual / maxW * 100).toFixed(1);
    const legacyPct = (s.weight_if_legacy / maxW * 100).toFixed(1);
    c.innerHTML += `
      <div class="card fade-in" style="margin-bottom:24px">
        <div class="card-header"><span class="icon">📊</span><h2>${tt('savings', 'SegWit Discount Analysis')}</h2></div>
        <div class="savings-chart">
          <div class="savings-bar-container">
            <div class="savings-bar-label">Actual Weight (SegWit): ${formatNumber(s.weight_actual)} WU</div>
            <div class="savings-bar"><div class="savings-bar-fill actual" style="width:${actualPct}%">${formatNumber(s.weight_actual)}</div></div>
            <div class="savings-bar-label" style="margin-top:12px">Hypothetical Weight (Legacy): ${formatNumber(s.weight_if_legacy)} WU</div>
            <div class="savings-bar"><div class="savings-bar-fill legacy" style="width:${legacyPct}%">${formatNumber(s.weight_if_legacy)}</div></div>
            <div style="margin-top:12px;font-size:12px;color:var(--text-secondary)">
              Witness: ${formatNumber(s.witness_bytes)} bytes · Non-witness: ${formatNumber(s.non_witness_bytes)} bytes · Total: ${formatNumber(s.total_bytes)} bytes
            </div>
          </div>
          <div class="savings-pct">${s.savings_pct.toFixed(1)}%<span>weight saved</span></div>
        </div>
      </div>`;
  }

  // Technical Details (Inputs/Outputs Tables)
  c.innerHTML += renderTechnicalDetails(tx);

  window.scrollTo({ top: document.getElementById('txResult').offsetTop - 20, behavior: 'smooth' });
}

// ---- Flow Diagram ----
function renderFlowDiagram(tx) {
  let inputItems = '';
  tx.vin.forEach((v, i) => {
    inputItems += `
      <div class="flow-item">
        <div class="flow-label">${tt('input', 'Input')} #${i} · ${scriptBadge(v.script_type)}</div>
        <div class="flow-value" style="color:var(--green)">+ ${formatSats(v.prevout.value_sats)}</div>
        ${v.address ? `<div class="flow-addr">${truncHex(v.address, 14)}</div>` : ''}
      </div>`;
  });

  let outputItems = '';
  tx.vout.forEach((v, i) => {
    const isOpReturn = v.script_type === 'op_return';
    outputItems += `
      <div class="flow-item">
        <div class="flow-label">${tt('output', 'Output')} #${v.n} · ${scriptBadge(v.script_type)}</div>
        <div class="flow-value" style="color:${isOpReturn ? 'var(--red)' : 'var(--accent)'}">
          ${isOpReturn ? tt('op_return', 'DATA') : '- ' + formatSats(v.value_sats)}
        </div>
        ${v.address ? `<div class="flow-addr">${truncHex(v.address, 14)}</div>` : ''}
        ${isOpReturn && v.op_return_data_utf8 ? `<div class="flow-addr" style="color:var(--yellow)">"${v.op_return_data_utf8}"</div>` : ''}
      </div>`;
  });

  const arrows = `
    <div class="flow-arrows">
      ${tx.vin.map(() => '<div class="flow-arrow"><div class="flow-arrow-track"></div></div>').join('')}
    </div>`;

  return `
    <div class="flow-container fade-in">
      <div class="card-header"><span class="icon">🔀</span><h2>Transaction Flow</h2></div>
      <div class="flow-diagram">
        <div class="flow-column">
          <div class="flow-column-header">${tt('input', 'Inputs')} (${tx.vin.length})</div>
          ${inputItems}
        </div>
        ${arrows}
        <div class="flow-column">
          <div class="flow-column-header">${tt('output', 'Outputs')} (${tx.vout.length})</div>
          ${outputItems}
          <div class="fee-box">
            <div class="flow-label">${tt('fee', 'Miner Fee')}</div>
            <div class="flow-value">${formatSats(tx.fee_sats)}</div>
          </div>
        </div>
      </div>
    </div>`;
}

// ---- Technical Details ----
function renderTechnicalDetails(tx) {
  let vinRows = '';
  tx.vin.forEach((v, i) => {
    let extra = '';
    if (v.relative_timelock && v.relative_timelock.enabled) {
      extra += `<br><span style="color:var(--yellow)">⏱ ${tt('relative_timelock', 'Relative lock')}: ${v.relative_timelock.value} ${v.relative_timelock.type}</span>`;
    }
    if (v.witness_script_asm) {
      extra += `<br><span style="font-size:11px;color:var(--text-muted)">Witness Script: ${truncHex(v.witness_script_asm, 30)}</span>`;
    }
    vinRows += `<tr>
      <td>${i}</td>
      <td>${scriptBadge(v.script_type)}</td>
      <td class="break-all">${v.address || '<span style="color:var(--text-muted)">—</span>'}</td>
      <td>${formatSats(v.prevout.value_sats)}</td>
      <td>${v.sequence.toString(16).toUpperCase().padStart(8, '0')}</td>
      <td class="break-all" style="font-size:11px">${truncHex(v.txid, 10)}:${v.vout}${extra}</td>
    </tr>`;
  });

  let voutRows = '';
  tx.vout.forEach(v => {
    let extra = '';
    if (v.script_type === 'op_return') {
      extra += `<br><span style="font-size:11px;color:var(--yellow)">Data: ${truncHex(v.op_return_data_hex || '', 20)}</span>`;
      if (v.op_return_protocol && v.op_return_protocol !== 'unknown') {
        extra += ` <span class="badge" style="background:var(--yellow-bg);color:var(--yellow)">${v.op_return_protocol}</span>`;
      }
    }
    voutRows += `<tr>
      <td>${v.n}</td>
      <td>${scriptBadge(v.script_type)}</td>
      <td class="break-all">${v.address || '<span style="color:var(--text-muted)">—</span>'}</td>
      <td>${formatSats(v.value_sats)}</td>
      <td class="break-all" style="font-size:11px">${truncHex(v.script_pubkey_hex, 16)}${extra}</td>
    </tr>`;
  });

  return `
    <div class="details-section fade-in">
      <button class="details-toggle" onclick="toggleDetails(this)">
        <span class="arrow">▶</span> Show Technical Details (Hex / Scripts)
      </button>
      <div class="details-content">
        <h3 style="margin:16px 0 8px;font-size:14px">${tt('input', 'Inputs')} (${tx.vin.length})</h3>
        <div style="overflow-x:auto">
          <table class="detail-table">
            <thead><tr><th>#</th><th>Type</th><th>Address</th><th>Value</th><th>Sequence</th><th>Outpoint</th></tr></thead>
            <tbody>${vinRows}</tbody>
          </table>
        </div>

        <h3 style="margin:24px 0 8px;font-size:14px">${tt('output', 'Outputs')} (${tx.vout.length})</h3>
        <div style="overflow-x:auto">
          <table class="detail-table">
            <thead><tr><th>#</th><th>Type</th><th>Address</th><th>Value</th><th>Script</th></tr></thead>
            <tbody>${voutRows}</tbody>
          </table>
        </div>

        ${renderWitnessSection(tx)}
        ${renderScriptAsmSection(tx)}
      </div>
    </div>`;
}

function renderWitnessSection(tx) {
  if (!tx.segwit) return '';
  let items = '';
  tx.vin.forEach((v, i) => {
    if (v.witness && v.witness.length > 0) {
      items += `<div style="margin-bottom:12px"><strong>Input #${i}</strong> witness stack (${v.witness.length} items):`;
      v.witness.forEach((w, wi) => {
        items += `<div style="margin-left:12px;font-size:13px;color:var(--text-secondary);line-height:1.4">[${wi}] ${truncHex(w, 30) || '(empty)'}</div>`;
      });
      items += '</div>';
    }
  });
  if (!items) return '';
  return `<h3 style="margin:24px 0 8px;font-size:14px">Witness Data</h3><div style="background:var(--bg-glass);padding:12px;border-radius:var(--radius-sm);border:1px solid var(--border-color)">${items}</div>`;
}

function formatScriptAsm(asm) {
  if (!asm) return '(empty)';
  return asm.split(' ').map(token => {
    if (token.startsWith('OP_')) {
      return `<span class="op-trigger" style="color:var(--cyan);cursor:help;border-bottom:1px dotted var(--cyan)">${token}</span>`;
    }
    return token;
  }).join(' ');
}

function renderScriptAsmSection(tx) {
  let items = '';
  tx.vin.forEach((v, i) => {
    if (v.script_asm) {
      const purpose = SCRIPT_PURPOSE[v.script_type] || 'Input execution script.';
      items += `<div style="margin-bottom:16px">
        <strong>Input #${i} scriptSig:</strong> <span class="badge badge-${v.script_type}">${v.script_type}</span>
        <div style="font-size:13px;color:var(--text-primary);margin:6px 0">${purpose}</div>
        <div style="font-size:13px;color:var(--text-secondary);font-family:var(--font-mono);word-break:break-all;line-height:1.5">${formatScriptAsm(v.script_asm)}</div>
      </div>`;
    }
  });
  tx.vout.forEach(v => {
    const purpose = SCRIPT_PURPOSE[v.script_type] || 'Output locking script.';
    items += `<div style="margin-bottom:16px">
      <strong>Output #${v.n} scriptPubKey:</strong> <span class="badge badge-${v.script_type}">${v.script_type}</span>
      <div style="font-size:13px;color:var(--text-primary);margin:6px 0">${purpose}</div>
      <div style="font-size:13px;color:var(--text-secondary);font-family:var(--font-mono);word-break:break-all;line-height:1.5">${formatScriptAsm(v.script_asm)}</div>
    </div>`;
  });
  if (!items) return '';
  return `<h3 style="margin:24px 0 8px;font-size:14px">Script Disassembly & Purpose</h3><div style="background:var(--bg-glass);padding:12px;border-radius:var(--radius-sm);border:1px solid var(--border-color);max-height:400px;overflow-y:auto">${items}</div>`;
}

function toggleDetails(btn) {
  btn.classList.toggle('open');
  const content = btn.nextElementSibling;
  content.classList.toggle('open');
}

// ====================================================================
// RENDER BLOCK
// ====================================================================
function renderBlock(block) {
  document.getElementById('txResult').classList.remove('active');
  document.getElementById('blockResult').classList.add('active');
  const c = document.getElementById('blockResultContent');
  c.innerHTML = '';

  const h = block.block_header;
  const cb = block.coinbase;
  const st = block.block_stats;

  // Block Header Card
  c.innerHTML += `
    <div class="card fade-in" style="margin-bottom:24px">
      <div class="card-header"><span class="icon">📦</span><h2>Block Overview</h2></div>
      <div class="block-header-grid">
        <div class="stat-item"><div class="stat-label">${tt('block_hash', 'Block Hash')}</div><div class="stat-value" style="font-size:10px;word-break:break-all">${h.block_hash}</div></div>
        <div class="stat-item"><div class="stat-label">${tt('prev_block_hash', 'Previous Block')}</div><div class="stat-value" style="font-size:10px;word-break:break-all">${h.prev_block_hash}</div></div>
        <div class="stat-item"><div class="stat-label">${tt('merkle_root', 'Merkle Root')}</div><div class="stat-value" style="font-size:10px;word-break:break-all">${h.merkle_root} ${h.merkle_root_valid ? '<span style="color:var(--green)">✓ ' + tt('merkle_valid', 'Valid') + '</span>' : '<span style="color:var(--red)">✗ ' + tt('merkle_valid', 'Invalid') + '</span>'}</div></div>
        <div class="stat-item"><div class="stat-label">${tt('block_version', 'Version')}</div><div class="stat-value">${h.version}</div></div>
        <div class="stat-item"><div class="stat-label">${tt('block_timestamp', 'Timestamp')}</div><div class="stat-value" style="font-size:13px">${new Date(h.timestamp * 1000).toUTCString()}</div></div>
        <div class="stat-item"><div class="stat-label">${tt('bits', 'Bits')}</div><div class="stat-value" style="font-size:13px">${h.bits}</div></div>
        <div class="stat-item"><div class="stat-label">${tt('nonce', 'Nonce')}</div><div class="stat-value">${formatNumber(h.nonce)}</div></div>
      </div>
    </div>`;

  // Block Stats
  c.innerHTML += `
    <div class="stats-grid fade-in" style="margin-bottom:24px">
      <div class="stat-item"><div class="stat-label">${tt('tx_count', 'Transaction Count')}</div><div class="stat-value">${formatNumber(block.tx_count)}</div></div>
      <div class="stat-item"><div class="stat-label">${tt('total_fees', 'Total Fees')}</div><div class="stat-value">${formatSats(st.total_fees_sats)}</div></div>
      <div class="stat-item"><div class="stat-label">${tt('total_weight', 'Total Weight')}</div><div class="stat-value">${formatNumber(st.total_weight)} <span class="stat-unit">WU</span></div></div>
      <div class="stat-item"><div class="stat-label">${tt('avg_fee_rate', 'Avg Fee Rate')}</div><div class="stat-value">${st.avg_fee_rate_sat_vb.toFixed(2)} <span class="stat-unit">sat/vB</span></div></div>
      <div class="stat-item"><div class="stat-label">${tt('bip34_height', 'BIP34 Height')}</div><div class="stat-value">${formatNumber(cb.bip34_height)}</div></div>
      <div class="stat-item"><div class="stat-label">${tt('coinbase_output', 'Coinbase Output')}</div><div class="stat-value">${formatSats(cb.total_output_sats)}</div></div>
    </div>`;

  // Script Type Summary
  if (st.script_type_summary) {
    let typeHtml = '<div class="card fade-in" style="margin-bottom:24px"><div class="card-header"><span class="icon">📋</span><h2>' + tt('script_type_dist', 'Script Type Distribution') + '</h2></div><div class="type-summary">';
    const sorted = Object.entries(st.script_type_summary).sort(([, a], [, b]) => b - a);
    sorted.forEach(([type, count]) => {
      typeHtml += `<div class="type-summary-item">${scriptBadge(type)} <span class="count">${formatNumber(count)}</span></div>`;
    });
    typeHtml += '</div></div>';
    c.innerHTML += typeHtml;
  }

  // Transaction List
  if (block.transactions && block.transactions.length > 0) {
    let txListHtml = '<div class="card fade-in"><div class="card-header"><span class="icon">📑</span><h2>' + tt('block_tx', 'Transactions') + ' (' + block.transactions.length + ')</h2></div><div class="tx-list">';
    block.transactions.forEach((tx, i) => {
      const isCoinbase = i === 0;
      txListHtml += `
        <div class="tx-list-item" id="block-tx-${i}">
          <div class="tx-list-header" onclick="toggleBlockTx(${i})">
            <div class="tx-idx">${isCoinbase ? '₿' : i}</div>
            <div class="tx-id">${tx.txid}</div>
            ${!isCoinbase ? `<div class="tx-fee">${formatSats(tx.fee_sats)}</div>` : '<div class="tx-fee" style="color:var(--yellow)">' + tt('coinbase_tx', 'Coinbase') + '</div>'}
            <div class="expand-icon">▼</div>
          </div>
          <div class="tx-list-body" id="block-tx-body-${i}"></div>
        </div>`;
    });
    txListHtml += '</div></div>';
    c.innerHTML += txListHtml;

    // Store block data globally for expand
    window._blockTxData = block.transactions;
  }

  window.scrollTo({ top: document.getElementById('blockResult').offsetTop - 20, behavior: 'smooth' });
}

function toggleBlockTx(idx) {
  const item = document.getElementById('block-tx-' + idx);
  const body = document.getElementById('block-tx-body-' + idx);
  item.classList.toggle('expanded');
  if (item.classList.contains('expanded') && body.innerHTML === '') {
    const tx = window._blockTxData[idx];
    body.innerHTML = renderMiniTx(tx);
  }
}

function renderMiniTx(tx) {
  let html = '<div class="stats-grid" style="margin-bottom:12px">';
  html += `<div class="stat-item"><div class="stat-label">${tt('fee', 'Fee')}</div><div class="stat-value">${formatSats(tx.fee_sats)}</div></div>`;
  html += `<div class="stat-item"><div class="stat-label">${tt('fee_rate', 'Fee Rate')}</div><div class="stat-value">${tx.fee_rate_sat_vb.toFixed(2)} sat/vB</div></div>`;
  html += `<div class="stat-item"><div class="stat-label">${tt('weight', 'Weight')}</div><div class="stat-value">${formatNumber(tx.weight)} WU</div></div>`;
  html += `<div class="stat-item"><div class="stat-label">${tt('input', 'Inputs')}</div><div class="stat-value">${tx.vin.length}</div></div>`;
  html += `<div class="stat-item"><div class="stat-label">${tt('output', 'Outputs')}</div><div class="stat-value">${tx.vout.length}</div></div>`;
  html += `<div class="stat-item"><div class="stat-label">${tt('segwit', 'SegWit')}</div><div class="stat-value">${tx.segwit ? 'Yes' : 'No'}</div></div>`;
  html += '</div>';

  // Mini flow
  html += '<div style="display:flex;gap:16px;flex-wrap:wrap">';
  html += '<div style="flex:1;min-width:200px"><strong style="font-size:12px;color:var(--text-muted)">Inputs</strong>';
  tx.vin.forEach((v, i) => {
    html += `<div style="margin:4px 0;font-size:12px">#${i} ${scriptBadge(v.script_type)} ${v.address ? truncHex(v.address, 10) : ''} <span style="color:var(--green)">${formatSats(v.prevout.value_sats)}</span></div>`;
  });
  html += '</div>';

  html += '<div style="flex:1;min-width:200px"><strong style="font-size:12px;color:var(--text-muted)">Outputs</strong>';
  tx.vout.forEach(v => {
    html += `<div style="margin:4px 0;font-size:12px">#${v.n} ${scriptBadge(v.script_type)} ${v.address ? truncHex(v.address, 10) : ''} <span style="color:var(--accent)">${v.script_type === 'op_return' ? 'DATA' : formatSats(v.value_sats)}</span></div>`;
  });
  html += '</div></div>';

  // Warnings
  if (tx.warnings && tx.warnings.length > 0) {
    html += '<div style="margin-top:8px">';
    tx.warnings.forEach(w => {
      html += `<span class="badge warning-${w.code}" style="margin:2px;padding:4px 8px;font-size:10px">${warningIcon(w.code)} ${w.code}</span>`;
    });
    html += '</div>';
  }

  return html;
}
