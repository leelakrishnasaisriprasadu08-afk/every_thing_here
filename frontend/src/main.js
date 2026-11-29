import './styles.css';

const DEVICE_FP = 'hybridmind-web-workstation-01';
let accessToken = sessionStorage.getItem('hm_access_token') || '';
let modalMode = 'auth';

const toastEl = document.getElementById('toast');
let toastTimer;
function showToast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.remove('show'), 3200);
}

async function apiFetch(path, options = {}) {
  const headers = {
    'Content-Type': 'application/json',
    'X-Device-Fingerprint': DEVICE_FP,
    ...(options.headers || {}),
  };
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  const resp = await fetch(`/api${path}`, { ...options, headers });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.detail || `HTTP ${resp.status}`);
  return data;
}

const statusPill = document.getElementById('backendStatus');
(async () => {
  try {
    const h = await apiFetch('/health');
    statusPill.textContent = `Local API: ${h.status.toUpperCase()}`;
    statusPill.classList.add('online');
  } catch {
    statusPill.textContent = 'API Offline (start uvicorn)';
  }
})();

const items = Array.from(document.querySelectorAll('.acc-item'));
items.forEach((item) => {
  const trigger = item.querySelector('.acc-trigger');
  trigger.addEventListener('click', () => {
    const isOpen = item.getAttribute('data-open') === 'true';
    items.forEach((other) => {
      other.setAttribute('data-open', 'false');
      other.querySelector('.acc-trigger').setAttribute('aria-expanded', 'false');
    });
    if (!isOpen) {
      item.setAttribute('data-open', 'true');
      trigger.setAttribute('aria-expanded', 'true');
    }
  });
});

const searchInput = document.getElementById('faqSearch');
const noResults = document.getElementById('noResults');
searchInput.addEventListener('input', () => {
  const q = searchInput.value.trim().toLowerCase();
  let visibleCount = 0;
  items.forEach((item) => {
    const question = item.querySelector('.acc-trigger span').textContent.toLowerCase();
    const answer = item.querySelector('.acc-answer').textContent.toLowerCase();
    const match = !q || question.includes(q) || answer.includes(q);
    item.style.display = match ? '' : 'none';
    if (match) visibleCount += 1;
  });
  noResults.classList.toggle('visible', visibleCount === 0);
});

document.querySelectorAll('.category-card[data-target]').forEach((card) => {
  card.addEventListener('click', () => {
    const target = document.querySelector(card.dataset.target);
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
});

const menuBtn = document.getElementById('mobileMenuBtn');
const drawer = document.getElementById('mobileDrawer');
const backdrop = document.getElementById('drawerBackdrop');
function setDrawer(open) {
  drawer.classList.toggle('open', open);
  backdrop.classList.toggle('open', open);
  menuBtn.setAttribute('aria-expanded', String(open));
}
menuBtn.addEventListener('click', () => setDrawer(!drawer.classList.contains('open')));
backdrop.addEventListener('click', () => setDrawer(false));

const modalBackdrop = document.getElementById('modalBackdrop');
const modalTitle = document.getElementById('modalTitle');
const modalBody = document.getElementById('modalBody');
const modalForm = document.getElementById('modalForm');
const authEmail = document.getElementById('authEmail');
const authPassword = document.getElementById('authPassword');
const authTotp = document.getElementById('authTotp');

function openModal(mode) {
  setDrawer(false);
  modalMode = mode;
  if (mode === 'auth') {
    modalTitle.textContent = 'Multi-Step Login (Step 1 + MFA)';
    modalBody.textContent = 'Enter email, passphrase, and 6-digit TOTP to authenticate.';
    authEmail.style.display = '';
    authTotp.style.display = '';
  } else {
    modalTitle.textContent = 'Unlock Blind Vault in RAM';
    modalBody.textContent = 'Derives Master Vault Key (MVK) in RAM only. Never stored on disk.';
    authEmail.style.display = 'none';
    authTotp.style.display = 'none';
  }
  modalBackdrop.classList.add('open');
}

function closeModal() { modalBackdrop.classList.remove('open'); }

document.getElementById('openAuthBtn').addEventListener('click', () => openModal('auth'));
document.getElementById('mobileAuthBtn').addEventListener('click', () => openModal('auth'));
document.getElementById('openVaultBtn').addEventListener('click', () => openModal('vault'));
document.getElementById('mobileVaultBtn').addEventListener('click', () => openModal('vault'));
document.getElementById('modalClose').addEventListener('click', closeModal);
modalBackdrop.addEventListener('click', (e) => { if (e.target === modalBackdrop) closeModal(); });

modalForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    if (modalMode === 'auth') {
      const s1 = await apiFetch('/auth/login/step1', {
        method: 'POST',
        body: JSON.stringify({ email: authEmail.value, password: authPassword.value, device_fingerprint: DEVICE_FP }),
      });
      const s2 = await apiFetch('/auth/login/step2-mfa', {
        method: 'POST',
        body: JSON.stringify({ pre_auth_token: s1.pre_auth_token, totp_code: authTotp.value, device_fingerprint: DEVICE_FP }),
      });
      if (s2.access_token) {
        accessToken = s2.access_token;
        sessionStorage.setItem('hm_access_token', accessToken);
        showToast('Authenticated! Now unlock Vault.');
        refreshVaultAndGraph();
      } else {
        showToast(s2.message || 'Device approval required.');
      }
    } else {
      await apiFetch('/vault/unlock', { method: 'POST', body: JSON.stringify({ password: authPassword.value }) });
      showToast('Vault unlocked in RAM.');
      refreshVaultAndGraph();
    }
    closeModal();
    modalForm.reset();
  } catch (err) {
    showToast(`Error: ${err.message}`);
  }
});

async function refreshVaultAndGraph() {
  if (!accessToken) return;
  try {
    const [keys, graph] = await Promise.all([apiFetch('/vault/keys'), apiFetch('/vault/cost-graph')]);
    document.getElementById('statSpent').textContent = `$${graph.total_spent_usd.toFixed(4)}`;
    document.getElementById('statCap').textContent = `$${graph.total_cap_usd.toFixed(2)}`;
    document.getElementById('statUtil').textContent = `${graph.utilization_pct}%`;

    const barsEl = document.getElementById('costGraphBars');
    if (graph.by_provider.length === 0) {
      barsEl.innerHTML = '<p class="muted-note">No API spend recorded yet.</p>';
    } else {
      barsEl.innerHTML = graph.by_provider
        .map((p) => {
          const pct = graph.total_cap_usd > 0 ? Math.min(100, (p.spent_usd / graph.total_cap_usd) * 100) : 0;
          return `<div class="graph-row"><span class="graph-label">${p.provider}</span><div class="graph-track"><div class="graph-fill" style="width:${pct}%"></div></div><span>$${p.spent_usd.toFixed(4)}</span></div>`;
        })
        .join('');
    }

    const listEl = document.getElementById('vaultKeysList');
    listEl.innerHTML = keys
      .map((k) => `<div class="key-row"><span><strong>${k.label}</strong> (${k.provider}) · <code>${k.key_masked}</code></span><button type="button" class="btn-mini" data-del-key="${k.id}">Delete</button></div>`)
      .join('');

    listEl.querySelectorAll('[data-del-key]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const totp = prompt('Enter fresh 6-digit TOTP to delete key:');
        if (!totp) return;
        try {
          await apiFetch(`/vault/keys/${btn.dataset.delKey}`, { method: 'DELETE', headers: { 'X-TOTP-Code': totp } });
          showToast('Key deleted.');
          refreshVaultAndGraph();
        } catch (err) {
          showToast(err.message);
        }
      });
    });
  } catch (err) {
    showToast(err.message);
  }
}

document.getElementById('refreshVaultBtn').addEventListener('click', refreshVaultAndGraph);
document.getElementById('addKeyForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await apiFetch('/vault/keys', {
      method: 'POST',
      body: JSON.stringify({
        provider: document.getElementById('keyProvider').value,
        label: document.getElementById('keyLabel').value,
        raw_api_key: document.getElementById('keyRaw').value,
        monthly_cap_usd: parseFloat(document.getElementById('keyCap').value),
        totp_code: document.getElementById('keyTotp').value,
        allowed_container_ids: [],
      }),
    });
    e.target.reset();
    showToast('Blind key encrypted & stored.');
    refreshVaultAndGraph();
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('loadTemplatesBtn').addEventListener('click', async () => {
  try {
    const t = await apiFetch('/containers/templates');
    showToast(`Templates: ${Object.keys(t).join(', ')}`);
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('createContainerForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const provider = document.getElementById('ctrProvider').value;
  try {
    const res = await apiFetch('/containers', {
      method: 'POST',
      body: JSON.stringify({
        container_id: document.getElementById('ctrId').value,
        display_name: document.getElementById('ctrId').value,
        provider,
        model_name: document.getElementById('ctrModel').value,
        is_local: provider === 'ollama',
        privacy_level: document.getElementById('ctrPrivacy').value,
      }),
    });
    showToast(`Container '${res.id}' created (${res.container_mode}).`);
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('submitInstructionForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const card = await apiFetch('/containers/instructions', {
      method: 'POST',
      body: JSON.stringify({
        container_id: document.getElementById('instCtrId').value,
        requirements_text: document.getElementById('instReqs').value,
        instruction_text: document.getElementById('instPrompt').value,
        data_quality: document.getElementById('instQuality').value,
        data_value: document.getElementById('instValue').value,
      }),
    });
    const box = document.getElementById('studyCardBox');
    box.classList.add('visible');
    box.innerHTML = `<strong>Study Card · Mode: <code>${card.recommended_mode}</code></strong><div>Redactions: ${card.redactions_count} | Sanitized: ${card.sanitized_instruction}</div><button type="button" class="btn-trade btn-inline" id="approveInstBtn">Mark Studied &amp; Execute</button>`;
    document.getElementById('approveInstBtn').addEventListener('click', async () => {
      try {
        const execRes = await apiFetch(`/containers/instructions/${card.instruction_id}/approve`, {
          method: 'POST',
          body: JSON.stringify({ studied_confirmed: true, approved: true }),
        });
        box.innerHTML += `<div><strong>Status:</strong> ${execRes.status}<br/>${execRes.output_text || execRes.error_message || ''}</div>`;
      } catch (err) {
        showToast(err.message);
      }
    });
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('planWorkForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const cids = document.getElementById('workContainers').value.split(',').map((s) => s.trim()).filter(Boolean);
  const kws = document.getElementById('workKeywords').value.split(',').map((s) => s.trim()).filter(Boolean);
  try {
    const plan = await apiFetch('/orchestrator/works/plan', {
      method: 'POST',
      body: JSON.stringify({
        title: document.getElementById('workTitle').value,
        goal_text: document.getElementById('workExpected').value,
        assigned_container_ids: cids,
        steps: [{ step_name: 'Step 1', preferred_container_id: cids[0], prompt: document.getElementById('workPrompt').value }],
        expected_output: {
          expected_output_summary: document.getElementById('workExpected').value,
          expected_format: 'markdown',
          required_keywords: kws,
          min_length_chars: 20,
        },
      }),
    });
    const box = document.getElementById('comparedBox');
    box.classList.add('visible');
    box.innerHTML = `<strong>Status: ${plan.status}</strong><div>Expected: ${plan.expected_output.expected_output_summary}</div><button type="button" class="btn-trade btn-inline" id="confirmWorkBtn">Confirm Expected &amp; Run</button>`;
    document.getElementById('confirmWorkBtn').addEventListener('click', async () => {
      try {
        const runRes = await apiFetch(`/orchestrator/works/${plan.work_id}/confirm-and-run`, {
          method: 'POST',
          body: JSON.stringify({ expected_confirmed: true }),
        });
        const cmp = runRes.comparison_report;
        box.innerHTML += `<div><strong>Verdict:</strong> ${cmp.comparison_verdict} (${cmp.match_score}/100) · Failovers: ${runRes.failover_events.length}</div>`;
      } catch (err) {
        showToast(err.message);
      }
    });
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('verifierScanForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const rep = await apiFetch('/verifier/scan', { method: 'POST', body: JSON.stringify({ text: document.getElementById('scanText').value }) });
    const box = document.getElementById('verifierBox');
    box.classList.add('visible');
    box.innerHTML = `<strong>Verdict: ${rep.verdict} (${rep.score}/100)</strong><div>Findings: ${rep.findings.length}</div>`;
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('backupExportForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const b = await apiFetch('/backup/export-encrypted', { method: 'POST', body: JSON.stringify({ backup_passphrase: document.getElementById('backupPass').value }) });
    const box = document.getElementById('backupBox');
    box.classList.add('visible');
    box.innerHTML = `<strong>Encrypted Bundle Ready</strong><div>Containers: ${b.containers_count} | Encrypted Keys: ${b.encrypted_keys_count}</div>`;
  } catch (err) {
    showToast(err.message);
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') { setDrawer(false); closeModal(); }
});

const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
let started = false;
function clearPending() { document.body.classList.remove('intro-pending'); }
function runEntrance() {
  if (started) return;
  started = true;
  if (prefersReduced || typeof Element.prototype.animate !== 'function') { clearPending(); return; }
  const ease = 'cubic-bezier(0.22, 1, 0.36, 1)';
  const reveal = (selector, keyframes, options) => {
    document.querySelectorAll(selector).forEach((el, idx) => {
      const delay = typeof options.delay === 'function' ? options.delay(idx) : (options.delay || 0);
      el.animate(keyframes, { duration: options.duration, delay, easing: ease, fill: 'both' });
    });
  };
  clearPending();
  reveal('.anim-nav-brand, .anim-nav-links, .anim-nav-actions', [{ opacity: 0, transform: 'translateY(-8px)' }, { opacity: 1, transform: 'translateY(0)' }], { duration: 600, delay: (i) => i * 80 });
  reveal('.anim-tag', [{ opacity: 0, transform: 'translateY(10px) scale(0.92)' }, { opacity: 1, transform: 'translateY(0) scale(1)' }], { duration: 480, delay: 320 });
  reveal('.anim-headline', [{ opacity: 0, transform: 'translateY(18px)' }, { opacity: 1, transform: 'translateY(0)' }], { duration: 620, delay: 480 });
  reveal('.anim-lede', [{ opacity: 0, transform: 'translateY(14px)' }, { opacity: 1, transform: 'translateY(0)' }], { duration: 540, delay: 680 });
  reveal('.anim-cta', [{ opacity: 0, transform: 'translateY(12px)' }, { opacity: 1, transform: 'translateY(0)' }], { duration: 500, delay: 840 });
  reveal('.anim-search', [{ opacity: 0, transform: 'translateY(16px)' }, { opacity: 1, transform: 'translateY(0)' }], { duration: 560, delay: 1020 });
  reveal('.anim-cat', [{ opacity: 0, transform: 'translateY(14px)' }, { opacity: 1, transform: 'translateY(0)' }], { duration: 520, delay: (i) => 1220 + i * 85 });
}
setTimeout(() => { if (!started) clearPending(); }, 3800);
const fallbackTimer = setTimeout(runEntrance, 500);
if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(() => { clearTimeout(fallbackTimer); runEntrance(); });
}
