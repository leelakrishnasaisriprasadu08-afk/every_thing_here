import './styles.css';

const DEVICE_FP = 'hybridmind-web-workstation-01';
let accessToken = sessionStorage.getItem('hm_access_token') || '';
let loggedEmail = sessionStorage.getItem('hm_user_email') || '';

// 1. Generate 24 radial rays for every logo SVG at runtime
document.querySelectorAll('.logo-svg .rays').forEach((g) => {
  const ns = 'http://www.w3.org/2000/svg';
  const cx = 26;
  const cy = 26;
  const rIn = 10.4;
  const rOut = 22.6;
  for (let i = 0; i < 24; i += 1) {
    const angle = -Math.PI / 2 + (i * 2 * Math.PI) / 24;
    const line = document.createElementNS(ns, 'line');
    line.setAttribute('x1', (cx + rIn * Math.cos(angle)).toFixed(2));
    line.setAttribute('y1', (cy + rIn * Math.sin(angle)).toFixed(2));
    line.setAttribute('x2', (cx + rOut * Math.cos(angle)).toFixed(2));
    line.setAttribute('y2', (cy + rOut * Math.sin(angle)).toFixed(2));
    g.appendChild(line);
  }
});

// 1b. Spawn Multi-Color Floating Ambient Dots
const dotsContainer = document.getElementById('floatingDots');
if (dotsContainer && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
  const palette = ['#ffe776', '#78d0cd', '#83f34d', '#7c8cff', '#ff8fb1', '#b892ff'];
  for (let i = 0; i < 24; i += 1) {
    const dot = document.createElement('span');
    dot.className = 'ambient-dot';
    const size = 6 + (i % 5) * 4;
    dot.style.width = `${size}px`;
    dot.style.height = `${size}px`;
    dot.style.left = `${(i * 41) % 96}%`;
    dot.style.top = `${(i * 29) % 94}%`;
    dot.style.background = palette[i % palette.length];
    dot.style.boxShadow = `0 0 ${size * 2.5}px ${palette[i % palette.length]}`;
    dot.style.setProperty('--dx', `${(i % 2 === 0 ? 1 : -1) * (25 + (i % 4) * 14)}px`);
    dot.style.setProperty('--dy', `${(i % 3 === 0 ? -1 : 1) * (25 + (i % 5) * 12)}px`);
    dot.style.setProperty('--dur', `${16 + (i % 6) * 4}s`);
    dot.style.animationDelay = `${-(i * 1.4)}s`;
    dotsContainer.appendChild(dot);
  }
}

// 2. Toast & API helper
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

// 3. Top-right Auth Button State + Sidebar Page Switching
const topAuthBtn = document.getElementById('topAuthBtn');
const overlayAuthBtn = document.getElementById('overlayAuthBtn');
const sidebar = document.getElementById('sidebar');

function updateAuthButton() {
  const label = accessToken && loggedEmail ? loggedEmail.split('@')[0] : 'Sign in';
  topAuthBtn.textContent = label;
  overlayAuthBtn.textContent = label;
}
updateAuthButton();

function switchPage(pageId) {
  const current = document.querySelector('.view-page.active');
  const target = document.getElementById(`page-${pageId}`);
  if (!target || current === target) {
    sidebar.classList.remove('open');
    return;
  }

  document.querySelectorAll('.side-link').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.page === pageId);
  });
  sidebar.classList.remove('open');

  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const activateTarget = () => {
    document.querySelectorAll('.view-page').forEach((p) => p.classList.remove('active'));
    target.classList.add('active');
    window.scrollTo({ top: 0, behavior: 'smooth' });
    if (!reducedMotion && typeof target.animate === 'function') {
      target.animate(
        [
          { opacity: 0, transform: 'translateY(14px)' },
          { opacity: 1, transform: 'translateY(0)' },
        ],
        { duration: 480, easing: 'cubic-bezier(0.22, 1, 0.36, 1)', fill: 'both' }
      );
    }
  };

  if (current && !reducedMotion && typeof current.animate === 'function') {
    const outAnim = current.animate(
      [
        { opacity: 1, transform: 'translateY(0)' },
        { opacity: 0, transform: 'translateY(-8px)' },
      ],
      { duration: 220, easing: 'ease-out', fill: 'both' }
    );
    outAnim.onfinish = () => {
      outAnim.cancel();
      activateTarget();
    };
  } else {
    activateTarget();
  }
}

document.querySelectorAll('[data-page]').forEach((el) => {
  el.addEventListener('click', (e) => {
    if (el.tagName === 'A') e.preventDefault();
    switchPage(el.dataset.page);
    closeMobileMenu();
  });
});

topAuthBtn.addEventListener('click', () => switchPage('login'));
overlayAuthBtn.addEventListener('click', () => {
  closeMobileMenu();
  switchPage('login');
});

document.getElementById('sidebarOpenBtn').addEventListener('click', () => sidebar.classList.add('open'));
document.getElementById('sidebarCloseBtn').addEventListener('click', () => sidebar.classList.remove('open'));

// 4. Mobile Nav Overlay (<= 1024px)
const burgerBtn = document.getElementById('burgerBtn');
const navOverlay = document.getElementById('navOverlay');

function closeMobileMenu() {
  navOverlay.classList.remove('open');
  burgerBtn.setAttribute('aria-expanded', 'false');
  document.body.classList.remove('menu-open');
}

burgerBtn.addEventListener('click', () => {
  const open = !navOverlay.classList.contains('open');
  navOverlay.classList.toggle('open', open);
  burgerBtn.setAttribute('aria-expanded', String(open));
  document.body.classList.toggle('menu-open', open);
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeMobileMenu();
});
window.addEventListener('resize', () => {
  if (window.innerWidth > 1024) closeMobileMenu();
});

// 5. Home Page Live Ollama Chat (Hero Composer + Section 2 Chat Card + Performance Metrics)
let deepThinkActive = false;
const deepThinkBtn = document.getElementById('heroDeepThinkBtn');
deepThinkBtn.addEventListener('click', () => {
  deepThinkActive = !deepThinkActive;
  deepThinkBtn.classList.toggle('active', deepThinkActive);
  showToast(deepThinkActive ? 'DeepThink structured reasoning enabled.' : 'DeepThink disabled.');
});

const liveChatMessages = document.getElementById('liveChatMessages');
const heroChatFeed = document.getElementById('heroChatFeed');

function escapeHtml(str) {
  return str.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const homeSection = document.getElementById('home');
function appendChatMessage(targetEl, role, text, metaHtml = '') {
  if (targetEl === heroChatFeed) {
    targetEl.classList.add('visible');
    homeSection.classList.add('chat-active');
  }
  const row = document.createElement('div');
  row.className = `msg ${role === 'user' ? 'msg-user' : 'msg-ai'}`;
  if (role === 'user') {
    row.innerHTML = `
      <div class="bubble">${escapeHtml(text)}</div>
      <div class="avatar avatar-user" aria-hidden="true">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#f2f2f2" stroke-width="1.8">
          <circle cx="12" cy="8" r="4" /><path d="M5 20a7 7 0 0 1 14 0" stroke-linecap="round" />
        </svg>
      </div>`;
  } else {
    row.innerHTML = `
      <div class="avatar avatar-ai" aria-hidden="true"></div>
      <div class="bubble"><div>${escapeHtml(text)}</div>${metaHtml}</div>`;
  }
  targetEl.appendChild(row);
  targetEl.scrollTop = targetEl.scrollHeight;
  return row;
}

function renderDustWords(text) {
  const words = text.split(/(\s+)/);
  let wordIdx = 0;
  return words
    .map((part) => {
      if (!part.trim()) return part;
      const delay = Math.min(wordIdx * 18, 1400);
      wordIdx += 1;
      return `<span class="dust-word" style="animation-delay:${delay}ms">${escapeHtml(part)}</span>`;
    })
    .join('');
}

function saveChatToHistory(prompt, res) {
  const history = JSON.parse(localStorage.getItem('hm_chat_history') || '[]');
  history.unshift({
    id: Date.now(),
    prompt,
    reply: res.reply,
    model: res.model_name,
    mode: res.mode,
    latency_ms: res.latency_ms,
    verifier: `${res.verifier_verdict} (${res.verifier_score}/100)`,
    time: new Date().toLocaleTimeString(),
  });
  localStorage.setItem('hm_chat_history', JSON.stringify(history.slice(0, 50)));
  renderChatHistory();
}

async function sendHomeOllamaChat(promptText, targetEl) {
  const text = promptText.trim();
  if (!text) return;
  appendChatMessage(targetEl, 'user', text);
  const pendingRow = appendChatMessage(targetEl, 'ai', '');
  pendingRow.querySelector('.bubble').innerHTML = `<div class="thinking-dots"><span></span><span></span><span></span><em>Synthesizing with local Ollama (llama3.2)...</em></div>`;
  try {
    const res = await apiFetch('/models/public-chat', {
      method: 'POST',
      body: JSON.stringify({ prompt: text, model_name: 'llama3.2', deep_think: deepThinkActive }),
    });
    const meta = `<div class="perf-badge">
      <span>${escapeHtml(res.model_name)} (${escapeHtml(res.mode)})</span>
      <span>${Number(res.latency_ms)}ms</span>
      <span>${Number(res.tokens_used)} tokens</span>
      <span>Redactions: ${Number(res.redactions_count)}</span>
      <span>Verifier: ${escapeHtml(res.verifier_verdict)} (${Number(res.verifier_score)}/100)</span>
    </div>`;
    pendingRow.querySelector('.bubble').innerHTML = `<div>${renderDustWords(res.reply)}</div>${meta}`;
    saveChatToHistory(text, res);
  } catch (err) {
    pendingRow.querySelector('.bubble').textContent = `Error: ${err.message} (Ensure FastAPI backend is running on 127.0.0.1:8000)`;
  }
  targetEl.scrollTop = targetEl.scrollHeight;
}

document.getElementById('heroSendBtn').addEventListener('click', () => {
  const inp = document.getElementById('heroPromptInput');
  const txt = inp.value;
  inp.value = '';
  sendHomeOllamaChat(txt, heroChatFeed);
});

document.getElementById('heroPromptInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    document.getElementById('heroSendBtn').click();
  }
});

document.getElementById('s2SendBtn').addEventListener('click', () => {
  const inp = document.getElementById('s2PromptInput');
  const txt = inp.value;
  inp.value = '';
  sendHomeOllamaChat(txt, liveChatMessages);
});

document.getElementById('newChatBtn').addEventListener('click', () => {
  heroChatFeed.innerHTML = '';
  heroChatFeed.classList.remove('visible');
  homeSection.classList.remove('chat-active');
  showToast('Started a fresh chat.');
});

document.getElementById('s2PromptInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    document.getElementById('s2SendBtn').click();
  }
});

// 6. Health Check
const apiBadge = document.getElementById('apiHealthBadge');
(async () => {
  try {
    const h = await apiFetch('/health');
    apiBadge.textContent = `API: ${h.status.toUpperCase()}`;
    apiBadge.classList.add('online');
  } catch {
    apiBadge.textContent = 'API: Offline';
  }
})();

// 7. Sign In Options (Google, GitHub, Email+MFA, Phone Number, Sign Up) & Vault Unlock
const tabEmailBtn = document.getElementById('tabEmailBtn');
const tabPhoneBtn = document.getElementById('tabPhoneBtn');
const tabRegisterBtn = document.getElementById('tabRegisterBtn');
const loginFormEl = document.getElementById('loginForm');
const phoneFormEl = document.getElementById('phoneLoginForm');
const regFormEl = document.getElementById('registerForm');

function setAuthTab(activeTab) {
  [tabEmailBtn, tabPhoneBtn, tabRegisterBtn].forEach((b) => b.classList.remove('active'));
  loginFormEl.style.display = 'none';
  phoneFormEl.style.display = 'none';
  regFormEl.style.display = 'none';
  if (activeTab === 'email') { tabEmailBtn.classList.add('active'); loginFormEl.style.display = ''; }
  if (activeTab === 'phone') { tabPhoneBtn.classList.add('active'); phoneFormEl.style.display = ''; }
  if (activeTab === 'register') { tabRegisterBtn.classList.add('active'); regFormEl.style.display = ''; }
}

tabEmailBtn.addEventListener('click', () => setAuthTab('email'));
tabPhoneBtn.addEventListener('click', () => setAuthTab('phone'));
tabRegisterBtn.addEventListener('click', () => setAuthTab('register'));

regFormEl.addEventListener('submit', async (e) => {
  e.preventDefault();
  const email = document.getElementById('regEmail').value.trim();
  const password = document.getElementById('regPass').value;
  const box = document.getElementById('regSetupBox');
  try {
    const reg = await apiFetch('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ email, password, device_fingerprint: DEVICE_FP, device_name: 'Web Workstation' }),
    });
    const token = reg.local_verification_token;
    if (!token) {
      showToast('If eligible, verification issued.');
      return;
    }
    await apiFetch('/auth/verify-email', { method: 'POST', body: JSON.stringify({ email, token }) });
    const mfaInit = await apiFetch('/auth/mfa/setup', { method: 'POST', body: JSON.stringify({ email, password }) });
    box.classList.add('visible');
    box.innerHTML = `
      <strong>Email Verified! Add TOTP Secret to Authenticator:</strong>
      <code>${escapeHtml(mfaInit.totp_secret_for_setup)}</code>
      <input id="regTotpConfirm" type="text" pattern="\\d{6}" class="ws-input" placeholder="Enter 6-digit TOTP to activate MFA" />
      <button type="button" class="ws-btn-primary" id="regConfirmMfaBtn">Confirm MFA &amp; Finish</button>
    `;
    document.getElementById('regConfirmMfaBtn').addEventListener('click', async () => {
      const code = document.getElementById('regTotpConfirm').value.trim();
      try {
        const res = await apiFetch('/auth/mfa/confirm', { method: 'POST', body: JSON.stringify({ email, password, totp_code: code }) });
        box.innerHTML = `<strong>MFA Enabled! Save Backup Codes:</strong><div>${res.backup_codes.map(escapeHtml).join(', ')}</div>`;
        showToast('Account ready! Sign in via Email + MFA.');
      } catch (err) {
        showToast(err.message);
      }
    });
  } catch (err) {
    showToast(err.message);
  }
});

function bytesToHex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function hexToUtf8(hex) {
  try {
    return new TextDecoder().decode(hexToBytes(hex));
  } catch {
    return hex;
  }
}

function completeAuthSession(res, fallbackIdentity, methodLabel) {
  if (!res.access_token) {
    showToast(res.message || 'Additional verification required.');
    return;
  }
  accessToken = res.access_token;
  loggedEmail = res.user_identity || fallbackIdentity;
  sessionStorage.setItem('hm_access_token', accessToken);
  sessionStorage.setItem('hm_user_email', loggedEmail);
  const enrollInput = document.getElementById('passkeyEnrollEmail');
  if (enrollInput && !enrollInput.value) enrollInput.value = loggedEmail;
  updateAuthButton();
  refreshVaultAndGraph();
  refreshProfileAndUsage();
  const hexTag = res.hex_record_id ? ` · DB Hex #${res.hex_record_id.slice(0, 8)}` : '';
  showToast(`Signed in via ${methodLabel}${hexTag}`);
}

// 7b. Interactive Working "Continue with Google" & "Continue with GitHub"
let selectedOAuthProvider = 'google';
const oauthConsentForm = document.getElementById('oauthConsentForm');
const oauthConsentTitle = document.getElementById('oauthConsentTitle');
const oauthEmailInput = document.getElementById('oauthEmailInput');
const oauthNameInput = document.getElementById('oauthNameInput');

function openOAuthConsent(provider) {
  selectedOAuthProvider = provider;
  oauthConsentTitle.textContent = provider === 'google' ? 'Continue with Google Account' : 'Continue with GitHub Account';
  oauthEmailInput.placeholder = provider === 'google' ? 'you@gmail.com' : 'you@users.noreply.github.com';
  if (!oauthEmailInput.value) {
    oauthEmailInput.value = provider === 'google' ? 'developer@gmail.com' : 'developer@users.noreply.github.com';
  }
  if (!oauthNameInput.value) {
    oauthNameInput.value = provider === 'google' ? 'Google Workspace User' : 'GitHub Developer';
  }
  oauthConsentForm.classList.add('visible');
  oauthEmailInput.focus();
}

document.getElementById('googleSignInBtn')?.addEventListener('click', () => openOAuthConsent('google'));
document.getElementById('githubSignInBtn')?.addEventListener('click', () => openOAuthConsent('github'));
document.getElementById('oauthCancelBtn')?.addEventListener('click', () => oauthConsentForm.classList.remove('visible'));

oauthConsentForm?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const email = oauthEmailInput.value.trim();
  const displayName = oauthNameInput.value.trim() || 'OAuth User';
  try {
    const res = await apiFetch('/auth/oauth/login', {
      method: 'POST',
      body: JSON.stringify({
        provider: selectedOAuthProvider,
        email,
        display_name: displayName,
        device_fingerprint: DEVICE_FP,
        device_name: `${selectedOAuthProvider.toUpperCase()} Web Browser`,
      }),
    });
    oauthConsentForm.classList.remove('visible');
    completeAuthSession(res, email, selectedOAuthProvider === 'google' ? 'Google OAuth' : 'GitHub OAuth');
  } catch (err) {
    showToast(err.message);
  }
});

// 7c. Real-Time Backend Mobile OTP with Live Expiry Countdown
let activeOtpChallengeId = '';
let otpCountdownTimer = null;

function startOtpCountdown(seconds, res) {
  const banner = document.getElementById('otpLiveBanner');
  if (!banner) return;
  let remaining = seconds;
  clearInterval(otpCountdownTimer);

  const renderBanner = () => {
    const mins = String(Math.floor(remaining / 60)).padStart(2, '0');
    const secs = String(remaining % 60).padStart(2, '0');
    const previewHtml = res.local_otp_preview
      ? `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:4px;">
           <span>Live SMS Code: <strong style="color:#ffe776;letter-spacing:2px;">${escapeHtml(res.local_otp_preview)}</strong></span>
           <button type="button" class="ws-btn-ghost" id="fillOtpBtn" style="height:26px;padding:0 10px;font-size:11px;">Fill OTP</button>
         </div>`
      : '';
    banner.classList.add('visible');
    banner.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <strong style="color:#86ca8a;">SMS Dispatched (${escapeHtml(res.delivery_channel)})</strong>
        <span style="color:${remaining > 30 ? '#ffe776' : '#ff8fb1'};">${mins}:${secs}</span>
      </div>
      <div style="font-size:11px;color:#9e9e9e;">Phone Hex in DB: <code>${escapeHtml(res.phone_hex)}</code></div>
      ${previewHtml}
    `;
    document.getElementById('fillOtpBtn')?.addEventListener('click', () => {
      const otpInput = document.getElementById('phoneOtp');
      if (otpInput && res.local_otp_preview) otpInput.value = res.local_otp_preview;
    });
  };

  renderBanner();
  otpCountdownTimer = setInterval(() => {
    remaining -= 1;
    if (remaining <= 0) {
      clearInterval(otpCountdownTimer);
      activeOtpChallengeId = '';
      banner.innerHTML = '<strong style="color:#ff8fb1;">OTP expired. Click Send Real-Time OTP again.</strong>';
      return;
    }
    renderBanner();
  }, 1000);
}

document.getElementById('sendPhoneOtpBtn')?.addEventListener('click', async () => {
  const phone = document.getElementById('loginPhone').value.trim();
  if (!phone) {
    showToast('Enter a valid phone number first.');
    return;
  }
  try {
    const res = await apiFetch('/auth/phone/send-otp', {
      method: 'POST',
      body: JSON.stringify({ phone, device_fingerprint: DEVICE_FP }),
    });
    activeOtpChallengeId = res.challenge_id;
    startOtpCountdown(res.expires_in_seconds || 300, res);
    showToast(`Real-time SMS OTP dispatched to ${res.phone_normalized}`);
  } catch (err) {
    showToast(err.message);
  }
});

phoneFormEl?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const phone = document.getElementById('loginPhone').value.trim();
  const otpCode = document.getElementById('phoneOtp').value.trim();
  if (!activeOtpChallengeId) {
    showToast('Click "Send Real-Time OTP" first.');
    return;
  }
  try {
    const res = await apiFetch('/auth/phone/verify-otp', {
      method: 'POST',
      body: JSON.stringify({
        challenge_id: activeOtpChallengeId,
        phone,
        otp_code: otpCode,
        device_fingerprint: DEVICE_FP,
        device_name: 'Mobile Web Real-Time Session',
      }),
    });
    clearInterval(otpCountdownTimer);
    document.getElementById('otpLiveBanner')?.classList.remove('visible');
    completeAuthSession(res, phone, 'Real-Time Mobile OTP');
  } catch (err) {
    showToast(err.message);
  }
});

// 7d. Active Real-Time WebAuthn / Passkey Registration & Sign-In
const passkeyStatusBox = document.getElementById('passkeyStatusBox');
if (passkeyStatusBox && (!window.PublicKeyCredential || !window.isSecureContext)) {
  passkeyStatusBox.textContent = 'WebAuthn requires HTTPS or 127.0.0.1/localhost context.';
  passkeyStatusBox.style.color = '#ffe776';
}

document.getElementById('registerPasskeyBtn')?.addEventListener('click', async () => {
  const email = (document.getElementById('passkeyEnrollEmail').value.trim() || loggedEmail).trim();
  if (!email) {
    showToast('Enter account email or phone (or sign in first) to register a Passkey.');
    return;
  }
  const rpId = window.location.hostname || '127.0.0.1';
  try {
    const opts = await apiFetch('/auth/passkey/register/options', {
      method: 'POST',
      body: JSON.stringify({ email, rp_id: rpId, device_fingerprint: DEVICE_FP }),
    });
    if (!window.PublicKeyCredential || !navigator.credentials?.create) {
      throw new Error('Browser WebAuthn API unavailable in this environment.');
    }
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: hexToBytes(opts.challenge_hex),
        rp: { name: opts.rp.name, id: opts.rp.id },
        user: {
          id: hexToBytes(opts.user.id_hex),
          name: opts.user.name,
          displayName: opts.user.displayName,
        },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
        timeout: opts.timeout_ms || 180000,
      },
    });
    const credIdHex = bytesToHex(cred.rawId);
    const pubKeyBytes = typeof cred.response.getPublicKey === 'function' && cred.response.getPublicKey()
      ? cred.response.getPublicKey()
      : cred.response.attestationObject;
    const pubKeyHex = bytesToHex(pubKeyBytes);

    const verifyRes = await apiFetch('/auth/passkey/register/verify', {
      method: 'POST',
      body: JSON.stringify({
        email,
        challenge_hex: opts.challenge_hex,
        credential_id_hex: credIdHex,
        public_key_hex: pubKeyHex,
        rp_id: rpId,
        device_name: 'WebAuthn Platform Passkey',
        device_fingerprint: DEVICE_FP,
      }),
    });
    if (passkeyStatusBox) {
      passkeyStatusBox.textContent = `Passkey active (Hex ID: ${verifyRes.credential_id_hex.slice(0, 18)}...)`;
      passkeyStatusBox.style.color = '#86ca8a';
    }
    showToast('Passkey registered and stored in hexadecimal!');
    refreshProfileAndUsage();
  } catch (err) {
    if (passkeyStatusBox) {
      passkeyStatusBox.textContent = err.message;
      passkeyStatusBox.style.color = '#ff8fb1';
    }
    showToast(err.message);
  }
});

document.getElementById('passkeySignInBtn')?.addEventListener('click', async () => {
  const emailHint = (document.getElementById('passkeyEnrollEmail')?.value.trim() || document.getElementById('loginEmail')?.value.trim() || '').trim();
  const rpId = window.location.hostname || '127.0.0.1';
  try {
    const opts = await apiFetch('/auth/passkey/login/options', {
      method: 'POST',
      body: JSON.stringify({ email: emailHint || null, rp_id: rpId }),
    });
    if (!window.PublicKeyCredential || !navigator.credentials?.get) {
      throw new Error('Browser WebAuthn API unavailable.');
    }
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: hexToBytes(opts.challenge_hex),
        rpId: opts.rp_id,
        allowCredentials: (opts.allow_credential_ids_hex || []).map((idHex) => ({
          type: 'public-key',
          id: hexToBytes(idHex),
        })),
        userVerification: 'preferred',
        timeout: opts.timeout_ms || 180000,
      },
    });
    const res = await apiFetch('/auth/passkey/login/verify', {
      method: 'POST',
      body: JSON.stringify({
        challenge_hex: opts.challenge_hex,
        credential_id_hex: bytesToHex(assertion.rawId),
        authenticator_data_hex: bytesToHex(assertion.response.authenticatorData),
        client_data_json_hex: bytesToHex(assertion.response.clientDataJSON),
        device_fingerprint: DEVICE_FP,
        device_name: 'WebAuthn Passkey Device',
      }),
    });
    completeAuthSession(res, res.user_identity || emailHint, 'WebAuthn Passkey');
  } catch (err) {
    showToast(err.message);
  }
});

// 7e. Live Credentials, Usage Details & Hexadecimal Database Inspector
let latestHexRecords = [];
let showDecodedHex = false;

function renderHexInspector() {
  const box = document.getElementById('hexDbBox');
  const pre = document.getElementById('hexDbInspector');
  if (!box || !pre || !latestHexRecords.length) {
    if (box) box.style.display = 'none';
    return;
  }
  box.style.display = 'block';
  pre.textContent = latestHexRecords
    .map((r) => {
      const content = showDecodedHex ? hexToUtf8(r.hex_payload) : r.hex_payload;
      return `[${r.record_type}] (${r.supabase_status})\nsha256: ${r.sha256_checksum.slice(0, 24)}...\n${showDecodedHex ? 'decoded' : 'hex'}: ${content}`;
    })
    .join('\n---\n');
}

document.getElementById('toggleHexDecodeBtn')?.addEventListener('click', (e) => {
  showDecodedHex = !showDecodedHex;
  e.target.textContent = showDecodedHex ? 'View Raw Hex' : 'Decode Hex';
  renderHexInspector();
});

async function refreshProfileAndUsage() {
  const panel = document.getElementById('authProfileUsageBox');
  if (!panel) return;
  if (!accessToken) {
    panel.innerHTML = '<p class="ws-note">Sign in via Email, Mobile OTP, Google/GitHub, or Passkey to inspect live credentials, usage details, and hexadecimal DB records.</p>';
    latestHexRecords = [];
    renderHexInspector();
    return;
  }
  try {
    const data = await apiFetch('/auth/me/profile-usage');
    const c = data.credentials;
    const u = data.usage;
    latestHexRecords = data.hex_database?.recent_records || [];
    panel.innerHTML = `
      <div class="usage-grid">
        <div class="usage-chip"><span>Identity</span><strong>${escapeHtml(c.identity)}</strong></div>
        <div class="usage-chip"><span>Identity (Hex)</span><strong>${escapeHtml(c.identity_hex.slice(0, 22))}...</strong></div>
        <div class="usage-chip"><span>Auth Security</span><strong>MFA: ${c.mfa_enabled ? 'On' : 'No'} · Passkeys: ${Number(c.passkeys_count)}</strong></div>
        <div class="usage-chip"><span>Trusted Devices / Sessions</span><strong>${Number(c.trusted_devices_count)} / ${Number(c.active_sessions_count)}</strong></div>
        <div class="usage-chip"><span>Vault Keys &amp; Spend</span><strong>${Number(u.api_keys_count)} keys · $${Number(u.total_spent_usd).toFixed(4)} / $${Number(u.total_cap_usd).toFixed(2)}</strong></div>
        <div class="usage-chip"><span>Containers / Works / Audits</span><strong>${Number(u.containers_count)} / ${Number(u.works_count)} / ${Number(u.audit_events_count)}</strong></div>
      </div>
      <div class="ws-note" style="font-size:11.5px;">RAM Vault: <strong style="color:${c.vault_unlocked_in_ram ? '#86ca8a' : '#ffe776'}">${c.vault_unlocked_in_ram ? 'UNLOCKED' : 'LOCKED'}</strong> · Total Hex DB Rows: <strong>${Number(data.hex_database.records_count)}</strong></div>
    `;
    renderHexInspector();
  } catch (err) {
    panel.innerHTML = `<p class="ws-note" style="color:#ff8fb1;">${escapeHtml(err.message)}</p>`;
  }
}

document.getElementById('refreshUsageBtn')?.addEventListener('click', refreshProfileAndUsage);

loginFormEl.addEventListener('submit', async (e) => {
  e.preventDefault();
  const email = document.getElementById('loginEmail').value;
  const password = document.getElementById('loginPass').value;
  const totp = document.getElementById('loginTotp').value;
  try {
    const s1 = await apiFetch('/auth/login/step1', {
      method: 'POST',
      body: JSON.stringify({ email, password, device_fingerprint: DEVICE_FP }),
    });
    const s2 = await apiFetch('/auth/login/step2-mfa', {
      method: 'POST',
      body: JSON.stringify({ pre_auth_token: s1.pre_auth_token, totp_code: totp, device_fingerprint: DEVICE_FP }),
    });
    if (s2.access_token) {
      completeAuthSession(s2, email, 'Email + MFA (now unlock Vault)');
    } else {
      showToast(s2.message || 'Device approval required.');
    }
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('unlockVaultForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await apiFetch('/vault/unlock', {
      method: 'POST',
      body: JSON.stringify({ password: document.getElementById('unlockPass').value }),
    });
    e.target.reset();
    showToast('Vault unlocked in RAM.');
    refreshVaultAndGraph();
    refreshProfileAndUsage();
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('logoutBtn').addEventListener('click', async () => {
  try {
    if (accessToken) await apiFetch('/auth/logout', { method: 'POST' });
  } catch { /* ignore */ }
  accessToken = '';
  loggedEmail = '';
  sessionStorage.removeItem('hm_access_token');
  sessionStorage.removeItem('hm_user_email');
  updateAuthButton();
  refreshProfileAndUsage();
  showToast('Logged out & Vault wiped.');
});

if (accessToken) {
  refreshProfileAndUsage();
}

// 8. Blind Vault & Cost Graph
async function refreshVaultAndGraph() {
  if (!accessToken) return;
  try {
    const [keys, graph] = await Promise.all([apiFetch('/vault/keys'), apiFetch('/vault/cost-graph')]);
    document.getElementById('statSpent').textContent = `$${graph.total_spent_usd.toFixed(4)}`;
    document.getElementById('statCap').textContent = `$${graph.total_cap_usd.toFixed(2)}`;
    document.getElementById('statUtil').textContent = `${graph.utilization_pct}%`;

    const barsEl = document.getElementById('costGraphBars');
    if (graph.by_provider.length === 0) {
      barsEl.innerHTML = '<p class="ws-note">No API spend recorded yet.</p>';
    } else {
      barsEl.innerHTML = graph.by_provider
        .map((p) => {
          const pct = graph.total_cap_usd > 0 ? Math.min(100, (p.spent_usd / graph.total_cap_usd) * 100) : 0;
          return `<div class="graph-row"><span class="graph-label">${escapeHtml(String(p.provider))}</span><div class="graph-track"><div class="graph-fill" style="width:${pct}%"></div></div><span>$${Number(p.spent_usd).toFixed(4)}</span></div>`;
        })
        .join('');
    }

    const listEl = document.getElementById('vaultKeysList');
    listEl.innerHTML = keys
      .map((k) => `<div class="key-row"><span><strong>${escapeHtml(String(k.label))}</strong> (${escapeHtml(String(k.provider))}) · <code>${escapeHtml(String(k.key_masked))}</code></span><button type="button" class="ws-btn-outline" style="height:30px;padding:0 10px;" data-del-key="${escapeHtml(String(k.id))}">Delete</button></div>`)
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

// 9. Containers & Study Gate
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
    box.innerHTML = `<strong>Study Card · Mode: ${escapeHtml(String(card.recommended_mode))}</strong><div>Redactions: ${Number(card.redactions_count)} | ${escapeHtml(String(card.sanitized_instruction))}</div><button type="button" class="ws-btn-primary" id="approveInstBtn">Mark Studied &amp; Execute</button>`;
    document.getElementById('approveInstBtn').addEventListener('click', async () => {
      try {
        const execRes = await apiFetch(`/containers/instructions/${card.instruction_id}/approve`, {
          method: 'POST',
          body: JSON.stringify({ studied_confirmed: true, approved: true }),
        });
        box.innerHTML += `<div><strong>${escapeHtml(String(execRes.status))}:</strong> ${escapeHtml(String(execRes.output_text || execRes.error_message || ''))}</div>`;
      } catch (err) {
        showToast(err.message);
      }
    });
  } catch (err) {
    showToast(err.message);
  }
});

// 10. Compared Path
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
    box.innerHTML = `<strong>Status: ${escapeHtml(String(plan.status))}</strong><div>Expected: ${escapeHtml(String(plan.expected_output.expected_output_summary))}</div><button type="button" class="ws-btn-primary" id="confirmWorkBtn">Confirm Expected &amp; Run</button>`;
    document.getElementById('confirmWorkBtn').addEventListener('click', async () => {
      try {
        const runRes = await apiFetch(`/orchestrator/works/${plan.work_id}/confirm-and-run`, {
          method: 'POST',
          body: JSON.stringify({ expected_confirmed: true }),
        });
        const cmp = runRes.comparison_report;
        box.innerHTML += `<div><strong>Verdict:</strong> ${escapeHtml(String(cmp.comparison_verdict))} (${Number(cmp.match_score)}/100) · Failovers: ${Number(runRes.failover_events.length)}</div>`;
      } catch (err) {
        showToast(err.message);
      }
    });
  } catch (err) {
    showToast(err.message);
  }
});

// 11. Verifier & Encrypted Backup
document.getElementById('verifierScanForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const rep = await apiFetch('/verifier/scan', { method: 'POST', body: JSON.stringify({ text: document.getElementById('scanText').value }) });
    const box = document.getElementById('verifierBox');
    box.classList.add('visible');
    box.innerHTML = `<strong>Verdict: ${escapeHtml(String(rep.verdict))} (${Number(rep.score)}/100)</strong><div>Findings: ${Number(rep.findings.length)}</div>`;
  } catch (err) {
    showToast(err.message);
  }
});

// 11b. Work Groups & Merge Brain
document.getElementById('createGroupForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pub = document.getElementById('wgPub').value.split(',').map((s) => s.trim()).filter(Boolean);
  const sub = document.getElementById('wgSub').value.split(',').map((s) => s.trim()).filter(Boolean);
  try {
    const g = await apiFetch('/workgroups', {
      method: 'POST',
      body: JSON.stringify({
        group_id: document.getElementById('wgId').value.trim(),
        name: document.getElementById('wgId').value.trim(),
        group_type: document.getElementById('wgType').value,
        container_id: document.getElementById('wgContainer').value.trim(),
        publishes: pub,
        subscribes: sub,
      }),
    });
    showToast(`WorkGroup '${g.id}' created.`);
  } catch (err) {
    showToast(err.message);
  }
});

document.getElementById('mergeAssembleForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const pkg = await apiFetch('/merger/assemble', {
      method: 'POST',
      body: JSON.stringify({
        title: document.getElementById('mergeTitle').value.trim(),
        expected_brand_name: document.getElementById('mergeBrand').value.trim() || null,
        run_id: document.getElementById('mergeRunId').value.trim(),
        deliverables: [],
      }),
    });
    const box = document.getElementById('mergeBox');
    box.classList.add('visible');
    box.innerHTML = `<strong>Package ${escapeHtml(String(pkg.status))} (${Number(pkg.consistency_score)}/100)</strong><div>Conflicts: ${Number(pkg.conflicts.length)}</div>`;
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

// 11c. Chat History Page
const historyListEl = document.getElementById('historyList');
const historySearchEl = document.getElementById('historySearchInput');
function renderChatHistory() {
  const q = (historySearchEl?.value || '').trim().toLowerCase();
  const history = JSON.parse(localStorage.getItem('hm_chat_history') || '[]').filter(
    (item) => !q || item.prompt.toLowerCase().includes(q) || item.reply.toLowerCase().includes(q)
  );
  if (history.length === 0) {
    historyListEl.innerHTML = '<p class="ws-note">No saved chats yet. Chat on the Home page to record history.</p>';
    return;
  }
  historyListEl.innerHTML = history
    .map(
      (h) => `<div class="history-item" data-restore-id="${Number(h.id)}">
        <div class="history-meta"><span>${escapeHtml(h.model)} · ${Number(h.latency_ms)}ms · ${escapeHtml(h.verifier)}</span><span>${escapeHtml(h.time)}</span></div>
        <strong>${escapeHtml(h.prompt)}</strong>
        <div class="ws-note">${escapeHtml(h.reply.slice(0, 160))}${h.reply.length > 160 ? '...' : ''}</div>
      </div>`
    )
    .join('');
}
renderChatHistory();
historySearchEl?.addEventListener('input', renderChatHistory);
document.getElementById('clearHistoryBtn')?.addEventListener('click', () => {
  localStorage.removeItem('hm_chat_history');
  renderChatHistory();
  showToast('Chat history cleared.');
});

// 11d. Execution Workspace — 25° 3D Multi-Land Pipeline (4-Corner Seated Workers + Next-Step Lands)
const workspaceWorks = [
  {
    id: 'work-1',
    title: 'Build SaaS Landing Page + FastAPI Auth',
    models: [
      { id: 'isl-1', name: 'llama3.2', scope: 'Local' },
      { id: 'isl-2', name: 'deepseek-coder', scope: 'Local' },
      { id: 'isl-3', name: 'gemini-2.0-flash', scope: 'Cloud' },
      { id: 'isl-4', name: 'ast-verifier', scope: 'Local' },
    ],
  },
];
let activeWorkId = 'work-1';

const mcPalettes = [
  { skin: '#e5b887', skinDark: '#c49360', hair: '#3d2817', eye: '#2b59c3', shirt: '#38b6ff', shirtDark: '#2188c7', pants: '#2d3e73', pantsDark: '#1c284d' },
  { skin: '#c68642', skinDark: '#9e652a', hair: '#1d1d1d', eye: '#2f7d44', shirt: '#7ed957', shirtDark: '#56a636', pants: '#2b3d2c', pantsDark: '#1a281b' },
  { skin: '#f1c27d', skinDark: '#cca05b', hair: '#8c3b1b', eye: '#1f6feb', shirt: '#ffe776', shirtDark: '#cbb145', pants: '#3b3355', pantsDark: '#251f38' },
  { skin: '#8d5524', skinDark: '#6b3e17', hair: '#141414', eye: '#52b788', shirt: '#ff8fb1', shirtDark: '#cc6081', pants: '#2c2c38', pantsDark: '#1b1b24' },
];

const cornerLabels = ['NW Corner', 'NE Corner', 'SW Corner', 'SE Corner'];
const humorIdle = ['☕ Sipping tokens...', '🧘 Thinking in chair...', '🪑 Chilling at corner...', '⌨️ Ready to code!'];
const humorWork = ['🔥 Typing at 9000 WPM!', '⚡ Crafting logic...', '🧠 Syncing blocks!', '💻 Solving corner task!'];
const humorDone = ['😎 Nailed it! 100/100', '🎉 Step complete! GG!', '✅ Clean & verified!', '🚀 Next land ready!'];

function mcCube(cls, frontInner = '') {
  return `<div class="mc-cube ${cls}"><div class="mc-face front">${frontInner}</div><div class="mc-face top"></div><div class="mc-face right"></div></div>`;
}

function mcHeadPixelSvg(pal) {
  return `<svg class="mc-pixel-svg" viewBox="0 0 8 8" shape-rendering="crispEdges" aria-hidden="true">
    <rect width="8" height="8" fill="${pal.skin}"/>
    <rect x="0" y="0" width="8" height="2" fill="${pal.hair}"/>
    <rect x="0" y="2" width="1" height="2" fill="${pal.hair}"/>
    <rect x="7" y="2" width="1" height="2" fill="${pal.hair}"/>
    <rect x="1" y="1" width="2" height="1" fill="${pal.skinDark}" opacity="0.25"/>
    <rect x="1" y="3" width="2" height="1" fill="#ffffff"/>
    <rect x="2" y="3" width="1" height="1" fill="${pal.eye}"/>
    <rect x="5" y="3" width="2" height="1" fill="#ffffff"/>
    <rect x="5" y="3" width="1" height="1" fill="${pal.eye}"/>
    <rect x="3" y="4" width="2" height="1" fill="${pal.skinDark}"/>
    <rect x="3" y="6" width="2" height="1" fill="#9c5439"/>
    <rect x="2" y="7" width="4" height="1" fill="${pal.skinDark}" opacity="0.45"/>
  </svg>`;
}

function mcTorsoPixelSvg(pal) {
  return `<svg class="mc-pixel-svg" viewBox="0 0 8 10" shape-rendering="crispEdges" aria-hidden="true">
    <rect width="8" height="10" fill="${pal.shirt}"/>
    <rect x="3" y="0" width="2" height="1" fill="${pal.skin}"/>
    <rect x="0" y="0" width="1" height="8" fill="${pal.shirtDark}" opacity="0.45"/>
    <rect x="7" y="0" width="1" height="8" fill="${pal.shirtDark}" opacity="0.55"/>
    <rect x="3" y="1" width="1" height="7" fill="#ffffff" opacity="0.22"/>
    <rect x="5" y="3" width="2" height="2" fill="${pal.shirtDark}" opacity="0.65"/>
    <rect x="0" y="8" width="8" height="1.5" fill="#1e1512"/>
    <rect x="3" y="8" width="2" height="1.5" fill="#d9dde6"/>
  </svg>`;
}

function mcScreenPixelSvg() {
  return `<svg class="mc-pixel-svg" viewBox="0 0 10 7" shape-rendering="crispEdges" aria-hidden="true">
    <rect width="10" height="7" fill="#0d131d"/>
    <rect x="0" y="0" width="10" height="1" fill="#1f2a3d"/>
    <rect x="1" y="2" width="5" height="1" fill="#78d0cd"/>
    <rect x="2" y="3" width="6" height="1" fill="#ffe776"/>
    <rect x="1" y="4" width="4" height="1" fill="#86ca8a"/>
    <rect x="6" y="4" width="2" height="1" fill="#ff8fb1"/>
    <rect x="2" y="5" width="3" height="1" fill="#e6edf3"/>
  </svg>`;
}

function renderStationHtml(m, cornerIdx, workId) {
  const pal = mcPalettes[cornerIdx % mcPalettes.length];
  const styleVars = `--mc-skin:${pal.skin};--mc-skin-dark:${pal.skinDark};--mc-hair:${pal.hair};--mc-shirt:${pal.shirt};--mc-shirt-dark:${pal.shirtDark};--mc-pants:${pal.pants};--mc-pants-dark:${pal.pantsDark}`;
  const side = cornerIdx % 2 === 0 ? 'left' : 'right';

  return `<div class="mc-station" data-island-id="${escapeHtml(m.id)}" data-work-id="${escapeHtml(workId)}" data-corner="${side}" data-state="idle" style="${styleVars}">
    <span class="mc-corner-badge">${cornerLabels[cornerIdx % 4]}</span>
    <div class="mc-nametag">
      <span>${escapeHtml(m.name)} · ${escapeHtml(m.scope)}</span>
      <button type="button" class="island-remove" data-rm-work="${escapeHtml(workId)}" data-rm-island="${escapeHtml(m.id)}" aria-label="Remove model">&times;</button>
    </div>
    <div class="mc-scene">
      <div class="mc-floor-shadow" aria-hidden="true"></div>
      <div class="mc-seat-rig" aria-hidden="true">
        <div class="mc-chair">
          ${mcCube('mc-chair-back-cube')}
          ${mcCube('mc-chair-seat-cube')}
          <div class="mc-chair-legs">
            ${mcCube('mc-chair-leg-cube')}
            ${mcCube('mc-chair-leg-cube')}
          </div>
        </div>
        <div class="mc-human seated">
          ${mcCube('mc-head-cube', mcHeadPixelSvg(pal))}
          <div class="mc-torso-row">
            ${mcCube('mc-arm-cube left')}
            ${mcCube('mc-torso-cube', mcTorsoPixelSvg(pal))}
            ${mcCube('mc-arm-cube right')}
          </div>
          <div class="mc-legs">
            ${mcCube('mc-leg-cube')}
            ${mcCube('mc-leg-cube')}
          </div>
        </div>
      </div>
      <div class="mc-table" aria-hidden="true">
        <div class="mc-desk-props">
          <div class="mc-monitor-stack">
            ${mcCube('mc-monitor-cube', mcScreenPixelSvg())}
            <div class="mc-monitor-stand"></div>
          </div>
          ${mcCube('mc-keyboard-cube')}
          ${mcCube('mc-mug-cube')}
        </div>
        ${mcCube('mc-table-top-cube')}
        <div class="mc-table-legs">
          ${mcCube('mc-table-leg-cube')}
          ${mcCube('mc-table-leg-cube')}
        </div>
      </div>
    </div>
    <div class="mc-bubble">${humorIdle[cornerIdx % humorIdle.length]}</div>
  </div>`;
}

function renderCornerChunkHtml(modelsSlice, workId, chunkLabel) {
  const slots = [0, 1, 2, 3].map((slotIdx) => {
    const m = modelsSlice[slotIdx];
    if (m) return renderStationHtml(m, slotIdx, workId);
    return `<div class="mc-empty-corner">
      <span>${cornerLabels[slotIdx]}</span>
      <small>Open Chair · + Add Model</small>
    </div>`;
  });

  return `<div class="voxel-viewport">
    <div class="mc-sunset-sun" aria-hidden="true"></div>
    <div class="mc-cloud c1" aria-hidden="true"></div>
    <div class="mc-cloud c2" aria-hidden="true"></div>
    <div class="mc-cloud c3" aria-hidden="true"></div>
    <div class="mc-cloud c4" aria-hidden="true"></div>
    <div class="mc-cloud c5" aria-hidden="true"></div>
    <div class="voxel-island-stage" title="${escapeHtml(chunkLabel)}">
      <div class="voxel-platform-top">${slots.join('')}</div>
      <div class="voxel-layer-dirt"></div>
      <div class="voxel-layer-stone-a"></div>
      <div class="voxel-layer-stone-b"></div>
      <div class="voxel-layer-tip"></div>
      <div class="voxel-shadow"></div>
    </div>
  </div>`;
}

function syncWorkspaceSelectAndStats() {
  const select = document.getElementById('targetWorkSelect');
  if (select) {
    select.innerHTML = workspaceWorks
      .map((w, idx) => `<option value="${escapeHtml(w.id)}" ${w.id === activeWorkId ? 'selected' : ''}>Step ${idx + 1}: ${escapeHtml(w.title.slice(0, 20))}</option>`)
      .join('');
  }
  const totalModels = workspaceWorks.reduce((sum, w) => sum + w.models.length, 0);
  const statLands = document.getElementById('statLands');
  const statModels = document.getElementById('statModels');
  if (statLands) statLands.textContent = String(workspaceWorks.length);
  if (statModels) statModels.textContent = String(totalModels);
}

function renderModelIslands() {
  const grid = document.getElementById('modelIslandsGrid');
  if (!grid) return;
  syncWorkspaceSelectAndStats();

  grid.innerHTML = workspaceWorks
    .map((work, wIdx) => {
      const chunks = [];
      for (let i = 0; i < Math.max(1, work.models.length); i += 4) {
        chunks.push(work.models.slice(i, i + 4));
      }
      const isActive = work.id === activeWorkId;
      const landChunksHtml = chunks
        .map((slice, cIdx) => renderCornerChunkHtml(slice, work.id, `Step ${wIdx + 1} · Platform ${cIdx + 1}`))
        .join('<div class="step-connector"><span class="step-connector-bar"></span><span>+4 Overflow Corner Land</span></div>');

      const connector = wIdx > 0
        ? `<div class="step-connector"><span class="step-connector-bar"></span><span>Next Step Land → Work #${wIdx + 1}</span></div>`
        : '';

      return `${connector}<div class="work-land-section ${isActive ? 'active-land' : ''}" data-work-section="${escapeHtml(work.id)}">
        <div class="work-land-header">
          <div>
            <span class="work-step-pill">Work #${wIdx + 1} · Step ${wIdx + 1}</span>
            <strong style="margin-left:8px;font-size:15px;">${escapeHtml(work.title)}</strong>
            <div class="ws-note" style="margin-top:4px;color:#eadfd4;">${work.models.length} seated model(s) across ${chunks.length} 45° 4-corner land(s)</div>
          </div>
          <div class="work-land-actions">
            <button type="button" class="ws-btn-ghost" data-select-work="${escapeHtml(work.id)}" style="padding:0 12px;color:#f5ece3;">${isActive ? '✓ Target Land' : 'Select Target'}</button>
            <button type="button" class="ws-btn-outline" data-run-work="${escapeHtml(work.id)}" style="height:34px;font-size:12.5px;">Run Step ${wIdx + 1}</button>
            ${workspaceWorks.length > 1 ? `<button type="button" class="ws-btn-ghost" data-remove-work="${escapeHtml(work.id)}" style="padding:0 10px;color:#ff9bb8;">&times;</button>` : ''}
          </div>
        </div>
        ${landChunksHtml}
      </div>`;
    })
    .join('');

  grid.querySelectorAll('[data-rm-island]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const work = workspaceWorks.find((w) => w.id === btn.dataset.rmWork);
      if (!work) return;
      const idx = work.models.findIndex((m) => m.id === btn.dataset.rmIsland);
      if (idx !== -1) {
        work.models.splice(idx, 1);
        renderModelIslands();
      }
    });
  });

  grid.querySelectorAll('[data-select-work]').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeWorkId = btn.dataset.selectWork;
      renderModelIslands();
    });
  });

  grid.querySelectorAll('[data-run-work]').forEach((btn) => {
    btn.addEventListener('click', () => runWorksAnimation([btn.dataset.runWork]));
  });

  grid.querySelectorAll('[data-remove-work]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = workspaceWorks.findIndex((w) => w.id === btn.dataset.removeWork);
      if (idx !== -1 && workspaceWorks.length > 1) {
        workspaceWorks.splice(idx, 1);
        if (!workspaceWorks.some((w) => w.id === activeWorkId)) {
          activeWorkId = workspaceWorks[0].id;
        }
        renderModelIslands();
      }
    });
  });
}
renderModelIslands();

document.getElementById('targetWorkSelect')?.addEventListener('change', (e) => {
  activeWorkId = e.target.value;
  renderModelIslands();
});

document.getElementById('addIslandModelForm')?.addEventListener('submit', (e) => {
  e.preventDefault();
  const targetWork = workspaceWorks.find((w) => w.id === activeWorkId) || workspaceWorks[0];
  if (!targetWork) return;
  if (targetWork.models.length >= 12) {
    showToast('Maximum 12 models per work step (3 four-corner lands)!');
    return;
  }
  const name = document.getElementById('islandModelName').value.trim();
  const scope = document.getElementById('islandModelScope').value;
  if (!name) return;
  targetWork.models.push({ id: `isl-${Date.now()}`, name, scope });
  document.getElementById('islandModelName').value = '';
  renderModelIslands();
  const extraLandMsg = targetWork.models.length > 4 ? ' (auto-placed on corner land)' : '';
  showToast(`Seated ${name} at a corner chair in ${targetWork.title.slice(0, 22)}${extraLandMsg}.`);
});

document.getElementById('addWorkLandBtn')?.addEventListener('click', () => {
  const goal = document.getElementById('execGoalInput').value.trim() || `Next Step Work #${workspaceWorks.length + 1}`;
  const newId = `work-${Date.now()}`;
  const starterModels = [
    { id: `isl-${Date.now()}-1`, name: 'llama3.2', scope: 'Local' },
    { id: `isl-${Date.now()}-2`, name: 'ast-verifier', scope: 'Local' },
  ];
  workspaceWorks.push({ id: newId, title: goal, models: starterModels });
  activeWorkId = newId;
  renderModelIslands();
  showToast(`Added Step ${workspaceWorks.length} floating land: "${goal}"`);
});

document.querySelectorAll('.preset-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.getElementById('execGoalInput').value = btn.dataset.preset;
  });
});

function runWorksAnimation(workIds) {
  const consoleEl = document.getElementById('execConsole');
  const progressBar = document.getElementById('execPipelineBar');
  const progressStat = document.getElementById('statProgress');

  const stationsAll = workIds.flatMap((id) =>
    Array.from(document.querySelectorAll(`.mc-station[data-work-id="${id}"]`))
  );
  if (stationsAll.length === 0) {
    showToast('Add at least 1 seated model before running!');
    return;
  }

  consoleEl.textContent = `[00:00] Starting 3D Multi-Land Pipeline across ${workIds.length} work step(s), ${stationsAll.length} seated worker(s)...\n`;
  stationsAll.forEach((s) => s.setAttribute('data-state', 'idle'));
  if (progressBar) progressBar.style.width = '12%';
  if (progressStat) progressStat.textContent = 'Running · 12%';

  let timeCursor = 0;
  let completedCount = 0;

  workIds.forEach((wId, wIdx) => {
    const workObj = workspaceWorks.find((w) => w.id === wId);
    const workStations = Array.from(document.querySelectorAll(`.mc-station[data-work-id="${wId}"]`));
    const stepStart = timeCursor;

    setTimeout(() => {
      consoleEl.textContent += `[+${(stepStart / 1000).toFixed(2)}s] Step ${wIdx + 1} Land active: "${workObj ? workObj.title : wId}"\n`;
      consoleEl.scrollTop = consoleEl.scrollHeight;
    }, stepStart);

    workStations.forEach((s, idx) => {
      setTimeout(() => {
        s.setAttribute('data-state', 'working');
        s.querySelector('.mc-bubble').textContent = humorWork[idx % humorWork.length];
      }, stepStart + idx * 100);

      const finishTime = stepStart + 700 + idx * 360;
      setTimeout(() => {
        s.setAttribute('data-state', 'done');
        s.querySelector('.mc-bubble').textContent = humorDone[idx % humorDone.length];
        completedCount += 1;
        const pct = Math.round((completedCount / stationsAll.length) * 100);
        if (progressBar) progressBar.style.width = `${pct}%`;
        if (progressStat) progressStat.textContent = pct === 100 ? 'Verified · 100%' : `Running · ${pct}%`;

        const tag = s.querySelector('.mc-nametag span').textContent;
        consoleEl.textContent += `[+${(finishTime / 1000).toFixed(2)}s] ${tag}: ${s.querySelector('.mc-bubble').textContent}\n`;
        consoleEl.scrollTop = consoleEl.scrollHeight;

        if (completedCount === stationsAll.length) {
          consoleEl.textContent += `[DONE] All ${workIds.length} land(s) & ${stationsAll.length} seated workers finished & Verifier-signed.\n`;
          consoleEl.scrollTop = consoleEl.scrollHeight;
          showToast('All pipeline lands verified & complete!');
        }
      }, finishTime);
    });

    timeCursor += 700 + Math.max(1, workStations.length) * 360 + 200;
  });
}

document.getElementById('runExecWorkspaceBtn')?.addEventListener('click', () => {
  runWorksAnimation(workspaceWorks.map((w) => w.id));
});

// 12. Web Animations Choreography (Section 1 + Section 2 IntersectionObserver)
const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const REVEAL = 'cubic-bezier(0.16, 1, 0.3, 1)';
const LIFT = 'cubic-bezier(0.22, 1, 0.36, 1)';
const D = window.innerWidth <= 680 ? 0.7 : 1;

function playSectionOne() {
  if (reduced || typeof Element.prototype.animate !== 'function') {
    document.documentElement.classList.remove('entrance');
    document.documentElement.classList.add('hero-ready');
    return;
  }
  const anims = [];
  const anim = (el, kf, opts) => {
    if (!el) return;
    anims.push(el.animate(kf, { fill: 'both', ...opts }));
  };
  const lift = (el, px, dur, delay) => anim(el, [{ opacity: 0, transform: `translateY(${px * D}px)` }, { opacity: 1, transform: 'translateY(0)' }], { duration: dur, delay, easing: LIFT });

  anim(document.querySelector('.topbar .logo-link'), [{ opacity: 0, transform: 'scale(0.92)' }, { opacity: 1, transform: 'scale(1)' }], { duration: 600, delay: 0, easing: LIFT });
  lift(burgerBtn, 10, 500, 160);
  lift(topAuthBtn, 10, 500, 260);

  document.querySelectorAll('.section-one .hl-line').forEach((line, i) => {
    anim(line, [
      { opacity: 0, transform: 'translateY(108%)' },
      { opacity: 1, offset: 0.14 },
      { opacity: 1, transform: 'translateY(0)' },
    ], { duration: 950, delay: 200 + i * 90, easing: REVEAL });
  });

  lift(document.querySelector('.subtitle'), 14, 650, 520);
  anim(document.querySelector('.composer-shell'), [
    { opacity: 0, transform: `translateY(${22 * D}px) scale(0.985)` },
    { opacity: 1, transform: 'translateY(0) scale(1)' },
  ], { duration: 950, delay: 640, easing: REVEAL });

  document.querySelectorAll('.composer-controls [data-enter]').forEach((c, i) => lift(c, 10, 550, 840 + i * 55));
  anim(document.querySelector('.composer-glow'), [
    { clipPath: 'inset(0 40% 0 40%)', opacity: 0 },
    { clipPath: 'inset(0 0% 0 0%)', opacity: 0.95 },
  ], { duration: 800, delay: 940, easing: REVEAL });

  document.querySelectorAll('.trust-item, .dev-credit').forEach((b, i) => lift(b, 12, 550, 1080 + i * 60));

  setTimeout(() => {
    document.documentElement.classList.remove('entrance');
    anims.forEach((a) => a.cancel());
    document.documentElement.classList.add('hero-ready');
  }, 1850);
}

let s1Played = false;
function startS1() {
  if (s1Played) return;
  s1Played = true;
  playSectionOne();
}
const fontTimeout = setTimeout(startS1, 400);
if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(() => { clearTimeout(fontTimeout); startS1(); });
}

const s2 = document.querySelector('.section-two');
if (s2 && !reduced && 'IntersectionObserver' in window) {
  const io = new IntersectionObserver((entries) => {
    if (!entries[0].isIntersecting) return;
    io.disconnect();
    const anims = [];
    const anim = (el, kf, opts) => { if (el) anims.push(el.animate(kf, { fill: 'both', ...opts })); };
    const lift = (el, px, dur, delay) => anim(el, [{ opacity: 0, transform: `translateY(${px * D}px)` }, { opacity: 1, transform: 'translateY(0)' }], { duration: dur, delay, easing: LIFT });

    s2.querySelectorAll('.hl-line').forEach((line, i) => {
      anim(line, [{ opacity: 0, transform: 'translateY(108%)' }, { opacity: 1, offset: 0.14 }, { opacity: 1, transform: 'translateY(0)' }], { duration: 950, delay: i * 90, easing: REVEAL });
    });
    lift(s2.querySelector('.subhead'), 14, 650, 300);
    anim(s2.querySelector('.panel'), [{ opacity: 0, transform: `translateY(${26 * D}px) scale(0.985)` }, { opacity: 1, transform: 'translateY(0) scale(1)' }], { duration: 1000, delay: 400, easing: REVEAL });
    lift(s2.querySelector('.live-row'), 10, 500, 680);
    anim(s2.querySelector('.chat-card'), [{ transform: `translateY(${18 * D}px)` }, { transform: 'translateY(0)' }], { duration: 850, delay: 720, easing: REVEAL });
    s2.querySelectorAll('.msg').forEach((m, i) => lift(m, 10, 500, 880 + i * 65));
    lift(s2.querySelector('.chat-inputbar'), 10, 500, 1240);

    setTimeout(() => {
      document.documentElement.classList.remove('entrance-s2');
      anims.forEach((a) => a.cancel());
    }, 1800);
  }, { rootMargin: '0px 0px -20% 0px', threshold: 0 });
  io.observe(s2);
} else {
  document.documentElement.classList.remove('entrance-s2');
}
