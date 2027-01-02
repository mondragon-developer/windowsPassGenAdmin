// PIN State
let pinVerified = false;
let genCount = 0;
let saveCount = 0;
let pendingPathValidation = null;

// API Base URL - use current host/port
const API = window.location.origin + '/api';

// DOM Elements
const pinModal = document.getElementById('pinModal');
const pinInput = document.getElementById('pinInput');
const pinSubmit = document.getElementById('pinSubmit');
const pinError = document.getElementById('pinError');
const pinMessage = document.getElementById('pinMessage');

const site = document.getElementById('site');
const username = document.getElementById('username');
const length = document.getElementById('length');
const lengthValue = document.getElementById('lengthValue');
const generated = document.getElementById('generated');
const generateBtn = document.getElementById('generate');
const copyBtn = document.getElementById('copy');
const saveBtn = document.getElementById('save');
const pathDisplay = document.getElementById('pathDisplay');
const togglePathBtn = document.getElementById('togglePath');
const changePathBtn = document.getElementById('changePath');
const message = document.getElementById('message');
const themeSelect = document.getElementById('themeSelect');

const changePinBtn = document.getElementById('changePinBtn');
const changePinModal = document.getElementById('changePinModal');
const changePathModal = document.getElementById('changePathModal');

// Password viewer state
let passwordsBlurred = true;

// Sensitive-data gating and auto-lock state
let sensitiveRevealed = false;      // path/passwords authorized to show this reveal
let pathShown = false;              // is the save location currently displayed
let currentViewPath = null;         // file backing the visible list (null = default store)
let editingIndex = null;            // entry index being edited
let confirmPinResolver = null;      // resolves the pending confirm dialog
let olderResolver = null;           // resolves the pending question about an older copy
let confirmHandsBack = false;       // Confirm returns the typed value instead of checking it
let idleTimer = null;
const IDLE_MS = 30000;              // lock after 30s of inactivity

// Initialize
document.addEventListener('DOMContentLoaded', function() {
  initPinFlow();
  setupEventListeners();
  setupPasswordViewer();
  displayAppVersion();
});

// ====== VERSION DISPLAY ======
async function displayAppVersion() {
  try {
    const data = await api(`${API}/version`);
    const versionEl = document.getElementById('appVersion');
    if (versionEl && data.version) {
      versionEl.textContent = `v${data.version}`;
    }
  } catch (error) {
    console.log('Version fetch skipped:', error.message);
  }
}

// A tab owns one memory-only session. Never persist the token or put it in a URL.
let sessionToken = '';
let setupToken = new URLSearchParams(location.hash.slice(1)).get('setup');
if (location.hash) history.replaceState(null, '', location.pathname);
let firstRun = false;
let upgrading = false;
let generation = 0;
let lastActivity = 0;
let lockDeadline = 0;
let absoluteDeadline = 0;
let confirmEdit = false;
let changePlan = null;
let changeRevision = 0;
let checkingEpoch = null;
let visibilityEpoch = 0;
const lockChannel = typeof BroadcastChannel === 'function' ? new BroadcastChannel('securepass-lock') : null;
if (lockChannel) {
  lockChannel.onmessage = event => {
    if (event.data === 'phrase-changed') lockApp();
  };
}

// Broadcast only a lock signal. An independent, non-renewing server check
// covers other browser profiles, missed messages and changes via the CLI.
async function checkSession() {
  const epoch = generation;
  if (!pinVerified || checkingEpoch === epoch || document.getElementById('changePinSubmit').disabled) return;
  if (Date.now() >= lockDeadline) return lockApp();
  checkingEpoch = epoch;
  const visibility = visibilityEpoch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const data = await api(API + '/session', { signal: controller.signal });
    if (epoch !== generation) return;
    if (!data.ok || Date.now() >= lockDeadline) return lockApp();
    if (!document.hidden && visibility === visibilityEpoch) {
      document.documentElement.classList.remove('checking-session');
    }
  } catch {
    if (epoch === generation) lockApp();
  } finally {
    clearTimeout(timer);
    if (checkingEpoch === epoch) checkingEpoch = null;
    // A result requested before a tab switch cannot authorize revealing it now.
    if (epoch === generation && visibility !== visibilityEpoch && !document.hidden) checkSession();
  }
}

async function api(url, options = {}) {
  const epoch = generation;
  const headers = { 'X-SecurePass': '1', ...options.headers };
  if (sessionToken) headers['X-Session'] = sessionToken;
  if (setupToken && url === API + '/pin/set') headers['X-Setup'] = setupToken;
  if (options.method === 'POST') {
    headers['Content-Type'] = 'application/json';
    options.body ??= '{}';
  }
  const response = await fetch(url, {
    ...options, headers, credentials: 'omit', redirect: 'error', mode: 'same-origin'
  });
  const data = await response.json();
  if (epoch !== generation) throw new Error('Session changed');
  if (response.status === 401) {
    lockApp();
    throw new Error('Session expired');
  }
  return data;
}

function post(route, body = {}) {
  return api(API + route, { method: 'POST', body: JSON.stringify(body) });
}

async function initPinFlow() {
  try {
    const data = await api(API + '/pin/status');
    if (typeof data.has_pin !== 'boolean') throw new Error();
    firstRun = !data.has_pin;
    document.getElementById('setupRepeat').hidden = !firstRun;
    pinInput.autocomplete = firstRun ? 'new-password' : 'current-password';
    pinMessage.textContent = firstRun
      ? 'Create a unique master passphrase of 15–256 characters. Keep it safe. There is no reset.'
      : 'Enter your master passphrase or previous PIN.';
    pinSubmit.textContent = firstRun ? 'Create vault' : 'Unlock';
    pinSubmit.disabled = false;
    pinInput.focus();
  } catch {
    showPinError('Profile unavailable. Check local storage and restart.');
  }
}

for (const field of [pinInput, document.getElementById('setupRepeat')]) {
  field.addEventListener('keydown', e => {
    if (e.key === 'Enter') pinSubmit.click();
  });
}

pinSubmit.addEventListener('click', async () => {
  if (pinSubmit.disabled || pinVerified) return;
  const repeat = document.getElementById('setupRepeat');
  if (!pinInput.value || (firstRun && pinInput.value !== repeat.value)) {
    showPinError('Enter a passphrase and check that both fields match.');
    return;
  }
  pinSubmit.disabled = true;
  try {
    // The passphrase as it was typed. The field stays on screen behind the question and is not
    // read again.
    const pin = pinInput.value;
    let data = await post(firstRun ? '/pin/set' : '/pin/verify', { pin });
    if (data.older) {
      // The passphrase opens an older copy. The profile exists by now, even when setup is what
      // found the file, so the answer goes to the unlock route either way.
      if (firstRun) leaveFirstRun();
      // The yes is the reason that was shown, sent back. If the file has changed meanwhile, the
      // server answers with the reason it has now and the person is asked again.
      while (data.older) {
        data = await askOlder(data.older)
          ? await post('/pin/verify', { pin, accept_older: data.older })
          : { error: 'Not opened.' };
      }
      if (!data.ok) {
        pinInput.value = '';
        pinInput.focus();
      }
    }
    if (data.ok && data.token) {
      sessionToken = data.token;
      leaveFirstRun();
      onUnlocked('Vault unlocked.');
    } else if (data.upgrade) {
      // An older vault has a profile from now on, even when setup is what found it.
      if (firstRun) leaveFirstRun();
      pinInput.value = '';
      showChange(true);
    } else {
      showPinError(data.error || 'Unlock failed.');
    }
  } catch {
    showPinError('Unlock failed. Check your local profile.');
  } finally {
    pinSubmit.disabled = false;
  }
});


function leaveFirstRun() {
  const repeat = document.getElementById('setupRepeat');
  // From here on the dialog unlocks a vault that exists: it stops telling the person to create one.
  if (firstRun) pinMessage.textContent = 'Enter your master passphrase or previous PIN.';
  setupToken = null;
  firstRun = false;
  repeat.value = '';
  repeat.hidden = true;
  pinSubmit.textContent = 'Unlock';
  pinInput.autocomplete = 'current-password';
}

function showPinError(msg) {
  pinError.textContent = msg;
  pinError.style.display = 'inline';
}

// Run after a successful unlock (startup or post-lock). Sensitive views start
// hidden every time, and the inactivity timer begins counting down.
function onUnlocked(msg) {
  document.querySelectorAll('main, header').forEach(section => { section.inert = false; });
  pinVerified = true;
  if (document.hidden) document.documentElement.classList.add('checking-session');
  absoluteDeadline = Date.now() + 15 * 60 * 1000;
  lockDeadline = Date.now() + IDLE_MS;
  sensitiveRevealed = false;
  pinInput.value = '';
  pinError.style.display = 'none';
  pinModal.classList.remove('active');
  hideSensitiveUI();
  showMessage(msg);
  resetIdleTimer();
}

// ====== LOCK / REVEAL / IDLE ======

// Prompt for the PIN and resolve true once it verifies. Reused for revealing
// the location/passwords and for confirming an edit. Returns false on cancel.
function requestPin(message, edit = false) {
  confirmEdit = edit;
  confirmHandsBack = false;
  return openConfirmPin(message || 'Enter your passphrase to continue.');
}

// Ask for the passphrase of another file. Resolves what was typed, which only
// that file can check, or false on cancel or lock.
function requestFilePassphrase() {
  confirmHandsBack = true;
  return openConfirmPin('Enter the passphrase of the selected vault file.');
}

function openConfirmPin(message) {
  return new Promise((resolve) => {
    confirmPinResolver = resolve;
    document.getElementById('confirmPinMessage').textContent = message;
    document.getElementById('confirmPinError').style.display = 'none';
    const input = document.getElementById('confirmPinInput');
    input.value = '';
    document.getElementById('confirmPinModal').classList.add('active');
    input.focus();
  });
}

// Say why a file is not the newest one this computer knows, and ask whether to use it.
// Resolves true only when the person says so: false on "Do not open" and when the page locks.
function askOlder(why) {
  return new Promise((resolve) => {
    olderResolver = resolve;
    document.getElementById('olderText').textContent = why;
    document.getElementById('olderModal').classList.add('active');
    document.getElementById('olderRefuse').focus();
    // Before a session nothing locks the page, and the passphrase that was typed waits behind this
    // question. It gets the time an upgrade gets: 30 seconds without activity, and then the page
    // locks, which answers no and clears the field.
    if (!pinVerified) resetIdleTimer();
  });
}

function finishOlder(result) {
  document.getElementById('olderModal').classList.remove('active');
  document.getElementById('olderText').textContent = '';
  const resolve = olderResolver;
  olderResolver = null;
  // The question's own time limit ends with it. A session and an upgrade keep theirs.
  if (!pinVerified && !upgrading) clearTimeout(idleTimer);
  if (resolve) resolve(result);
}

function finishConfirmPin(result) {
  document.getElementById('confirmPinModal').classList.remove('active');
  document.getElementById('confirmPinInput').value = '';
  const resolve = confirmPinResolver;
  confirmPinResolver = null;
  if (resolve) resolve(result);
}

function showConfirmPinError(msg) {
  const el = document.getElementById('confirmPinError');
  el.textContent = msg;
  el.style.display = 'inline';
}

// Gate for sensitive data: ask for the PIN once, then keep it revealed until
// the next lock. The 30s idle timer re-arms while a reveal is in progress.
async function ensureRevealed() {
  if (sensitiveRevealed) return true;
  const ok = await requestPin('Enter your passphrase to view this.');
  if (ok && pinVerified) {
    sensitiveRevealed = true;
    resetIdleTimer();
  }
  return ok;
}

// Reset every sensitive view back to its hidden state.
function hideSensitiveUI() {
  closeEdit();
  pathShown = false;
  pathDisplay.textContent = '•••••••• (hidden)';
  togglePathBtn.textContent = '👁️ Show Location';

  passwordsBlurred = true;
  const container = document.getElementById('passwordsContainer');
  if (container) container.classList.add('blurred');
  const toggleBlurBtn = document.getElementById('toggleBlur');
  if (toggleBlurBtn) toggleBlurBtn.textContent = '👁️ Show';

  const list = document.getElementById('passwordsList');
  if (list) list.innerHTML = '<p class="no-passwords">Confirm your passphrase to view entries.</p>';
  const count = document.getElementById('passwordCount');
  if (count) count.textContent = '0 entries';
  const openedFilePathDiv = document.getElementById('openedFilePath');
  if (openedFilePathDiv) {
    openedFilePathDiv.style.display = 'none';
    openedFilePathDiv.textContent = '';
  }
  currentViewPath = null;
}

// Close any modal that could expose data, cancelling a pending PIN prompt.
function closeAllModals() {
  ['changePinModal', 'changePathModal', 'editEntryModal'].forEach((id) => {
    const modal = document.getElementById(id);
    if (modal) modal.classList.remove('active');
  });
  if (confirmPinResolver) finishConfirmPin(false);
  if (olderResolver) finishOlder(false);
}

// Lock the whole app: drop the in-memory PIN, hide everything, re-prompt.
function lockApp() {
  clearTimeout(idleTimer);
  const token = sessionToken;
  sessionToken = '';
  generation++;
  document.querySelectorAll('main, header').forEach(section => { section.inert = true; });
  pinVerified = false;
  sensitiveRevealed = false;
  editingIndex = null;
  hideSensitiveUI();
  closeAllModals();
  closeChange();
  closeEdit();
  closePathModal();
  document.documentElement.classList.remove('checking-session');
  document.querySelectorAll('input[type="text"], input[type="password"], textarea')
    .forEach(field => { field.value = ''; });
  for (const id of ['openedFilePath', 'message', 'foldersToCreate', 'pathValidMsg',
    'pathWarnMsg', 'pathErrorMsg', 'changePathError', 'changePinError', 'editError']) {
    document.getElementById(id).textContent = '';
  }
  generated.readOnly = true;
  pinError.style.display = 'none';
  pinMessage.textContent = 'Locked. Enter your master passphrase.';
  pinModal.classList.add('active');
  pinInput.focus();
  if (token) {
    fetch(API + '/pin/lock', {
      method: 'POST', keepalive: true, redirect: 'error', credentials: 'omit',
      headers: { 'X-SecurePass': '1', 'X-Session': token, 'Content-Type': 'application/json' },
      body: '{}'
    }).catch(() => {}); // The server also expires abandoned sessions.
  }
}

function resetIdleTimer(event) {
  // An upgrade, and a question about an older copy asked before a session, wait with passphrases typed.
  if (upgrading || (olderResolver && !pinVerified)) {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(lockApp, IDLE_MS);
    return;
  }
  if (!pinVerified) return;
  if (Date.now() >= lockDeadline) return lockApp();
  clearTimeout(idleTimer);
  lockDeadline = Math.min(Date.now() + IDLE_MS, absoluteDeadline);
  idleTimer = setTimeout(lockApp, Math.max(0, lockDeadline - Date.now()));
  if (event?.isTrusted && Date.now() - lastActivity > 3000) {
    lastActivity = Date.now();
    const epoch = generation;
    post('/activity').catch(() => {
      if (epoch === generation) lockApp();
    });
  }
}


// ====== MAIN APP ======
function setupEventListeners() {
  length.addEventListener('input', () => {
    lengthValue.textContent = length.value;
  });

  generateBtn.addEventListener('click', generatePassword);
  document.getElementById('pasteCustom').addEventListener('click', pasteCustomPassword);
  copyBtn.addEventListener('click', copyPassword);
  saveBtn.addEventListener('click', savePassword);
  togglePathBtn.addEventListener('click', togglePath);
  changePathBtn.addEventListener('click', openPathModal);

  changePinBtn.addEventListener('click', () => showChange(false));
  document.getElementById('lockBtn').addEventListener('click', lockApp);
  document.addEventListener('visibilitychange', () => {
    visibilityEpoch++;
    if (!pinVerified) return;
    document.documentElement.classList.add('checking-session');
    if (!document.hidden) checkSession();
  });
  setInterval(checkSession, 800);
  window.addEventListener('pageshow', () => { if (pinVerified) checkSession(); });
  window.addEventListener('pagehide', () => { if (pinVerified || upgrading) lockApp(); });
  document.getElementById('closePinModal').addEventListener('click', closeChange);
  document.getElementById('closePathModal').addEventListener('click', closePathModal);

  document.getElementById('changePinSubmit').addEventListener('click', changePin);
  changePinModal.addEventListener('input', resetChangePlan);
  document.getElementById('adoptVault').addEventListener('change', resetAdoptFields);
  document.getElementById('validatePathBtn').addEventListener('click', validatePath);
  document.getElementById('changePathSubmit').addEventListener('click', changePath);

  // Path input change - reset validation
  document.getElementById('newPath').addEventListener('input', resetPathValidation);

  // Browse button - calls backend API for native folder dialog
  document.getElementById('browsePathBtn').addEventListener('click', browseForFolder);


  themeSelect.addEventListener('change', (e) => {
    const app = document.getElementById('app');
    app.classList.remove('neon-theme', 'classic-theme');
    app.classList.add(e.target.value === 'neon' ? 'neon-theme' : 'classic-theme');
    localStorage.setItem('theme', e.target.value);
  });

  // Load saved theme
  const savedTheme = localStorage.getItem('theme') === 'classic' ? 'classic' : 'neon';
  themeSelect.value = savedTheme;
  document.getElementById('app').classList.add(savedTheme + '-theme');

  // Confirm-PIN modal (reveal + edit confirmation)
  document.getElementById('confirmPinSubmit').addEventListener('click', submitConfirmPin);
  document.getElementById('confirmPinCancel').addEventListener('click', () => finishConfirmPin(false));
  document.getElementById('olderRefuse').addEventListener('click', () => finishOlder(false));
  document.getElementById('olderAccept').addEventListener('click', () => finishOlder(true));
  document.getElementById('confirmPinInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') submitConfirmPin();
  });

  // Edit entry modal
  document.getElementById('editSubmit').addEventListener('click', submitEdit);
  document.getElementById('editCancel').addEventListener('click', closeEdit);
  document.getElementById('replacePassword').addEventListener('change', resetReplacement);

  // Reset the inactivity timer on any user activity
  ['mousedown', 'keydown', 'touchstart', 'scroll', 'click'].forEach((evt) => {
    document.addEventListener(evt, resetIdleTimer, { passive: true });
  });
}

async function submitConfirmPin() {
  const input = document.getElementById('confirmPinInput');
  if (confirmHandsBack) {
    if (input.value) finishConfirmPin(input.value);
    else showConfirmPinError('Enter the passphrase.');
    return;
  }
  const pending = confirmPinResolver;
  try {
    const data = await post('/pin/confirm', { pin: input.value, edit: confirmEdit });
    if (pending !== confirmPinResolver) return;
    if (data.ok) finishConfirmPin(true);
    else showConfirmPinError(data.error || 'Incorrect passphrase.');
  } catch (error) {
    showConfirmPinError('Error confirming passphrase');
  }
}

function resetReplacement() {
  const input = document.getElementById('editPassword');
  input.value = '';
  input.hidden = !document.getElementById('replacePassword').checked;
}

function closeEdit() {
  const modal = document.getElementById('editEntryModal');
  modal.classList.remove('active');
  modal.querySelectorAll('input').forEach(field => { field.value = ''; });
  document.getElementById('replacePassword').checked = false;
  resetReplacement();
  editingIndex = null;
}

function openEditModal(index, site, username) {
  closeEdit();
  editingIndex = index;
  document.getElementById('editSite').value = site;
  document.getElementById('editUsername').value = username;
  document.getElementById('editError').style.display = 'none';
  document.getElementById('editEntryModal').classList.add('active');
  document.getElementById('editSite').focus();
}

function showEditError(msg) {
  const el = document.getElementById('editError');
  el.textContent = msg;
  el.style.display = 'inline';
}

async function submitEdit() {
  const site = document.getElementById('editSite').value.trim();
  const username = document.getElementById('editUsername').value.trim();
  const replace = document.getElementById('replacePassword').checked;
  const password = document.getElementById('editPassword').value;

  if (!site || !username || (replace && !password)) {
    showEditError('Site, username, and password are required');
    return;
  }

  // Re-confirm the PIN before committing a change to the file
  if (!(await requestPin('Confirm your passphrase to save changes.', true))) return;

  try {
    const body = { index: editingIndex, site, username };
    if (replace) body.password = password;
    else body.keep_password = true;
    if (currentViewPath) body.path = currentViewPath;

    const data = await api(`${API}/passwords/update`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });

    if (data.ok) {
      closeEdit();
      showMessage('✓ Entry updated');
      // Refresh whichever list is in view
      if (currentViewPath) {
        readAndDisplayFile(currentViewPath);
      } else {
        loadPasswords();
      }
    } else {
      showEditError(data.error || 'Update failed');
    }
  } catch (error) {
    showEditError('Error updating entry');
  }
}

// Let the user supply their own password instead of generating one: make the
// output field editable, then best-effort paste from the clipboard so they can
// review it before saving. If clipboard access is blocked, they paste/type.
async function pasteCustomPassword() {
  if (!pinVerified) {
    showMessage('❌ Unlock the vault first');
    return;
  }

  generated.readOnly = false;
  generated.value = '';
  generated.focus();

  try {
    const epoch = generation;
    const text = await navigator.clipboard.readText();
    if (epoch !== generation) return;
    if (text) {
      generated.value = text;
      showMessage('✓ Pasted custom password — review, then Save');
      return;
    }
  } catch (error) {
    // Clipboard read blocked or unavailable — fall back to manual entry
  }
  showMessage('📝 Paste or type your custom password, then Save');
}

async function generatePassword() {
  if (!pinVerified) {
    showMessage('❌ Unlock the vault first');
    return;
  }

  // Get toggle states
  const uppercase = document.getElementById('optUppercase').checked;
  const lowercase = document.getElementById('optLowercase').checked;
  const numbers = document.getElementById('optNumbers').checked;
  const symbols = document.getElementById('optSymbols').checked;

  // Validate at least one option is selected
  if (!uppercase && !lowercase && !numbers && !symbols) {
    showMessage('❌ Select at least one character type');
    return;
  }

  try {
    const data = await api(`${API}/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        length: parseInt(length.value),
        uppercase,
        lowercase,
        numbers,
        symbols
      })
    });

    if (data.error) {
      showMessage(`❌ ${data.error}`);
      return;
    }

    generated.value = data.password;
    generated.readOnly = true;  // re-protect after a possible custom-entry session
    genCount++;
    showMessage('✓ Password generated');
  } catch (error) {
    showMessage('❌ Error generating password');
  }
}

async function copyPassword() {
  if (!generated.value) {
    showMessage('❌ No password to copy');
    return;
  }
  try {
    await navigator.clipboard.writeText(generated.value);
    showMessage('✓ Copied to clipboard');
  } catch (error) {
    showMessage('❌ Copy failed');
  }
}

async function savePassword() {
  if (!pinVerified) {
    showMessage('❌ Unlock the vault first');
    return;
  }

  if (!site.value || !username.value || !generated.value) {
    showMessage('❌ Please fill site, username, and generate a password');
    return;
  }

  try {
    const data = await api(`${API}/save`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        site: site.value,
        username: username.value,
        password: generated.value
      })
    });

    if (data.ok) {
      saveCount++;
      showMessage(`✓ Saved (encrypted): ${site.value}/${username.value}`);
      site.value = '';
      username.value = '';
      generated.value = '';
    } else {
      showMessage(`❌ ${data.error || 'Save failed'}`);
    }
  } catch (error) {
    showMessage('❌ Error saving password');
  }
}

async function updatePathDisplay() {
  try {
    const data = await api(`${API}/path`);
    // GET /api/path returns {path} when unlocked, otherwise an error payload
    pathDisplay.textContent = data.path || '•••••••• (hidden)';
  } catch (error) {
    pathDisplay.textContent = 'Error loading path';
    console.error('Error loading path:', error);
  }
}

async function togglePath() {
  if (pathShown) {
    pathDisplay.textContent = '•••••••• (hidden)';
    pathShown = false;
    togglePathBtn.textContent = '👁️ Show Location';
    return;
  }
  // Revealing the location requires the PIN
  if (!(await ensureRevealed())) return;
  await updatePathDisplay();
  if (!pinVerified) return;
  pathShown = true;
  togglePathBtn.textContent = '🙈 Hide Location';
}

async function openPathModal() {
  // Changing the location reveals it, so gate it behind the PIN too
  if (!(await ensureRevealed())) return;
  await updatePathDisplay();
  if (!pinVerified) return;
  pathShown = true;
  togglePathBtn.textContent = '🙈 Hide Location';
  changePathModal.classList.add('active');
  resetPathValidation();
  document.getElementById('newPath').value = '';
  document.getElementById('confirmCreateFolders').checked = false;
}

function resetAdoptFields() {
  const adopt = document.getElementById('adoptVault').checked;
  document.getElementById('adoptFields').hidden = !adopt;
  document.getElementById('adoptPrevious').value = '';
  document.getElementById('changePathSubmit').textContent = adopt ? 'Re-encrypt and switch' : 'Save Location';
}

function closePathModal() {
  document.getElementById('adoptVault').checked = false;
  resetAdoptFields();
  document.getElementById('pathCurrent').value = '';
  changePathModal.classList.remove('active');
  resetPathValidation();
}

function resetPathValidation() {
  pendingPathValidation = null;
  document.getElementById('pathValidation').style.display = 'none';
  document.getElementById('pathValidOk').style.display = 'none';
  document.getElementById('pathValidWarn').style.display = 'none';
  document.getElementById('pathValidError').style.display = 'none';
  document.getElementById('createFoldersSection').style.display = 'none';
  document.getElementById('changePathError').style.display = 'none';
  document.getElementById('confirmCreateFolders').checked = false;
}

async function validatePath() {
  const newPath = document.getElementById('newPath').value.trim();
  if (!newPath) {
    showPathError('Please enter a path');
    return;
  }

  try {
    const data = await api(`${API}/path/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: newPath })
    });


    pendingPathValidation = data;

    document.getElementById('pathValidation').style.display = 'block';

    if (!data.valid) {
      document.getElementById('pathValidError').style.display = 'block';
      document.getElementById('pathErrorMsg').textContent = data.error;
      document.getElementById('pathValidOk').style.display = 'none';
      document.getElementById('pathValidWarn').style.display = 'none';
      document.getElementById('createFoldersSection').style.display = 'none';
    } else if (data.dirs_to_create && data.dirs_to_create.length > 0) {
      // Folders need to be created
      document.getElementById('pathValidWarn').style.display = 'block';
      document.getElementById('pathWarnMsg').textContent =
        `Path valid, but ${data.dirs_to_create.length} folder(s) will be created`;
      document.getElementById('pathValidOk').style.display = 'none';
      document.getElementById('pathValidError').style.display = 'none';

      // Show folders to create
      document.getElementById('createFoldersSection').style.display = 'block';
      const folderList = document.getElementById('foldersToCreate');
      folderList.innerHTML = '';
      data.dirs_to_create.forEach(folder => {
        const li = document.createElement('li');
        li.textContent = folder;
        folderList.appendChild(li);
      });
    } else {
      // Path is fully valid
      document.getElementById('pathValidOk').style.display = 'block';
      document.getElementById('pathValidMsg').textContent =
        `Path valid: ${data.filename}` + (data.exists ? ' (file exists, will append)' : ' (new file)');
      document.getElementById('pathValidWarn').style.display = 'none';
      document.getElementById('pathValidError').style.display = 'none';
      document.getElementById('createFoldersSection').style.display = 'none';
    }
  } catch (error) {
    showPathError('Error validating path');
  }
}

async function changePath() {
  const newPath = document.getElementById('newPath').value.trim();
  if (!newPath) {
    showPathError('Path cannot be empty');
    return;
  }

  // If not validated yet, validate first
  if (!pendingPathValidation?.valid) {
    await validatePath();
    if (!pendingPathValidation || !pendingPathValidation.valid) {
      return;
    }
  }

  // Check if folders need to be created and user confirmed
  const needsConfirmation = pendingPathValidation.dirs_to_create &&
                            pendingPathValidation.dirs_to_create.length > 0;
  const confirmed = document.getElementById('confirmCreateFolders').checked;

  if (needsConfirmation && !confirmed) {
    showPathError('Please confirm folder creation by checking the box');
    return;
  }

  const current = document.getElementById('pathCurrent');
  if (!current.value) {
    showPathError('Enter your current passphrase');
    return;
  }

  try {
    const data = await api(`${API}/path`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        path: newPath,
        create_dirs: needsConfirmation,
        current: current.value,
        ...(document.getElementById('adoptVault').checked
          ? { previous: document.getElementById('adoptPrevious').value } : {})
      })
    });

    if (data.ok) {
      closePathModal();
      hideSensitiveUI();
      // Directly update the display with the returned path (already revealed)
      pathDisplay.textContent = data.path;
      pathShown = true;
      togglePathBtn.textContent = '🙈 Hide Location';
      showMessage(`✓ Save location updated: ${data.path}`);
    } else {
      showPathError(data.error || 'Error updating path');
    }
  } catch (error) {
    showPathError('Error updating path');
  }
}

function showPathError(msg) {
  document.getElementById('changePathError').textContent = msg;
  document.getElementById('changePathError').style.display = 'inline';
}

function resetChangePlan() {
  changeRevision++;
  changePlan = null;
  document.getElementById('vaultPlan').replaceChildren();
  document.getElementById('changePinSubmit').textContent = 'Review vaults';
}

function showChange(upgrade) {
  resetChangePlan();
  if (upgrade) idleTimer = setTimeout(lockApp, IDLE_MS);
  upgrading = upgrade;
  if (upgrade) pinModal.classList.remove('active');
  // An upgrade makes new keys in any case, so there is nothing to ask.
  document.getElementById('suspectedChoice').hidden = upgrade;
  document.getElementById('changeInfo').textContent = upgrade
    ? 'Upgrade required. Back up settings and every listed vault first. This converts older records, including any plaintext. You may keep your passphrase if it already has 15–256 characters.'
    : 'Check every listed file. Register other working vaults via Change Path first. Backups and unlisted files keep their previous phrase. Use a unique new passphrase of 15–256 characters.';
  document.getElementById('changePinError').textContent = '';
  changePinModal.classList.add('active');
  document.getElementById('currentPinInput').focus();
}

function closeChange() {
  resetChangePlan();
  if (upgrading) clearTimeout(idleTimer);
  changePinModal.classList.remove('active');
  changePinModal.querySelectorAll('input').forEach(field => {
    if (field.type === 'radio') field.checked = false;
    else field.value = '';
  });
  if (upgrading) pinModal.classList.add('active');
  upgrading = false;
}

function holdChangeInputs(hold) {
  changePinModal.querySelectorAll('input').forEach(field => {
    if (field.type === 'radio') field.disabled = hold;
    else field.readOnly = hold;
  });
}

async function changePin() {
  const newPin = document.getElementById('newPinInput');
  const currentPin = document.getElementById('currentPinInput');
  const suspected = document.getElementById('suspectedYes');
  const button = document.getElementById('changePinSubmit');
  const error = document.getElementById('changePinError');
  error.style.display = 'block';
  if (newPin.value !== document.getElementById('repeatPinInput').value) {
    error.textContent = 'New passphrases do not match.';
    return;
  }
  if (!upgrading && !suspected.checked && !document.getElementById('suspectedNo').checked) {
    error.textContent = 'Answer whether someone else could know your current passphrase.';
    return;
  }
  if (!upgrading && suspected.checked
      && newPin.value.normalize('NFKC') === currentPin.value.normalize('NFKC')) {
    error.textContent = 'Choose a new passphrase. The current one may be known.';
    return;
  }
  const revision = changeRevision;
  const commit = changePlan !== null;
  const epoch = generation;
  error.textContent = '';
  button.disabled = true;
  document.getElementById('closePinModal').disabled = commit;
  holdChangeInputs(commit);
  try {
    const data = commit
      ? await post('/pin/change', {
        current: currentPin.value, pin: newPin.value, upgrade: upgrading, vaults: changePlan,
        ...(upgrading ? {} : { suspected: suspected.checked })
      })
      : await post('/pin/plan', { current: currentPin.value, upgrade: upgrading });
    if (revision !== changeRevision) return;
    if (!data.ok) {
      resetChangePlan();
      error.textContent = data.error || 'Change failed.';
      return;
    }
    if (!commit) {
      changePlan = data.vaults;
      for (const item of changePlan) {
        const row = document.createElement('li');
        row.textContent = item.path + ' — ' + item.count + ' entries';
        document.getElementById('vaultPlan').appendChild(row);
      }
      button.textContent = 'Confirm and re-encrypt listed vaults';
      return;
    }
    lockChannel?.postMessage('phrase-changed');
    lockApp();
    pinMessage.textContent = 'Listed vaults updated. Unlock with your new passphrase.';
  } catch {
    if (epoch === generation) {
      resetChangePlan();
      error.textContent = 'Check your local profile before retrying.';
    }
  } finally {
    button.disabled = false;
    document.getElementById('closePinModal').disabled = false;
    holdChangeInputs(false);
  }
}


function showMessage(msg) {
  message.textContent = msg;
  message.style.display = 'block';
  setTimeout(() => {
    message.style.display = 'none';
  }, 4000);
}

async function browseForFolder() {
  try {
    showMessage('📂 Opening folder browser...');

    const data = await api(`${API}/path/browse`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    });


    if (data.ok) {
      document.getElementById('newPath').value = data.path;
      resetPathValidation();
      showMessage('📂 Folder selected: ' + data.folder);
      // Auto-validate the selected path
      validatePath();
    } else {
      if (data.error === 'No folder selected') {
        showMessage('📂 Folder selection cancelled');
      } else {
        showMessage('❌ ' + (data.error || 'Error opening folder browser'));
      }
    }
  } catch (error) {
    showMessage('❌ Error opening folder browser');
    console.error('Browse error:', error);
  }
}

// ====== PASSWORD VIEWER ======

function setupPasswordViewer() {
  const toggleBlurBtn = document.getElementById('toggleBlur');
  const loadPasswordsBtn = document.getElementById('loadPasswords');
  const openFileBtn = document.getElementById('openFileBtn');


  toggleBlurBtn.addEventListener('click', async () => {
    if (passwordsBlurred) {
      if (await ensureRevealed()) await loadPasswords();
    } else {
      sensitiveRevealed = false;
      hideSensitiveUI();
      try {
        await post('/pin/hide');
      } catch {
        lockApp();
      }
    }
  });

  loadPasswordsBtn.addEventListener('click', async () => {
    if (!(await ensureRevealed())) return;
    loadPasswords();
  });
  openFileBtn.addEventListener('click', async () => {
    if (!(await ensureRevealed())) return;
    openPasswordFile();
  });
}

async function loadPasswords() {
  if (!pinVerified) {
    showMessage('❌ Unlock the vault first');
    return;
  }

  try {
    const data = await api(`${API}/passwords`);

    if (data.ok && sensitiveRevealed) {
      currentViewPath = null;
      document.getElementById('openedFilePath').textContent = '';
      revealPasswordsContainer();
      displayPasswords(data.entries);
      document.getElementById('passwordCount').textContent = `${data.count} entries`;
      showMessage(`✓ Loaded ${data.count} password(s)`);
    } else {
      showMessage(`❌ ${data.error || 'Error loading passwords'}`);
    }
  } catch (error) {
    showMessage('❌ Error loading passwords');
    console.error('Load passwords error:', error);
  }
}

function displayPasswords(entries) {
  closeEdit();  // an open edit belongs to the list this one replaces
  const list = document.getElementById('passwordsList');
  list.replaceChildren();
  function add(parent, tag, className, text = '') {
    const node = document.createElement(tag);
    node.className = className;
    node.textContent = text;
    parent.appendChild(node);
    return node;
  }

  if (!entries.length) add(list, 'p', 'no-passwords', 'No passwords saved yet');
  entries.forEach((entry, index) => {
    const { site, username, password } = JSON.parse(entry);
    const card = add(list, 'div', 'password-entry');
    const header = add(card, 'div', 'password-entry-header');
    add(header, 'span', 'password-site', site);
    add(header, 'button', 'edit-btn', '✏️ Edit').addEventListener('click',
      () => openEditModal(index, site, username));
    for (const [label, value] of [['User', username], ['Pass', password]]) {
      const row = add(card, 'div', 'password-row');
      add(row, 'span', 'password-label', label + ':');
      add(row, 'span', 'password-value', value);
      add(row, 'button', 'copy-btn', '📋').addEventListener('click',
        () => copyToClipboard(value, label));
    }
  });
}

function revealPasswordsContainer() {
  const container = document.getElementById('passwordsContainer');
  if (container) container.classList.remove('blurred');
  passwordsBlurred = false;
  const toggleBlurBtn = document.getElementById('toggleBlur');
  if (toggleBlurBtn) toggleBlurBtn.textContent = '🙈 Hide';
}

async function copyToClipboard(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    showMessage(`✓ ${label} copied to clipboard`);
  } catch (error) {
    showMessage(`❌ Failed to copy ${label}`);
  }
}

// ====== OPEN FILE FROM ANYWHERE ======
async function openPasswordFile() {
  if (!pinVerified) {
    showMessage('❌ Unlock the vault first');
    return;
  }

  try {
    showMessage('📂 Opening file browser...');

    // First, browse for a file
    const browseData = await api(`${API}/file/browse`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    });

    if (!browseData.ok) {
      if (browseData.error === 'No file selected') {
        showMessage('📂 File selection cancelled');
      } else {
        showMessage('❌ ' + (browseData.error || 'Error opening file browser'));
      }
      return;
    }

    // The server has moved to the chosen file, so another file still in view can
    // no longer be edited. Take it off the screen, whether or not this one opens.
    if (currentViewPath && currentViewPath !== browseData.path) hideSensitiveUI();

    // Now read the selected file with its own passphrase. The typed value lives
    // only inside this callback. It ends as soon as the request has left, or, when
    // the file is an older copy, as soon as the person has answered or the page locks.
    const data = await requestFilePassphrase().then(async pin => {
      if (!pin) return false;
      const read = { path: browseData.path, pin };
      let answer = await post('/file/read', read);
      // The yes is the reason that was shown, sent back: as at unlock, a file that has changed
      // meanwhile is asked about again.
      while (answer.older) {
        if (!(await askOlder(answer.older))) return pinVerified && { error: 'Not opened.' };
        answer = await post('/file/read', { ...read, accept_older: answer.older });
      }
      return answer;
    });
    if (data) showFile(data);
  } catch (error) {
    showMessage('❌ Error opening password file');
    console.error('Open file error:', error);
  }
}

// Read the viewed file again. The session holds its key, so only the path is sent.
async function readAndDisplayFile(path) {
  showFile(await post('/file/read', { path }));
}

// Render a file that was read, tracking it as the current edit target.
function showFile(readData) {
  if (readData.ok && sensitiveRevealed) {
    currentViewPath = readData.path;  // edits target this file, not the default store
    revealPasswordsContainer();
    displayPasswords(readData.entries);
    document.getElementById('passwordCount').textContent = `${readData.count} entries`;

    // Show the opened file path (escaped — paths can contain HTML metacharacters)
    const openedFilePathDiv = document.getElementById('openedFilePath');
    openedFilePathDiv.style.display = 'block';
    openedFilePathDiv.textContent = `📂 Viewing: ${shortenPath(readData.path)}`;

    showMessage(`✓ Opened: ${readData.count} password(s) from file`);
  } else {
    showMessage(`❌ ${readData.error || 'Error reading file'}`);
  }
}

function shortenPath(path) {
  if (path.length > 50) {
    return '...' + path.substring(path.length - 47);
  }
  return path;
}
