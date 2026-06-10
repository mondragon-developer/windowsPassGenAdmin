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
let confirmPinResolver = null;      // resolves the pending requestPin() promise
let idleTimer = null;
const IDLE_MS = 30000;              // lock after 30s of inactivity

// Initialize
document.addEventListener('DOMContentLoaded', function() {
  initPinFlow();
  setupEventListeners();
  setupPasswordViewer();
  checkForUpdates();
  displayAppVersion();
});

// ====== VERSION DISPLAY ======
async function displayAppVersion() {
  try {
    const response = await fetch(`${API}/version`);
    const data = await response.json();
    const versionEl = document.getElementById('appVersion');
    if (versionEl && data.version) {
      versionEl.textContent = `v${data.version}`;
    }
  } catch (error) {
    console.log('Version fetch skipped:', error.message);
  }
}

// ====== UPDATE CHECKER ======
async function checkForUpdates() {
  try {
    const response = await fetch(`${API}/check-update`);
    const data = await response.json();

    if (data.ok && data.update_available) {
      showUpdateBanner(data);
    }
  } catch (error) {
    // Silently fail - update check is not critical
    console.log('Update check skipped:', error.message);
  }
}

function showUpdateBanner(data) {
  const banner = document.getElementById('updateBanner');
  const message = document.getElementById('updateMessage');
  const link = document.getElementById('updateLink');
  const dismissBtn = document.getElementById('dismissUpdate');
  const updateNowBtn = document.getElementById('updateNowBtn');

  // Check if user dismissed this version
  const dismissedVersion = localStorage.getItem('dismissedUpdateVersion');
  if (dismissedVersion === data.latest_version) {
    return;
  }

  message.textContent = `New version available: v${data.latest_version} (you have v${data.current_version})`;
  link.href = data.release_url;
  banner.style.display = 'flex';

  dismissBtn.addEventListener('click', () => {
    banner.style.display = 'none';
    localStorage.setItem('dismissedUpdateVersion', data.latest_version);
  });

  updateNowBtn.addEventListener('click', () => {
    startAutoUpdate();
  });
}

async function startAutoUpdate() {
  const updateModal = document.getElementById('updateModal');
  const updateStatus = document.getElementById('updateStatus');
  const updateProgressBar = document.getElementById('updateProgressBar');
  const updateError = document.getElementById('updateError');

  // Show modal
  updateModal.classList.add('active');
  updateError.style.display = 'none';
  updateProgressBar.style.width = '10%';

  try {
    // Step 1: Download update
    updateStatus.textContent = 'Downloading update... This may take a minute.';
    updateProgressBar.style.width = '30%';

    const downloadResponse = await fetch(`${API}/download-update`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    });

    const downloadData = await downloadResponse.json();

    if (!downloadData.ok) {
      throw new Error(downloadData.error || 'Download failed');
    }

    updateProgressBar.style.width = '70%';
    updateStatus.textContent = 'Installing update...';

    // Step 2: Run updater
    const runResponse = await fetch(`${API}/run-updater`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ updater_script: downloadData.updater_script })
    });

    const runData = await runResponse.json();

    if (!runData.ok) {
      throw new Error(runData.error || 'Update failed');
    }

    updateProgressBar.style.width = '100%';
    updateStatus.textContent = 'Update complete! App will restart...';

    // App will close automatically

  } catch (error) {
    updateError.textContent = `Update failed: ${error.message}. Please use Manual Download instead.`;
    updateError.style.display = 'block';
    updateProgressBar.style.width = '0%';
    updateStatus.textContent = 'Update failed';

    // Close modal after 5 seconds
    setTimeout(() => {
      updateModal.classList.remove('active');
    }, 5000);
  }
}

// ====== PIN FLOW ======
function initPinFlow() {
  fetch(`${API}/pin/status`)
    .then(r => r.json())
    .then(data => {
      if (data.has_pin) {
        pinMessage.textContent = 'Enter your PIN or passphrase to unlock the app.';
      } else {
        pinMessage.textContent = 'First time? Set a PIN or passphrase (4+ characters) to unlock the app.';
      }
      pinModal.classList.add('active');
      pinInput.focus();
    });
}

// Submit the unlock field on Enter for keyboard users
pinInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') pinSubmit.click();
});

pinSubmit.addEventListener('click', async () => {
  const pinValue = pinInput.value;
  if (pinValue.length < 4) {
    showPinError('Enter at least 4 characters');
    return;
  }

  try {
    const response = await fetch(`${API}/pin/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: pinValue })
    });
    const data = await response.json();

    if (data.ok) {
      onUnlocked('✓ PIN verified! Passwords will be encrypted.');
    } else if (data.is_new) {
      // Setting PIN for first time
      await fetch(`${API}/pin/set`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin: pinValue })
      });
      onUnlocked('✓ PIN set! Your passwords will be encrypted with this PIN.');
    } else {
      showPinError('Wrong PIN');
    }
  } catch (error) {
    showPinError('Error verifying PIN');
  }
});

function showPinError(msg) {
  pinError.textContent = msg;
  pinError.style.display = 'inline';
}

// Run after a successful unlock (startup or post-lock). Sensitive views start
// hidden every time, and the inactivity timer begins counting down.
function onUnlocked(msg) {
  pinVerified = true;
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
function requestPin(message) {
  return new Promise((resolve) => {
    confirmPinResolver = resolve;
    document.getElementById('confirmPinMessage').textContent =
      message || 'Enter your PIN to continue.';
    document.getElementById('confirmPinError').style.display = 'none';
    const input = document.getElementById('confirmPinInput');
    input.value = '';
    document.getElementById('confirmPinModal').classList.add('active');
    input.focus();
  });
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
  const ok = await requestPin('Enter your PIN to view this.');
  if (ok) {
    sensitiveRevealed = true;
    resetIdleTimer();
  }
  return ok;
}

// Reset every sensitive view back to its hidden state.
function hideSensitiveUI() {
  pathShown = false;
  pathDisplay.textContent = '•••••••• (hidden)';
  togglePathBtn.textContent = '👁️ Show Location';

  passwordsBlurred = true;
  const container = document.getElementById('passwordsContainer');
  if (container) container.classList.add('blurred');
  const toggleBlurBtn = document.getElementById('toggleBlur');
  if (toggleBlurBtn) toggleBlurBtn.textContent = '👁️ Show';

  const list = document.getElementById('passwordsList');
  if (list) list.innerHTML = '<p class="no-passwords">Locked — reveal with PIN to view entries.</p>';
  const count = document.getElementById('passwordCount');
  if (count) count.textContent = '0 entries';
  const openedFilePathDiv = document.getElementById('openedFilePath');
  if (openedFilePathDiv) openedFilePathDiv.style.display = 'none';
  currentViewPath = null;
}

// Close any modal that could expose data, cancelling a pending PIN prompt.
function closeAllModals() {
  ['changePinModal', 'changePathModal', 'editEntryModal'].forEach((id) => {
    const modal = document.getElementById(id);
    if (modal) modal.classList.remove('active');
  });
  if (confirmPinResolver) finishConfirmPin(false);
}

// Lock the whole app: drop the in-memory PIN, hide everything, re-prompt.
async function lockApp() {
  if (idleTimer) {
    clearTimeout(idleTimer);
    idleTimer = null;
  }
  pinVerified = false;
  sensitiveRevealed = false;
  hideSensitiveUI();
  closeAllModals();
  try {
    await fetch(`${API}/pin/lock`, { method: 'POST' });
  } catch (error) {
    // Even if the server call fails, the UI is locked client-side
  }
  pinInput.value = '';
  pinError.style.display = 'none';
  pinMessage.textContent = 'Locked due to inactivity. Enter your PIN to unlock.';
  pinModal.classList.add('active');
  pinInput.focus();
}

// Restart the inactivity countdown; no-op while the app is locked.
function resetIdleTimer() {
  if (!pinVerified) return;
  if (idleTimer) clearTimeout(idleTimer);
  idleTimer = setTimeout(lockApp, IDLE_MS);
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

  changePinBtn.addEventListener('click', () => changePinModal.classList.add('active'));
  document.getElementById('closePinModal').addEventListener('click', () => changePinModal.classList.remove('active'));
  document.getElementById('closePathModal').addEventListener('click', closePathModal);

  document.getElementById('changePinSubmit').addEventListener('click', changePin);
  document.getElementById('validatePathBtn').addEventListener('click', validatePath);
  document.getElementById('changePathSubmit').addEventListener('click', changePath);

  // Path input change - reset validation
  document.getElementById('newPath').addEventListener('input', resetPathValidation);

  // Browse button - calls backend API for native folder dialog
  document.getElementById('browsePathBtn').addEventListener('click', browseForFolder);

  // Setup path preset buttons
  setupPathPresetButtons();

  themeSelect.addEventListener('change', (e) => {
    const app = document.getElementById('app');
    app.classList.remove('neon-theme', 'classic-theme');
    app.classList.add(e.target.value === 'neon' ? 'neon-theme' : 'classic-theme');
    localStorage.setItem('theme', e.target.value);
  });

  // Load saved theme
  const savedTheme = localStorage.getItem('theme') || 'neon';
  themeSelect.value = savedTheme;
  document.getElementById('app').classList.add(savedTheme + '-theme');

  // Confirm-PIN modal (reveal + edit confirmation)
  document.getElementById('confirmPinSubmit').addEventListener('click', submitConfirmPin);
  document.getElementById('confirmPinCancel').addEventListener('click', () => finishConfirmPin(false));
  document.getElementById('confirmPinInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') submitConfirmPin();
  });

  // Edit entry modal
  document.getElementById('editSubmit').addEventListener('click', submitEdit);
  document.getElementById('editCancel').addEventListener('click', () => {
    document.getElementById('editEntryModal').classList.remove('active');
  });
  document.getElementById('editPwToggle').addEventListener('click', toggleEditPassword);

  // Reset the inactivity timer on any user activity
  ['mousedown', 'keydown', 'touchstart', 'scroll', 'click'].forEach((evt) => {
    document.addEventListener(evt, resetIdleTimer, { passive: true });
  });
}

async function submitConfirmPin() {
  const pin = document.getElementById('confirmPinInput').value;
  if (pin.length < 4) {
    showConfirmPinError('Enter at least 4 characters');
    return;
  }
  try {
    const response = await fetch(`${API}/pin/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin })
    });
    const data = await response.json();
    if (data.ok) {
      finishConfirmPin(true);
    } else {
      showConfirmPinError('Wrong PIN');
    }
  } catch (error) {
    showConfirmPinError('Error verifying PIN');
  }
}

function toggleEditPassword() {
  const input = document.getElementById('editPassword');
  const toggle = document.getElementById('editPwToggle');
  if (input.type === 'password') {
    input.type = 'text';
    toggle.textContent = '🙈 Hide';
  } else {
    input.type = 'password';
    toggle.textContent = '👁️ Show';
  }
}

function openEditModal(index, site, username, password) {
  editingIndex = index;
  document.getElementById('editSite').value = site;
  document.getElementById('editUsername').value = username;
  const pw = document.getElementById('editPassword');
  pw.value = password;
  pw.type = 'password';
  document.getElementById('editPwToggle').textContent = '👁️ Show';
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
  const password = document.getElementById('editPassword').value;

  if (!site || !username || !password) {
    showEditError('Site, username, and password are required');
    return;
  }

  // Re-confirm the PIN before committing a change to the file
  if (!(await requestPin('Enter your PIN to save changes.'))) return;

  try {
    const body = { index: editingIndex, site, username, password };
    if (currentViewPath) body.path = currentViewPath;

    const response = await fetch(`${API}/passwords/update`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const data = await response.json();

    if (data.ok) {
      document.getElementById('editEntryModal').classList.remove('active');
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
    showMessage('❌ Please verify PIN first');
    return;
  }

  generated.readOnly = false;
  generated.value = '';
  generated.focus();

  try {
    const text = await navigator.clipboard.readText();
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
    showMessage('❌ Please verify PIN first');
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
    const response = await fetch(`${API}/generate`, {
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
    const data = await response.json();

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
    showMessage('❌ Please verify PIN first');
    return;
  }

  if (!site.value || !username.value || !generated.value) {
    showMessage('❌ Please fill site, username, and generate a password');
    return;
  }

  try {
    const response = await fetch(`${API}/save`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        site: site.value,
        username: username.value,
        password: generated.value
      })
    });
    const data = await response.json();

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
    const response = await fetch(`${API}/path`);
    const data = await response.json();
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
  pathShown = true;
  togglePathBtn.textContent = '🙈 Hide Location';
}

async function openPathModal() {
  // Changing the location reveals it, so gate it behind the PIN too
  if (!(await ensureRevealed())) return;
  await updatePathDisplay();
  pathShown = true;
  togglePathBtn.textContent = '🙈 Hide Location';
  // Rebuild presets now that the real home directory is visible
  setupPathPresetButtons();
  changePathModal.classList.add('active');
  resetPathValidation();
  document.getElementById('newPath').value = '';
  document.getElementById('confirmCreateFolders').checked = false;
}

function closePathModal() {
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
    const response = await fetch(`${API}/path/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: newPath })
    });

    if (!response.ok) {
      showPathError('Server error validating path');
      return;
    }

    const data = await response.json();
    console.log('Validation result:', data);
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
  if (!pendingPathValidation) {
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

  try {
    const response = await fetch(`${API}/path`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        path: newPath,
        create_dirs: needsConfirmation
      })
    });
    const data = await response.json();

    if (data.ok) {
      closePathModal();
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

async function changePin() {
  const newPinInput = document.getElementById('newPinInput');
  const newPin = newPinInput.value;

  if (newPin.length < 4) {
    document.getElementById('changePinError').textContent = 'Enter at least 4 characters';
    document.getElementById('changePinError').style.display = 'inline';
    return;
  }

  try {
    const response = await fetch(`${API}/pin/set`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: newPin })
    });
    const data = await response.json();

    if (data.ok) {
      changePinModal.classList.remove('active');
      newPinInput.value = '';
      showMessage('✓ PIN changed! New passwords will use this PIN.');
    } else {
      document.getElementById('changePinError').textContent = data.error || 'Error changing PIN';
      document.getElementById('changePinError').style.display = 'inline';
    }
  } catch (error) {
    document.getElementById('changePinError').textContent = 'Error changing PIN';
    document.getElementById('changePinError').style.display = 'inline';
  }
}

function showMessage(msg) {
  message.textContent = msg;
  message.style.display = 'block';
  setTimeout(() => {
    message.style.display = 'none';
  }, 4000);
}

function setupPathPresetButtons() {
  const container = document.getElementById('quickLocationBtns');
  const newPathInput = document.getElementById('newPath');

  // Get user's home directory from current path (we'll detect from the server's default)
  // Create buttons with placeholder paths that will work cross-platform
  const userHome = detectUserHome();

  const presets = [
    { label: '📄 Documents (Default)', path: userHome + '\\Documents\\passwords.txt' },
    { label: '🖥️ Desktop', path: userHome + '\\Desktop\\passwords.txt' },
    { label: '📁 Home Folder', path: userHome + '\\passwords.txt' }
  ];

  container.innerHTML = '';
  presets.forEach(preset => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'example-btn';
    btn.setAttribute('data-path', preset.path);
    btn.textContent = preset.label;
    btn.addEventListener('click', function(e) {
      e.preventDefault();
      newPathInput.value = preset.path;
      newPathInput.focus();
      resetPathValidation();
      validatePath();
    });
    container.appendChild(btn);
  });
}

function detectUserHome() {
  // Try to detect user home from the current path display or use environment hints
  // For Windows, use a common pattern
  const pathDisplay = document.getElementById('pathDisplay');
  if (pathDisplay && pathDisplay.textContent) {
    const match = pathDisplay.textContent.match(/^([A-Z]:\\Users\\[^\\]+)/i);
    if (match) {
      return match[1];
    }
  }
  // Fallback: use C:\Users\%USERNAME% pattern (will be resolved by backend)
  return 'C:\\Users\\' + (window.navigator.userAgent.includes('Windows') ? '%USERPROFILE%' : 'User');
}

async function browseForFolder() {
  try {
    showMessage('📂 Opening folder browser...');

    const response = await fetch(`${API}/path/browse`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    });

    const data = await response.json();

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
  const passwordsContainer = document.getElementById('passwordsContainer');

  toggleBlurBtn.addEventListener('click', async () => {
    if (passwordsBlurred) {
      // Unblurring exposes saved passwords, so require the PIN first
      if (!(await ensureRevealed())) return;
      passwordsContainer.classList.remove('blurred');
      passwordsBlurred = false;
      toggleBlurBtn.textContent = '🙈 Hide';
    } else {
      passwordsContainer.classList.add('blurred');
      passwordsBlurred = true;
      toggleBlurBtn.textContent = '👁️ Show';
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
    showMessage('❌ Please verify PIN first');
    return;
  }

  try {
    const response = await fetch(`${API}/passwords`);
    const data = await response.json();

    if (data.ok) {
      currentViewPath = null;  // viewing the default store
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
  const passwordsList = document.getElementById('passwordsList');
  passwordsList.innerHTML = '';

  if (!entries || entries.length === 0) {
    passwordsList.innerHTML = '<p class="no-passwords">No passwords saved yet</p>';
    return;
  }

  entries.forEach((entry, index) => {
    const entryDiv = document.createElement('div');
    entryDiv.className = 'password-entry';

    // Parse the entry format: "SITE NAME: xxx, USER NAME: xxx, PASSWORD: xxx"
    const parsed = parsePasswordEntry(entry);

    if (parsed.error) {
      // Decryption error or invalid format
      entryDiv.innerHTML = `
        <div class="password-entry-header">
          <span class="password-site decrypt-error">${escapeHtml(entry)}</span>
        </div>
      `;
    } else {
      // Every value is HTML-escaped so special chars (< > " & ') render as text
      // instead of breaking the markup. The copy/edit values ride in data-
      // attributes (read back via dataset, which auto-decodes the entities) so we
      // never have to smuggle quotes through an inline handler.
      entryDiv.innerHTML = `
        <div class="password-entry-header">
          <span class="password-site">${escapeHtml(parsed.site)}</span>
          <button class="edit-btn" data-index="${index}" data-site="${escapeHtml(parsed.site)}" data-username="${escapeHtml(parsed.username)}" data-pw="${escapeHtml(parsed.password)}">✏️ Edit</button>
        </div>
        <div class="password-row">
          <span class="password-label">User:</span>
          <span class="password-value">${escapeHtml(parsed.username)}</span>
          <button class="copy-btn" data-copy="${escapeHtml(parsed.username)}" data-label="Username">📋</button>
        </div>
        <div class="password-row">
          <span class="password-label">Pass:</span>
          <span class="password-value">${escapeHtml(parsed.password)}</span>
          <button class="copy-btn" data-copy="${escapeHtml(parsed.password)}" data-label="Password">📋</button>
        </div>
      `;
    }

    passwordsList.appendChild(entryDiv);
  });

  // Wire copy buttons after building the list — dataset.copy returns the original
  // text with entities decoded, so the clipboard gets the exact password.
  passwordsList.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', () => copyToClipboard(btn.dataset.copy, btn.dataset.label));
  });

  // Wire edit buttons — dataset values are the decoded originals to prefill the form.
  passwordsList.querySelectorAll('.edit-btn').forEach((btn) => {
    btn.addEventListener('click', () => openEditModal(
      parseInt(btn.dataset.index, 10), btn.dataset.site, btn.dataset.username, btn.dataset.pw
    ));
  });
}

function revealPasswordsContainer() {
  const container = document.getElementById('passwordsContainer');
  if (container) container.classList.remove('blurred');
  passwordsBlurred = false;
  const toggleBlurBtn = document.getElementById('toggleBlur');
  if (toggleBlurBtn) toggleBlurBtn.textContent = '🙈 Hide';
}

function parsePasswordEntry(entry) {
  const trimmed = entry.trim();

  // Status messages from the backend (decrypt failures, "PIN required", legacy
  // file notices) all arrive wrapped in brackets. A real entry never is, so a
  // whole-string bracket match reliably flags every status line as an error.
  if (/^\[.*\]$/.test(trimmed)) {
    return { error: true };
  }

  // New format: one JSON object per entry. Fields keep commas/quotes intact.
  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed);
      if (obj && obj.site != null && obj.username != null && obj.password != null) {
        return {
          site: String(obj.site),
          username: String(obj.username),
          password: String(obj.password),
          error: false
        };
      }
    } catch (e) {
      // Not valid JSON — drop through to the legacy text parser below.
    }
  }

  // Legacy format: "SITE NAME: xxx, USER NAME: xxx, PASSWORD: xxx"
  const siteMatch = entry.match(/SITE NAME:\s*([^,]+)/i);
  const userMatch = entry.match(/USER NAME:\s*([^,]+)/i);
  const passMatch = entry.match(/PASSWORD:\s*(.+)$/i);

  if (siteMatch && userMatch && passMatch) {
    return {
      site: siteMatch[1].trim(),
      username: userMatch[1].trim(),
      password: passMatch[1].trim(),
      error: false
    };
  }

  // If parsing failed, return as error
  return { error: true };
}

// HTML-escape a value before it goes into innerHTML or an attribute. & must be
// replaced first, otherwise it would double-encode the entities added afterwards.
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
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
    showMessage('❌ Please verify PIN first');
    return;
  }

  try {
    showMessage('📂 Opening file browser...');

    // First, browse for a file
    const browseResponse = await fetch(`${API}/file/browse`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    });
    const browseData = await browseResponse.json();

    if (!browseData.ok) {
      if (browseData.error === 'No file selected') {
        showMessage('📂 File selection cancelled');
      } else {
        showMessage('❌ ' + (browseData.error || 'Error opening file browser'));
      }
      return;
    }

    // Now read the selected file
    await readAndDisplayFile(browseData.path);
  } catch (error) {
    showMessage('❌ Error opening password file');
    console.error('Open file error:', error);
  }
}

// Read a specific file and render it, tracking it as the current edit target.
async function readAndDisplayFile(path) {
  const readResponse = await fetch(`${API}/file/read`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ path })
  });
  const readData = await readResponse.json();

  if (readData.ok) {
    currentViewPath = readData.path;  // edits target this file, not the default store
    revealPasswordsContainer();
    displayPasswords(readData.entries);
    document.getElementById('passwordCount').textContent = `${readData.count} entries`;

    // Show the opened file path (escaped — paths can contain HTML metacharacters)
    const openedFilePathDiv = document.getElementById('openedFilePath');
    openedFilePathDiv.style.display = 'block';
    openedFilePathDiv.innerHTML = `<strong>📂 Viewing:</strong> ${escapeHtml(shortenPath(readData.path))}`;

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
