// PIN State
let pinVerified = false;
let genCount = 0;
let saveCount = 0;
let pendingPathValidation = null;

// API Base URL - use current host/port
const API = window.location.origin + '/api';

// DOM Elements
const pinModal = document.getElementById('pinModal');
const pin1 = document.getElementById('pin1');
const pin2 = document.getElementById('pin2');
const pin3 = document.getElementById('pin3');
const pin4 = document.getElementById('pin4');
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

// Initialize
document.addEventListener('DOMContentLoaded', function() {
  initPinFlow();
  setupEventListeners();
  updatePathDisplay();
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
        pinMessage.textContent = 'Enter your 4-digit PIN to unlock the app.';
      } else {
        pinMessage.textContent = 'First time? Set a 4-digit PIN to unlock the app.';
      }
      pinModal.classList.add('active');
      pin1.focus();
    });
}

// PIN digit input auto-advance
[pin1, pin2, pin3, pin4].forEach((input, index) => {
  input.addEventListener('input', (e) => {
    if (e.target.value) {
      const next = [pin1, pin2, pin3, pin4][index + 1];
      if (next) next.focus();
    }
  });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Backspace' && !e.target.value) {
      const prev = [pin1, pin2, pin3, pin4][index - 1];
      if (prev) prev.focus();
    }
  });
});

pinSubmit.addEventListener('click', async () => {
  const pinValue = pin1.value + pin2.value + pin3.value + pin4.value;
  if (pinValue.length !== 4) {
    showPinError('Please enter 4 digits');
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
      pinVerified = true;
      pinModal.classList.remove('active');
      showMessage('✓ PIN verified! Passwords will be encrypted.');
      updatePathDisplay();
    } else if (data.is_new) {
      // Setting PIN for first time
      await fetch(`${API}/pin/set`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin: pinValue })
      });
      pinVerified = true;
      pinModal.classList.remove('active');
      showMessage('✓ PIN set! Your passwords will be encrypted with this PIN.');
      updatePathDisplay();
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

// ====== MAIN APP ======
function setupEventListeners() {
  length.addEventListener('input', () => {
    lengthValue.textContent = length.value;
  });

  generateBtn.addEventListener('click', generatePassword);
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
    pathDisplay.textContent = data.path;
  } catch (error) {
    pathDisplay.textContent = 'Error loading path';
    console.error('Error loading path:', error);
  }
}

function togglePath() {
  pathDisplay.classList.toggle('path-hidden');
  togglePathBtn.textContent = pathDisplay.classList.contains('path-hidden') ? '👁️ Show Path' : '👁️ Hide Path';
}

function openPathModal() {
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
      // Directly update the display with the returned path
      pathDisplay.textContent = data.path;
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
  const p1 = document.getElementById('newPin1').value;
  const p2 = document.getElementById('newPin2').value;
  const p3 = document.getElementById('newPin3').value;
  const p4 = document.getElementById('newPin4').value;
  const newPin = p1 + p2 + p3 + p4;

  if (newPin.length !== 4) {
    document.getElementById('changePinError').textContent = 'Please enter 4 digits';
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
      document.getElementById('newPin1').value = '';
      document.getElementById('newPin2').value = '';
      document.getElementById('newPin3').value = '';
      document.getElementById('newPin4').value = '';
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
let currentOpenedFile = null; // Track if viewing a different file

function setupPasswordViewer() {
  const toggleBlurBtn = document.getElementById('toggleBlur');
  const loadPasswordsBtn = document.getElementById('loadPasswords');
  const openFileBtn = document.getElementById('openFileBtn');
  const passwordsContainer = document.getElementById('passwordsContainer');

  toggleBlurBtn.addEventListener('click', () => {
    passwordsBlurred = !passwordsBlurred;
    if (passwordsBlurred) {
      passwordsContainer.classList.add('blurred');
      toggleBlurBtn.textContent = '👁️ Show';
    } else {
      passwordsContainer.classList.remove('blurred');
      toggleBlurBtn.textContent = '🙈 Hide';
    }
  });

  loadPasswordsBtn.addEventListener('click', loadPasswords);
  openFileBtn.addEventListener('click', openPasswordFile);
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
          <span class="password-site decrypt-error">${entry}</span>
        </div>
      `;
    } else {
      entryDiv.innerHTML = `
        <div class="password-entry-header">
          <span class="password-site">${parsed.site}</span>
        </div>
        <div class="password-row">
          <span class="password-label">User:</span>
          <span class="password-value">${parsed.username}</span>
          <button class="copy-btn" onclick="copyToClipboard('${escapeForJs(parsed.username)}', 'Username')">📋</button>
        </div>
        <div class="password-row">
          <span class="password-label">Pass:</span>
          <span class="password-value">${parsed.password}</span>
          <button class="copy-btn" onclick="copyToClipboard('${escapeForJs(parsed.password)}', 'Password')">📋</button>
        </div>
      `;
    }

    passwordsList.appendChild(entryDiv);
  });
}

function parsePasswordEntry(entry) {
  // Check for decryption errors
  if (entry.startsWith('[Unable to decrypt') || entry.startsWith('[Encrypted entry')) {
    return { error: true };
  }

  // Parse format: "SITE NAME: xxx, USER NAME: xxx, PASSWORD: xxx"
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

function escapeForJs(str) {
  return str.replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/"/g, '\\"');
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
    const readResponse = await fetch(`${API}/file/read`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: browseData.path })
    });
    const readData = await readResponse.json();

    if (readData.ok) {
      currentOpenedFile = readData.path;
      displayPasswords(readData.entries);
      document.getElementById('passwordCount').textContent = `${readData.count} entries`;

      // Show the opened file path
      const openedFilePathDiv = document.getElementById('openedFilePath');
      openedFilePathDiv.style.display = 'block';
      openedFilePathDiv.innerHTML = `<strong>📂 Viewing:</strong> ${shortenPath(readData.path)}`;

      showMessage(`✓ Opened: ${readData.count} password(s) from file`);
    } else {
      showMessage(`❌ ${readData.error || 'Error reading file'}`);
    }
  } catch (error) {
    showMessage('❌ Error opening password file');
    console.error('Open file error:', error);
  }
}

function shortenPath(path) {
  if (path.length > 50) {
    return '...' + path.substring(path.length - 47);
  }
  return path;
}
