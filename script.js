/**
 * PassGuard Pro — script.js
 * Password Strength Analyzer · Client-side only · No backend
 */

'use strict';

/* ================================================================
   SECTION 1: CONSTANTS & DATA
   ================================================================ */

/** Top-200 most common passwords — flagged as instant breaches */
const COMMON_PASSWORDS = new Set([
  'password','password1','password123','123456','1234567','12345678','123456789',
  '1234567890','qwerty','qwerty123','abc123','letmein','monkey','dragon','master',
  'shadow','sunshine','princess','welcome','admin','login','passw0rd','iloveyou',
  'superman','batman','michael','jessica','football','baseball','soccer','hockey',
  'charlie','donald','thomas','jordan','harley','ranger','daniel','andrew','joshua',
  'george','computer','michelle','jennifer','hunter','pepper','zxcvbn','trustno1',
  'hello','freedom','whatever','cheese','buster','tigger','robert','access','flower',
  'hello123','mustang','pass','test','test123','guest','root','toor','alpine','pass123',
  'changeme','default','111111','000000','696969','121212','123123','654321','555555',
  '159753','131313','777777','112233','pass1234','abcdef','abcdefg','qwertyuiop',
  'asdfghjkl','zxcvbnm','passpass','userpass','secret','mysecret','newpass','1q2w3e',
  '1q2w3e4r','qazwsx','qazwsxedc','qaz123','admin123','admin1234','letmein1',
  'ninja','starwars','spiderman','ironman','cowboy','snoopy','cookie','summer',
  'matrix','maggie','baseball1','softball','november','pokemon','diablo','11111111',
]);

/** Sequential keyboard rows for pattern detection */
const KEYBOARD_ROWS = [
  'qwertyuiop', 'asdfghjkl', 'zxcvbnm',
  'qwerty', 'asdf', 'zxcv',
  '`1234567890-=', '1234567890',
];

/** Breach simulation — passwords shown in UI as "detected in breach" */
const BREACH_SIMULATION_LIST = new Set([
  'password','password1','123456','qwerty','abc123','letmein','monkey','iloveyou',
  'admin','welcome','sunshine','princess','dragon','master','shadow','1234567890',
]);

/* ================================================================
   SECTION 2: UTILITY HELPERS
   ================================================================ */

/**
 * Returns a count of character occurrences in a string.
 * @param {string} str
 * @returns {Map<string,number>}
 */
function charFrequency(str) {
  const map = new Map();
  for (const ch of str) map.set(ch, (map.get(ch) ?? 0) + 1);
  return map;
}

/**
 * Checks whether `str` contains a consecutive sequential run of `n` or more
 * characters (ascending or descending) in any direction.
 * @param {string} str
 * @param {number} n  minimum run length to flag
 * @returns {boolean}
 */
function hasSequentialRun(str, n = 3) {
  const lower = str.toLowerCase();
  for (let i = 0; i <= lower.length - n; i++) {
    let asc = true, desc = true;
    for (let j = 1; j < n; j++) {
      const delta = lower.charCodeAt(i + j) - lower.charCodeAt(i + j - 1);
      if (delta !== 1)  asc  = false;
      if (delta !== -1) desc = false;
      if (!asc && !desc) break;
    }
    if (asc || desc) return true;
  }
  return false;
}

/**
 * Checks whether `str` contains any substring that is a keyboard pattern
 * of 4+ consecutive keys in a row.
 * @param {string} str
 * @returns {boolean}
 */
function hasKeyboardPattern(str) {
  const lower = str.toLowerCase();
  for (const row of KEYBOARD_ROWS) {
    for (let len = 4; len <= row.length; len++) {
      for (let i = 0; i <= row.length - len; i++) {
        const segment = row.slice(i, i + len);
        if (lower.includes(segment) || lower.includes(segment.split('').reverse().join(''))) {
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * Checks whether `str` has any character appearing 3+ times consecutively.
 * @param {string} str
 * @returns {boolean}
 */
function hasConsecutiveRepeats(str, n = 3) {
  for (let i = 0; i <= str.length - n; i++) {
    if (str.slice(i, i + n).split('').every(c => c === str[i])) return true;
  }
  return false;
}

/**
 * Calculates the Shannon entropy of a password in bits.
 * Formula: length × log₂(charsetSize)
 * @param {string} password
 * @returns {{ entropy: number, charsetSize: number }}
 */
function calculateEntropy(password) {
  if (!password.length) return { entropy: 0, charsetSize: 0 };

  let charsetSize = 0;
  if (/[a-z]/.test(password))          charsetSize += 26;
  if (/[A-Z]/.test(password))          charsetSize += 26;
  if (/[0-9]/.test(password))          charsetSize += 10;
  if (/[^a-zA-Z0-9]/.test(password))  charsetSize += 33;

  const entropy = password.length * Math.log2(charsetSize);
  return { entropy: Math.round(entropy * 10) / 10, charsetSize };
}

/**
 * Converts raw entropy bits to a human-readable estimated crack time string,
 * assuming 10 billion guesses/second (modern GPU cluster).
 * @param {number} entropy  bits
 * @returns {{ value: string, unit: string }}
 */
function entropyToCrackTime(entropy) {
  const GPS = 1e10; // guesses per second
  const seconds = Math.pow(2, Math.min(entropy, 256)) / GPS;

  if (seconds < 0.001)             return { value: '<1 ms', unit: '' };
  if (seconds < 1)                 return { value: `${(seconds*1000).toFixed(0)} ms`, unit: '' };
  if (seconds < 60)                return { value: seconds.toFixed(1), unit: 'sec' };
  if (seconds < 3600)              return { value: (seconds/60).toFixed(1), unit: 'min' };
  if (seconds < 86400)             return { value: (seconds/3600).toFixed(1), unit: 'hrs' };
  if (seconds < 86400*365)         return { value: (seconds/86400).toFixed(0), unit: 'days' };
  if (seconds < 86400*365*1e3)     return { value: (seconds/86400/365).toFixed(0), unit: 'yrs' };
  if (seconds < 86400*365*1e6)     return { value: (seconds/86400/365/1e3).toFixed(0), unit: 'Kyrs' };
  if (seconds < 86400*365*1e9)     return { value: (seconds/86400/365/1e6).toFixed(0), unit: 'Myrs' };
  if (seconds < 86400*365*1e12)    return { value: (seconds/86400/365/1e9).toFixed(0), unit: 'Byrs' };
  return { value: '∞', unit: '' };
}

/* ================================================================
   SECTION 3: CORE PASSWORD ANALYSIS ENGINE
   ================================================================ */

/**
 * Full analysis of a password.
 * Returns a structured result object used by all UI update functions.
 *
 * @param {string} password
 * @returns {AnalysisResult}
 *
 * @typedef {Object} AnalysisResult
 * @property {number}   score        - 0–100
 * @property {number}   level        - 1–5 (very weak … very strong)
 * @property {string}   label        - human-readable strength label
 * @property {number}   entropy      - Shannon entropy in bits
 * @property {number}   charsetSize
 * @property {Object}   checks       - individual boolean check results
 * @property {string[]} suggestions  - ordered list of advice strings
 * @property {boolean}  inBreach
 */
function analyzePassword(password) {
  if (!password.length) {
    return emptyResult();
  }

  const lower = password.toLowerCase();

  /* --- Boolean checks --- */
  const checks = {
    hasMinLength:    password.length >= 12,
    hasUppercase:    /[A-Z]/.test(password),
    hasLowercase:    /[a-z]/.test(password),
    hasNumbers:      /[0-9]/.test(password),
    hasSpecial:      /[^a-zA-Z0-9]/.test(password),
    noRepeatRuns:    !hasConsecutiveRepeats(password, 3),
    noSequential:    !hasSequentialRun(password, 3) && !hasKeyboardPattern(password),
    notCommon:       !COMMON_PASSWORDS.has(lower),
  };

  const inBreach = BREACH_SIMULATION_LIST.has(lower);

  /* --- Entropy --- */
  const { entropy, charsetSize } = calculateEntropy(password);

  /* --- Scoring model --- */
  let score = 0;

  // Length scoring (max 30 pts)
  const len = password.length;
  if (len >= 20)      score += 30;
  else if (len >= 16) score += 25;
  else if (len >= 12) score += 20;
  else if (len >= 10) score += 15;
  else if (len >= 8)  score += 10;
  else if (len >= 6)  score += 5;

  // Character variety (max 40 pts, 10 per type)
  if (checks.hasUppercase) score += 10;
  if (checks.hasLowercase) score += 10;
  if (checks.hasNumbers)   score += 10;
  if (checks.hasSpecial)   score += 10;

  // Entropy bonus (max 20 pts)
  if (entropy >= 100) score += 20;
  else if (entropy >= 75) score += 15;
  else if (entropy >= 50) score += 10;
  else if (entropy >= 30) score += 5;

  // Pattern penalties
  if (!checks.notCommon)    score = Math.min(score, 10);  // cap at Very Weak
  if (inBreach)             score = Math.min(score, 5);
  if (!checks.noRepeatRuns) score -= 10;
  if (!checks.noSequential) score -= 8;

  score = Math.max(0, Math.min(100, score));

  /* --- Level & label --- */
  let level, label;
  if (!checks.notCommon || inBreach || score <= 20) {
    level = 1; label = 'Very Weak';
  } else if (score <= 40) {
    level = 2; label = 'Weak';
  } else if (score <= 60) {
    level = 3; label = 'Medium';
  } else if (score <= 80) {
    level = 4; label = 'Strong';
  } else {
    level = 5; label = 'Very Strong';
  }

  /* --- Suggestions --- */
  const suggestions = buildSuggestions(password, checks, len, entropy, inBreach);

  return { score, level, label, entropy, charsetSize, checks, suggestions, inBreach };
}

/**
 * Produces a prioritised list of improvement suggestions.
 */
function buildSuggestions(password, checks, len, entropy, inBreach) {
  const list = [];

  if (inBreach) {
    list.push('This password was found in a data breach database — never use it.');
    return list; // Most critical — stop here
  }
  if (!checks.notCommon) {
    list.push('This is one of the most commonly used passwords. Choose something unique.');
  }
  if (len < 8) {
    list.push('Use at least 8 characters. 16+ characters is strongly recommended.');
  } else if (len < 12) {
    list.push('Increase length to 12+ characters for significantly better security.');
  } else if (len < 16) {
    list.push('Consider using 16+ characters to maximise your entropy score.');
  }
  if (!checks.hasUppercase)  list.push('Add uppercase letters (A–Z) to expand the character set.');
  if (!checks.hasLowercase)  list.push('Include lowercase letters (a–z).');
  if (!checks.hasNumbers)    list.push('Add numbers (0–9) for stronger combinations.');
  if (!checks.hasSpecial)    list.push('Add special characters (!@#$%^&*) to greatly increase entropy.');
  if (!checks.noRepeatRuns)  list.push('Avoid three or more identical characters in a row (e.g., "aaa", "111").');
  if (!checks.noSequential)  list.push('Avoid sequential patterns like "123", "abc", or "qwerty".');
  if (entropy < 28 && len > 0) list.push('Entropy is critically low — use a mix of all character types.');
  if (entropy >= 28 && entropy < 50) list.push('Entropy is below recommended threshold. Add variety or length.');
  if (list.length === 0 && entropy >= 80) {
    list.push('Excellent! Your password meets all security criteria.');
  }
  return list;
}

/** Returns a zeroed result object (used when input is empty). */
function emptyResult() {
  return {
    score: 0, level: 0, label: '—',
    entropy: 0, charsetSize: 0,
    checks: {
      hasMinLength: false, hasUppercase: false, hasLowercase: false,
      hasNumbers: false, hasSpecial: false, noRepeatRuns: false,
      noSequential: false, notCommon: false,
    },
    suggestions: [],
    inBreach: false,
  };
}

/* ================================================================
   SECTION 4: SECURE PASSWORD GENERATOR
   ================================================================ */

/**
 * Generates a cryptographically secure random password.
 * Uses window.crypto.getRandomValues for true randomness.
 *
 * @param {number}  length
 * @param {Object}  opts
 * @param {boolean} opts.uppercase
 * @param {boolean} opts.lowercase
 * @param {boolean} opts.numbers
 * @param {boolean} opts.special
 * @returns {string}
 */
function generatePassword(length, opts) {
  const LOWER   = 'abcdefghijklmnopqrstuvwxyz';
  const UPPER   = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const DIGITS  = '0123456789';
  const SPECIAL = '!@#$%^&*()_+-=[]{}|;:,.<>?';

  const pools = [];
  if (opts.lowercase) pools.push(LOWER);
  if (opts.uppercase) pools.push(UPPER);
  if (opts.numbers)   pools.push(DIGITS);
  if (opts.special)   pools.push(SPECIAL);

  // Fallback: if nothing selected, use all
  if (!pools.length) pools.push(LOWER, UPPER, DIGITS, SPECIAL);

  const charset = pools.join('');

  // Random selection via rejection sampling to avoid modulo bias
  const maxValid = Math.floor(256 / charset.length) * charset.length;
  const result   = [];
  const required = pools.map(pool => pickRandom(pool)); // guarantee 1 of each type

  // Fill remaining slots with random charset chars
  while (result.length < length - required.length) {
    const byte = window.crypto.getRandomValues(new Uint8Array(1))[0];
    if (byte < maxValid) result.push(charset[byte % charset.length]);
  }

  // Merge required and random, then Fisher-Yates shuffle
  const combined = [...required, ...result];
  for (let i = combined.length - 1; i > 0; i--) {
    const j = secureRandInt(i + 1);
    [combined[i], combined[j]] = [combined[j], combined[i]];
  }

  return combined.join('');
}

/** Picks one random character from a string using crypto. */
function pickRandom(str) {
  const idx = secureRandInt(str.length);
  return str[idx];
}

/** Returns a cryptographically secure random integer in [0, max). */
function secureRandInt(max) {
  const limit = Math.floor(0x100000000 / max) * max;
  let val;
  do {
    val = window.crypto.getRandomValues(new Uint32Array(1))[0];
  } while (val >= limit);
  return val % max;
}

/* ================================================================
   SECTION 5: DOM HELPERS
   ================================================================ */

/** Sets a check item's visual state. */
function setCheckState(id, state) {
  // state: 'pass' | 'fail' | 'neutral'
  const el = document.getElementById(id);
  if (!el) return;
  el.classList.remove('pass', 'fail', 'neutral');
  el.classList.add(state);
}

/** Animates the numeric value of a stat cell with a quick rollup. */
function animateValue(el, targetText) {
  if (!el) return;
  el.style.transform = 'translateY(4px)';
  el.style.opacity = '0.4';
  requestAnimationFrame(() => {
    el.textContent = targetText;
    el.style.transition = 'transform 0.2s ease, opacity 0.2s ease';
    el.style.transform = 'translateY(0)';
    el.style.opacity = '1';
  });
}

/* ================================================================
   SECTION 6: UI UPDATE FUNCTIONS
   ================================================================ */

/**
 * Main render — called on every keystroke.
 * @param {AnalysisResult} result
 * @param {string} password
 */
function renderAnalysis(result, password) {
  updateStrengthMeter(result);
  updateStats(result, password);
  updateChecks(result.checks);
  updateSuggestions(result);
  updateBreachBanner(result.inBreach);
  updateCharCount(password.length);
}

function updateStrengthMeter({ score, level, label }) {
  const badge    = document.getElementById('strengthText');
  const fill     = document.getElementById('progressFill');
  const segments = document.querySelectorAll('.seg');
  const segBar   = document.querySelector('.segments-bar');

  if (!badge) return;

  // Update badge text + class
  badge.textContent = label;
  badge.className   = 'strength-badge';
  if (level > 0) badge.classList.add(`s${level}`);

  // Fill progress bar
  fill.style.width = `${score}%`;

  // Color the progress fill
  const colors = ['', '#ff3b3b', '#ff8c00', '#fbbf24', '#22d37a', '#00d4ff'];
  fill.style.background = level > 0 ? colors[level] : 'transparent';

  // Activate segments
  segments.forEach((seg, i) => {
    seg.className = 'seg';
    if (level > 0 && i < level) seg.classList.add(`active-${level}`);
  });

  // Update aria
  segBar.setAttribute('aria-valuenow', level);
}

function updateStats({ entropy, charsetSize, score }, password) {
  const crack = entropyToCrackTime(entropy);

  animateValue(document.getElementById('entropyVal'), entropy > 0 ? entropy.toFixed(1) : '—');
  animateValue(document.getElementById('charsetVal'), charsetSize > 0 ? charsetSize : '—');
  animateValue(document.getElementById('scoreVal'),   password.length > 0 ? score : '—');
  animateValue(document.getElementById('crackVal'),   password.length > 0 ? crack.value : '—');

  const unitEl = document.getElementById('crackUnit');
  if (unitEl) unitEl.textContent = crack.unit;
}

function updateChecks(checks) {
  const mapping = {
    'chk-length':   checks.hasMinLength,
    'chk-upper':    checks.hasUppercase,
    'chk-lower':    checks.hasLowercase,
    'chk-number':   checks.hasNumbers,
    'chk-special':  checks.hasSpecial,
    'chk-norepeat': checks.noRepeatRuns,
    'chk-noseq':    checks.noSequential,
    'chk-notcommon':checks.notCommon,
  };
  for (const [id, passed] of Object.entries(mapping)) {
    setCheckState(id, passed ? 'pass' : 'fail');
  }
}

function updateSuggestions({ suggestions }) {
  const list  = document.getElementById('suggestionsList');
  const empty = document.getElementById('suggestionsEmpty');
  if (!list) return;

  list.innerHTML = '';
  if (suggestions.length === 0) {
    empty.classList.remove('hidden');
    return;
  }
  empty.classList.add('hidden');

  suggestions.forEach((text, i) => {
    const li = document.createElement('li');
    li.textContent = text;
    li.style.animationDelay = `${i * 0.04}s`;
    list.appendChild(li);
  });
}

function updateBreachBanner(inBreach) {
  const banner = document.getElementById('breachBanner');
  if (!banner) return;
  inBreach ? banner.classList.remove('hidden') : banner.classList.add('hidden');
}

function updateCharCount(length) {
  const el = document.getElementById('charCount');
  if (!el) return;
  el.textContent = `${length} char${length !== 1 ? 's' : ''}`;

  // Subtle color hint as user types
  if (length === 0)       el.style.color = '';
  else if (length < 8)    el.style.color = 'var(--strength-1)';
  else if (length < 12)   el.style.color = 'var(--strength-2)';
  else if (length < 16)   el.style.color = 'var(--strength-3)';
  else                    el.style.color = 'var(--success)';
}

/** Reset all UI to empty state */
function resetUI() {
  const badge = document.getElementById('strengthText');
  if (badge) { badge.textContent = '—'; badge.className = 'strength-badge'; }

  document.getElementById('progressFill').style.width = '0%';
  document.querySelectorAll('.seg').forEach(s => s.className = 'seg');

  ['entropyVal','charsetVal','scoreVal','crackVal'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.textContent = '—';
  });
  const unitEl = document.getElementById('crackUnit');
  if (unitEl) unitEl.textContent = '';

  ['chk-length','chk-upper','chk-lower','chk-number',
   'chk-special','chk-norepeat','chk-noseq','chk-notcommon'].forEach(id => {
    setCheckState(id, 'neutral');
  });

  document.getElementById('suggestionsList').innerHTML = '';
  document.getElementById('suggestionsEmpty').classList.remove('hidden');
  document.getElementById('breachBanner').classList.add('hidden');
  document.getElementById('charCount').textContent = '0 chars';
  document.getElementById('charCount').style.color = '';
  document.querySelector('.segments-bar').setAttribute('aria-valuenow', '0');
}

/* ================================================================
   SECTION 7: CLIPBOARD
   ================================================================ */

async function copyToClipboard(text) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    showCopyFeedback();
  } catch {
    // Fallback for older browsers
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity  = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    showCopyFeedback();
  }
}

function showCopyFeedback() {
  const copyIcon  = document.querySelector('.copy-icon');
  const checkIcon = document.querySelector('.check-icon');
  const btn       = document.getElementById('copyBtn');
  if (!copyIcon || !checkIcon) return;

  copyIcon.classList.add('hidden');
  checkIcon.classList.remove('hidden');
  btn.style.color = 'var(--success)';

  setTimeout(() => {
    copyIcon.classList.remove('hidden');
    checkIcon.classList.add('hidden');
    btn.style.color = '';
  }, 1800);
}

/* ================================================================
   SECTION 8: THEME MANAGEMENT
   ================================================================ */

const THEME_KEY = 'passguard-theme';

function loadTheme() {
  const saved = localStorage.getItem(THEME_KEY) || 'dark';
  document.documentElement.setAttribute('data-theme', saved);
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme');
  const next    = current === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem(THEME_KEY, next);
}

/* ================================================================
   SECTION 9: GENERATOR PANEL LOGIC
   ================================================================ */

function openGeneratorPanel() {
  const panel = document.getElementById('generatorPanel');
  const btn   = document.getElementById('generateBtn');

  if (panel.classList.contains('hidden')) {
    panel.classList.remove('hidden');
    btn.innerHTML = `
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      Close Generator
    `;
  } else {
    panel.classList.add('hidden');
    btn.innerHTML = `
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>
      Generate Password
    `;
  }
}

function triggerGenerate() {
  const length    = parseInt(document.getElementById('lengthSlider').value, 10);
  const uppercase = document.getElementById('genUppercase').checked;
  const lowercase = document.getElementById('genLowercase').checked;
  const numbers   = document.getElementById('genNumbers').checked;
  const special   = document.getElementById('genSpecial').checked;

  const pw = generatePassword(length, { uppercase, lowercase, numbers, special });

  const input = document.getElementById('passwordInput');
  input.value = pw;
  input.type  = 'text'; // reveal the generated password

  // Update eye icon to reflect visible state
  document.querySelector('.eye-show').classList.add('hidden');
  document.querySelector('.eye-hide').classList.remove('hidden');

  // Trigger analysis
  const result = analyzePassword(pw);
  renderAnalysis(result, pw);

  // Flash the input to draw attention
  const wrapper = document.getElementById('inputWrapper');
  wrapper.style.borderColor = 'var(--accent-cyan)';
  wrapper.style.boxShadow   = '0 0 0 3px rgba(0,212,255,0.2), var(--shadow-glow-cyan)';
  setTimeout(() => {
    wrapper.style.borderColor = '';
    wrapper.style.boxShadow   = '';
  }, 1200);
}

/* ================================================================
   SECTION 10: EVENT WIRING & INIT
   ================================================================ */

function init() {
  loadTheme();

  const passwordInput    = document.getElementById('passwordInput');
  const toggleVisibility = document.getElementById('toggleVisibility');
  const copyBtn          = document.getElementById('copyBtn');
  const clearBtn         = document.getElementById('clearBtn');
  const generateBtn      = document.getElementById('generateBtn');
  const generateNowBtn   = document.getElementById('generateNowBtn');
  const themeToggle      = document.getElementById('themeToggle');
  const lengthSlider     = document.getElementById('lengthSlider');
  const lengthDisplay    = document.getElementById('lengthDisplay');

  /* --- Password input: live analysis --- */
  passwordInput.addEventListener('input', () => {
    const pw = passwordInput.value;
    if (!pw.length) {
      resetUI();
      return;
    }
    const result = analyzePassword(pw);
    renderAnalysis(result, pw);
  });

  /* --- Show / hide password toggle --- */
  toggleVisibility.addEventListener('click', () => {
    const isPassword = passwordInput.type === 'password';
    passwordInput.type = isPassword ? 'text' : 'password';
    document.querySelector('.eye-show').classList.toggle('hidden', isPassword);
    document.querySelector('.eye-hide').classList.toggle('hidden', !isPassword);
  });

  /* --- Copy password --- */
  copyBtn.addEventListener('click', () => {
    copyToClipboard(passwordInput.value);
  });

  /* --- Clear --- */
  clearBtn.addEventListener('click', () => {
    passwordInput.value = '';
    passwordInput.type  = 'password';
    document.querySelector('.eye-show').classList.remove('hidden');
    document.querySelector('.eye-hide').classList.add('hidden');
    document.getElementById('generatorPanel').classList.add('hidden');
    document.getElementById('generateBtn').innerHTML = `
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>
      Generate Password
    `;
    resetUI();
    passwordInput.focus();
  });

  /* --- Open / close generator panel --- */
  generateBtn.addEventListener('click', openGeneratorPanel);

  /* --- Generate now button --- */
  generateNowBtn.addEventListener('click', triggerGenerate);

  /* --- Length slider display --- */
  lengthSlider.addEventListener('input', () => {
    if (lengthDisplay) lengthDisplay.textContent = lengthSlider.value;
  });

  /* --- Theme toggle --- */
  themeToggle.addEventListener('click', toggleTheme);

  /* --- Keyboard shortcut: Ctrl/Cmd+G = generate --- */
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'g') {
      e.preventDefault();
      triggerGenerate();
    }
  });
}

/* Run once DOM is ready */
document.addEventListener('DOMContentLoaded', init);
