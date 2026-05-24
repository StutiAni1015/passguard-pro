# 🔐 PassGuard Pro — Password Strength Analyzer

> Enterprise-grade password strength analysis tool with real-time feedback, entropy scoring, breach detection, and secure password generation. Runs 100% client-side — no passwords are ever stored, logged, or transmitted.

![PassGuard Pro](https://img.shields.io/badge/PassGuard-Pro-00d4ff?style=for-the-badge&logo=shield&logoColor=white)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![No Dependencies](https://img.shields.io/badge/Dependencies-None-22d37a?style=for-the-badge)

---

## 📸 Screenshots

> _Open `index.html` in your browser and take screenshots to add here._

| Dark Theme | Light Theme |
|:---:|:---:|
| `screenshots/dark.png` | `screenshots/light.png` |

| Strong Password Analysis | Generator Panel |
|:---:|:---:|
| `screenshots/strong.png` | `screenshots/generator.png` |

---

## ✨ Features

### Core Analysis
- **Live password strength meter** — five-level grading: Very Weak → Very Strong
- **Shannon entropy score** — mathematically precise bit-level measurement
- **Estimated crack time** — calculated at 10 billion guesses/second (modern GPU cluster)
- **Charset size display** — shows how large the search space is
- **Overall score** — weighted 0–100 scoring model

### Security Checks (8 individual indicators)
| Check | Description |
|---|---|
| Min. 12 characters | NIST-recommended minimum length |
| Uppercase (A–Z) | Presence of capital letters |
| Lowercase (a–z) | Presence of lowercase letters |
| Numbers (0–9) | Digit inclusion |
| Special characters | `!@#$%^&*` and others |
| No consecutive repeats | Detects `aaa`, `111`, etc. |
| No sequential patterns | Catches `123`, `abc`, `qwerty`, keyboard walks |
| Not a common password | Checked against 200+ most-breached passwords |

### Detection Capabilities
- **Common passwords** — database of 200+ well-known weak passwords
- **Sequential patterns** — ascending/descending character runs (e.g., `abcde`, `98765`)
- **Keyboard walks** — horizontal and vertical keyboard patterns (`qwerty`, `asdfgh`)
- **Consecutive repeats** — 3+ identical characters in a row
- **Breach simulation** — flags passwords found in known data breaches

### Password Generator
- Cryptographically secure (`window.crypto.getRandomValues`)
- Configurable length: 8–64 characters (slider)
- Togglable character sets: Uppercase, Lowercase, Numbers, Special
- Rejection-sampling algorithm — eliminates modulo bias
- Guarantees at least one character from each selected type
- Fisher-Yates shuffle for uniform distribution

### UX & Design
- **Dark / light theme toggle** — preference saved to localStorage
- **Show / hide password** — eye icon toggle
- **Copy to clipboard** — with animated confirmation checkmark
- **Keyboard shortcut** — `Ctrl/Cmd + G` to instantly generate a password
- **Animated strength segments** — 5-segment bar + continuous progress fill
- **Real-time character counter** — colour-coded by length tier
- **Responsive layout** — full mobile support down to 320px

---

## 🛠 Tech Stack

| Technology | Purpose |
|---|---|
| **HTML5** | Semantic markup, ARIA accessibility |
| **CSS3** | Glassmorphism, CSS custom properties, animations, responsive grid |
| **Vanilla JavaScript (ES2020)** | Password analysis engine, crypto generator, DOM updates |
| **Web Crypto API** | `crypto.getRandomValues` — secure random generation |
| **CSS Backdrop Filter** | Glassmorphism frosted-glass effect |
| **localStorage** | Theme preference persistence |
| **Google Fonts** | Inter (UI) + JetBrains Mono (password display) |

> **Zero runtime dependencies.** No npm, no bundler, no framework.

---

## 📁 Project Structure

```
password-strength-checker/
├── index.html      ← Semantic HTML5 structure + ARIA roles
├── style.css       ← All styles (CSS variables, glassmorphism, responsive)
├── script.js       ← Analysis engine + generator + UI logic
└── README.md       ← This file
```

---

## 🚀 Installation & Usage

### Option 1: Open directly (no server needed)

```bash
# Clone the repository
git clone https://github.com/yourusername/passguard-pro.git

# Navigate into the project folder
cd passguard-pro/password-strength-checker

# Open in your default browser
open index.html          # macOS
start index.html         # Windows
xdg-open index.html      # Linux
```

### Option 2: Serve with a local dev server

```bash
# Using Python 3
python3 -m http.server 3000

# Using Node.js (npx)
npx serve .

# Using VS Code Live Server extension
# Right-click index.html → "Open with Live Server"
```

Then navigate to `http://localhost:3000` in your browser.

### Option 3: Deploy to GitHub Pages

1. Push this folder to a GitHub repository
2. Go to **Settings → Pages**
3. Set source to **main branch**, root folder
4. Your app is live at `https://yourusername.github.io/passguard-pro`

---

## 🧮 How the Strength Algorithm Works

The scoring model assigns **0–100 points** across four dimensions:

| Factor | Max Points | Description |
|---|---|---|
| **Length** | 30 pts | Scales from 5 (6 chars) to 30 (20+ chars) |
| **Character variety** | 40 pts | 10 pts per type: upper, lower, digit, special |
| **Entropy bonus** | 20 pts | Scaled from Shannon entropy bits |
| **Pattern penalties** | −18 pts | Deducted for repeats and sequential runs |

**Hard caps:** Common passwords are capped at score 10. Breached passwords are capped at 5.

**Entropy formula:**
```
entropy = length × log₂(charsetSize)
charsetSize = sum of active pools:
  lowercase (26) + uppercase (26) + digits (10) + special (33)
```

**Crack time** assumes a 10 billion guess/second attacker (comparable to an Nvidia RTX 4090 cluster running offline against bcrypt-equivalent hashes). Online attacks are orders of magnitude slower.

---

## 🔒 Security & Privacy

- **100% client-side** — no HTTP requests are made after page load
- **No analytics**, no tracking scripts, no cookies
- **No password logging** — values exist only in JavaScript memory
- Typing into the field does not persist across page reloads
- HTTPS not required for the tool to function securely
- Fonts are loaded from Google Fonts CDN on first visit (can be replaced with local fonts for fully offline use)

---

## 🗺 Future Improvements

- [ ] **HIBP API integration** — real breach check via Have I Been Pwned (k-anonymity model, no full password sent)
- [ ] **Passphrase mode** — Diceware-style word-based password generation
- [ ] **QR code export** — share generated password via QR
- [ ] **Password history** — optional in-session list of recently generated passwords
- [ ] **Zxcvbn integration** — Dropbox's advanced pattern-matching estimator
- [ ] **Browser extension** — Chrome/Firefox extension for in-page analysis
- [ ] **i18n** — multi-language support
- [ ] **PWA** — offline-first Progressive Web App with install prompt
- [ ] **Accessibility audit** — full WCAG 2.1 AA compliance pass
- [ ] **Unit tests** — Jest test suite for the analysis engine

---

## 📖 References & Standards

- [NIST SP 800-63B](https://pages.nist.gov/800-63-3/sp800-63b.html) — Digital Identity Guidelines
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [Have I Been Pwned](https://haveibeenpwned.com/) — Breach monitoring
- [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API) — MDN

---

## 📄 License

MIT License — feel free to use, modify, and distribute.

---

<div align="center">
  <strong>Built with precision. Secured by design.</strong><br/>
  <sub>All analysis runs client-side · No passwords stored or transmitted</sub>
</div>
