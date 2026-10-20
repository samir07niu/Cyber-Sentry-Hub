<div align="center">

```
 ██████╗██╗   ██╗██████╗ ███████╗██████╗     ███████╗███████╗███╗   ██╗████████╗██████╗ ██╗   ██╗
██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗    ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██╔══██╗╚██╗ ██╔╝
██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝    ███████╗█████╗  ██╔██╗ ██║   ██║   ██████╔╝ ╚████╔╝
██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗    ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██╔══██╗  ╚██╔╝
╚██████╗   ██║   ██████╔╝███████╗██║  ██║    ███████║███████╗██║ ╚████║   ██║   ██║  ██║   ██║
 ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝    ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝   ╚═╝
```

### `> your passwords. your machine. nobody else's business.`

A secure, locally hosted **password manager & security dashboard** - built in Python/Flask,
wrapped in a Matrix-grade hacker UI. No cloud. No sync. No third party holding your keys.

![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Framework-000000?style=for-the-badge&logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Local_DB-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Encryption](https://img.shields.io/badge/Vault-Fernet_AES-2ea043?style=for-the-badge&logo=lock&logoColor=white)
![Status](https://img.shields.io/badge/Status-Active-00e676?style=for-the-badge)

</div>

---

## `$ whoami`

```bash
$ ./cyber_sentry --about
> Cyber Sentry Hub is a self-hosted credential vault for people who do not
> trust the cloud with their passwords. Register locally, log in, and store
> website credentials in a vault that is encrypted at rest - on hardware
> you own, under a key that never leaves your machine.
```

Cloud password managers are a single breach away from exposing millions of vaults at once. Cyber Sentry takes the opposite bet: **small, local, auditable.** One Python file runs the whole backend, and you can read every line of it before you trust it with a single password.

---

## `$ ls ./features`

| Module | What it does |
|---|---|
| **Authentication Gateway** | Local registration and login. Login passwords are stored only as Werkzeug password hashes - never in plain text. |
| **Encrypted Vault** | Every saved website password is encrypted with **Fernet (AES-128-CBC + HMAC)** before it touches the database. A leaked database file alone reveals nothing. |
| **Key Generator** | One-click 16-character strong passwords, generated with Python's `secrets` module - a cryptographically secure source, not a game-grade random number generator. |
| **Session Shield** | The Flask session key comes from the `SENTRY_SECRET_KEY` environment variable, or a fresh random key generated at every start. Nothing secret is hardcoded in the source. |
| **IP Identifier** | Instantly resolves and displays the machine's local network IP from the dashboard. |
| **Matrix UI** | Neon cyberpunk interface - terminal greens, glitch accents - because security tools do not have to look boring. |

---

## `$ cat security_model.txt`

Security claims are cheap. Here is exactly what protects you, and exactly where the limits are:

```text
[✓] Vault passwords        -> Fernet-encrypted at rest (key file: vault.key, mode 0600)
[✓] Login passwords          -> salted hashes (Werkzeug), verified with check_password_hash
[✓] SQL queries              -> parameterized everywhere - no SQL injection surface
[✓] Password generation      -> secrets module (CSPRNG)
[✓] Network exposure         -> binds to 127.0.0.1 only, Flask debug mode OFF by default
[✓] Session key              -> environment variable or random per start - never in source code
[!] Known limit              -> vault.key sits beside the database. If BOTH files leak
                               together, the vault can be opened. The upgrade path
                               (deriving the key from your login password) is marked
                               in the code with a `shortcut:` note.
```

This is a personal and educational security tool, hardened honestly - not a replacement for an audited enterprise vault. The limits above are printed here on purpose: a security tool that hides its limits is not a security tool.

---

## `$ ./install.sh`

**Requirements:** Python 3.10+ and pip.

```bash
# 1. Clone the vault
git clone https://github.com/samir07niu/Cyber-Sentry-Hub.git
cd Cyber-Sentry-Hub

# 2. Install dependencies (Flask, Werkzeug, cryptography)
pip install -r requirements.txt

# 3. (Recommended) Set your own session key
export SENTRY_SECRET_KEY="a-long-random-string-only-you-know"   # Windows: set SENTRY_SECRET_KEY=...

# 4. Boot the sentry
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

On first vault use, a `vault.key` file is generated automatically beside the database with owner-only permissions. **Back it up with the database - lose the key and the vault cannot be decrypted, by design.**

---

## `$ ./usage --walkthrough`

```text
[1] /register   Create your local account (username + password, hashed on save)
[2] /           Log in through the authentication gateway
[3] /dashboard  Your security dashboard - session-validated
[4] /generate   Mint a fresh 16-character password with the secure generator
[5] /vault      Store website credentials (encrypted on save, decrypted only for you)
[6] /myip       Identify this machine's local network IP
[7] /logout     Terminate the session
```

---

## `$ tree .`

```text
Cyber-Sentry-Hub/
├── app.py              # The entire backend - auth, vault, generator, IP tool
├── requirements.txt    # flask - werkzeug - cryptography
├── templates/          # Matrix-themed UI (login, register, dashboard, vault, about)
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── vault.html
│   └── about.html
├── cyber_sentry.db     # Created on first run - accounts + encrypted vault (gitignored)
├── vault.key           # Created on first vault use - your encryption key (gitignored)
└── README.md
```

The database and the key file are gitignored by default - your secrets never enter version control.

---

## `$ cat roadmap.txt`

```text
[x] Encrypted vault at rest (Fernet)
[x] Environment-based session key
[x] CSPRNG password generator
[ ] Vault key derived from the login password (no key file at all)
[ ] Encrypted export / import for backups
[ ] Password strength meter at registration
```

---

## `$ ./author --verify`

**Samir Raja (CYBER07)**
Cyber Security Student, Noida International University - Founder, CyberHiveX Technologies
Work: offensive security, digital forensics, and tools that put the user back in control of their own data.

---

<div align="center">

*Disclaimer: built for educational and personal security use. Audit the code before trusting it - that is the whole point.*

`> stay paranoid. stay local.`

</div>
