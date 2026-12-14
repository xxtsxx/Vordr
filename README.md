<p align="center">
  <img src="logo/vordr.svg" alt="Vordr guardian shield logo" width="112" height="112">
</p>

<h1 id="vordr" align="center">Vordr</h1>

<p align="center">
  Windows x64 &amp; Windows on ARM · Offline-only · Zero third-party libraries · Byte-for-byte reproducible
</p>

<p align="center">
  <a href="#get-started-in-two-minutes">Get started</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="docs/TRUST.md">Why Vordr earns trust</a> ·
  <a href="docs/USER_GUIDE.md">User guide</a> ·
  <a href="docs/DEPLOYMENT.md">Deployment</a>
</p>

---

**A quiet, completely offline home for your passwords, two-factor codes, notes, and sensitive files on Windows.**

The name comes from Old Norse *vörðr*—watchman or guardian.

Most password managers ask you to create an online account, pay a recurring subscription, and trust a remote cloud service—along with a huge stack of third-party software—with the keys to your digital life. **Vordr is built for people who want the opposite**: a fast, dependable vault that stays 100% on your own computer, under your own control.

<br>

<p align="center">
  <img src="docs/screenshots/vault-entry.png" alt="Vordr entry view in Gruvbox palette with Cut planes backdrop showing glass entry cards, revealed syntax-colored password, custom and emoji icons, and live 2FA countdown bar" width="820">
</p>

<p align="center">
  <em>Gruvbox palette (default) with Cut planes backdrop — glass entry cards, revealed syntax-colored password, custom &amp; emoji icons, and live two-factor codes (synthetic demo vault).</em>
</p>

<br>

---

## Why people choose Vordr

- **Yours alone, completely offline**: Vordr has no internet connection, no telemetry, no background updater, and no online account. Nothing ever leaves your PC unless you copy or move the encrypted `.vordr` file yourself.
- **One file, zero clutter**: Everything in your vault—logins, two-factor authentication codes, private notes, custom fields, and attached documents or images—lives inside one encrypted `.vordr` file that is easy to back up anywhere.
- **Small, fast, and self-contained**: Written in pure assembly directly for Windows x64 and Windows on ARM ([ARM64 details](docs/ARM64.md)) without heavy frameworks, browser engines, or third-party libraries. It starts instantly, sits quietly in your system tray, and uses minimal battery and CPU at rest.
- **Trust you can verify, not just take on faith**: Every part of Vordr is open source, checked by automated safety gates on every build, and reproducible byte-for-byte. Read **[Why Vordr Earns Trust](docs/TRUST.md)** for the full design and verification story.

---

## Get started in two minutes

Install with Windows Package Manager (installs for all users on your PC and asks for administrator approval):

```powershell
winget install --id ThomasSmistad.Vordr --exact --source winget
```

Prefer no installer? Download the standalone `vordr.exe` (x64) or `vordr-arm64.exe` (Windows on ARM) from **[Releases](https://github.com/xxtsxx/Vordr/releases)** and run it from any folder you own ([how to check your download](docs/RELEASES.md#verify-a-download)). The single universal MSI installer automatically deploys the native binary for your PC.

1. **Open Vordr** from the Windows notification area (system tray) and create your vault.
2. **Choose a strong, memorable master password** and store a written copy somewhere physically safe—because Vordr has no server, nobody can reset a forgotten password for you.
3. **Keep an independent backup** of your `.vordr` file (for example on an external drive) and check once that you can unlock the backup copy.

When a new version comes out, updating is always your choice:

```powershell
winget upgrade --id ThomasSmistad.Vordr --exact --source winget
```

See the [update guide](docs/USER_GUIDE.md#updates) for portable copies and managed PCs, and [antivirus guidance](docs/ANTIVIRUS.md) if Windows SmartScreen warns about an unfamiliar download.

---

## What you can do with Vordr

| Everyday need | How Vordr handles it |
|---|---|
| **Logins, PINs & custom records** | Store usernames, passwords, dedicated PIN codes (checked with PIN-specific length and pattern rules rather than password rules), website links, notes, custom-labeled fields, favorites, custom icons, field change history, Vault Health checks, and a Trash view. |
| **Two-factor codes (2FA)** | Built-in TOTP code generator with a live countdown bar, right alongside your login. |
| **Private files & images** | Attach sensitive PDFs, recovery codes, photos, or text files directly inside an entry—encrypted inside the same `.vordr` file. |
| **Strong password & PIN generator** | Create random passwords, multi-word passphrases, pronounceable strings, non-trivial PINs, or hex keys in one click. |
| **Automatic tidy-up** | Clears copied secrets from the clipboard after 20 seconds, hides Vordr windows from ordinary screenshots and screen-sharing by default, locks automatically when you step away or lock Windows, and can prompt for your master password on an isolated Windows desktop. |
| **Configurable hardware shortcut** | On PCs with a TPM chip, keep TPM unlock off, unlock silently on that PC, pair the TPM with a Vordr PIN (which automatically revokes the shortcut after repeated wrong tries), or pair the TPM with Windows Hello (face, fingerprint, or Hello PIN)—with a gentle 30-day reminder so your master password stays fresh. |
| **Clean, adaptable look** | Choose from 9 color palettes (3 light, 6 dark, or Follow Windows light/dark mode), 16 subtle procedural backdrops (or flat surfaces), and 144 secret icons (including full-color Segoe UI Emoji) with custom or live-animated tile and icon colors—all rendered cleanly offline without flicker. |
| **Easy import, export & IT policy** | Share selected entries as a separate `.vordr` file or an encrypted `.zip` archive; organizations can roll out one universal x64/ARM64 MSI and lock settings through Windows Registry policy. |

---

## Screenshots

Choose from **9 color palettes** (3 light, 6 dark, plus *Follow Windows* light/dark switching) and **16 procedural backdrops** (plus *Flat*), all rendered cleanly offline without flicker:

| Sepia · Intaglio print (Main screen) | OLED Black · Guardian sigil (Settings) |
| :---: | :---: |
| ![Vordr main screen in Sepia palette with Intaglio print backdrop showing Vault Health overview and bottom glass status pane](docs/screenshots/home-overview.png) | ![Vordr Settings sidebar with TPM and Windows Hello key policies in OLED Black with the Guardian sigil](docs/screenshots/settings.png) |

<p align="center">
  <img src="docs/screenshots/pwgen-dialog.png" alt="Vordr centered password generator over Midnight palette with Corner mosaic backdrop" width="660">
</p>

<p align="center">
  <em>Midnight · Corner mosaic — centered password generator with syntax-colored output and live entropy meter.</em>
</p>

---

## Built for earned trust

Good security tools tell you both **how they protect you** and **what still depends on you**:

- **Strong protection on disk and in memory**: Your vault is locked with modern, memory-hard encryption, checked for tampering every time you open it, and wiped from Vordr's memory as soon as you lock it.
- **Independently checked**: Every release is tested against published cryptographic standards, an independent vault reader that shares no code with Vordr, automated GUI and parser tests, and reproducible builds.
- **Clear real-world expectations**: Keep a strong master password, lock Vordr before hibernating or leaving your PC unattended, remember that anything you copy or open in another app becomes visible to that app, and keep a separate backup of your `.vordr` file.

### What about quantum computers?

Opening a `.vordr` file with your master password uses Argon2id and AES-256-GCM.
The optional TPM shortcut uses RSA, and Windows Hello also uses a signing key.
Vordr prefers RSA-4096, then RSA-3072, and warns when it uses RSA-2048.
It excludes P-256 from new Hello credentials by default. Larger RSA and
elliptic-curve keys remain vulnerable to a sufficiently capable quantum computer.
For the fewest public-key dependencies, leave **TPM Unlock** off and choose a
long, random master passphrase. See [key settings](docs/USER_GUIDE.md#key-settings)
and [the P-256 assessment](docs/TRUST.md#public-key-cryptography-and-the-p-256-reports).

Explore **[Why Vordr Earns Trust (`docs/TRUST.md`)](docs/TRUST.md)** for why the architecture was designed this way, how every safety layer works, and how to run the verification suite yourself.

---

## Where to go next

| If you want to… | Read |
|---|---|
| Learn everyday features, backups, and import/export | [User guide](docs/USER_GUIDE.md) |
| Understand why Vordr is trustworthy and how it is verified | **[Trust & safety overview](docs/TRUST.md)** · [Visual verification map](docs/assurance.html) |
| Roll out Vordr across company PCs or set policies | [Deployment & policy guide](docs/DEPLOYMENT.md) |
| Dive into architecture, file format, or memory handling | [Architecture](docs/ARCHITECTURE.md) · [File format](docs/formats.md) · [Secret memory](docs/SECRETS.md) |
| Build from source, run the test suite, or verify a release hash | [Development](docs/DEVELOPMENT.md) · [Assurance](docs/ASSURANCE.md) · [Release hashes](docs/RELEASES.md) · [Release checklist](docs/RELEASE_CHECKLIST.md) |
| Browse every document in one list | [Documentation index](docs/README.md) |

## Feedback & security reports

- **Bug reports & questions**: [Open an issue on GitHub](https://github.com/xxtsxx/Vordr/issues) using sample data (never include real passwords or personal screenshots).
- **Security vulnerabilities**: Please report privately through [GitHub Security Advisories](https://github.com/xxtsxx/Vordr/security/advisories/new)—see our [Security policy](SECURITY.md).

## License

Released under the [MIT License](LICENSE.txt).

## AI-assisted development

Vordr is developed using AI, with the following models contributing to its code, quality, and security—backed by deterministic builds, independent reference verifiers, and automated test gates on every change:

- Anthropic Claude Opus 4.8-5.5
- Anthropic Fable 5-5.1
- Moonshot Kimi K3
- OpenAI ChatGPT 6-6.3 Astra
- Google Gemini 4 Carbon
- Google Gemini 4 Neon
