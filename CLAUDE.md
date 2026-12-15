# CLAUDE.md: Warden

This is the standing brief for anyone, human or AI, working in this repository. It sets the
project's direction, its hard rules and the commit policy. Read all of it before changing
anything. If a request conflicts with this file, stop and ask the owner.

---

## 1. The project

**Warden** is a lightweight personal security suite for **Windows 10 22H2 and the currently
supported Windows 11 versions**, x64 (ARM64 is nice to have), every client edition: Home, Pro,
Enterprise and Education (`THREAT_MODEL.md` D23). It protects one person's high-value secrets
on their own PC:

- Web sessions (Google/Gmail, GitHub, Slack, Discord, exchanges, ...)
- Desktop app sessions (Telegram, WhatsApp, Slack, Discord, Signal, Steam, ...)
- Crypto wallets, seed phrases, private keys, wallet addresses
- API keys, tokens, SSH keys, cloud credentials, password-manager databases

Both systems are first-class targets: one build serves them through two platform profiles,
**Windows 10** and **Windows 11**, selected automatically from the running OS at every start
(`THREAT_MODEL.md` D22).

Mission: **Prevent** what can be prevented, **Detect** the rest early with high-signal
alerts, **Respond** in one click and **Recover** fast with a guided playbook. Stay inside
the performance budget (§8) and never become a new attack surface.

Standard of work: principal Windows security engineer and senior Rust developer.
Production-quality, tested, documented code. Every security-relevant decision is explained
in a code comment, the docs or the hand-off note.

---

## 2. Working protocol (gates)

1. **Design before code.** No implementation code until the owner approves the design
   package: `THREAT_MODEL.md` with the T01-T31 coverage matrix, a Mermaid architecture
   diagram, the vault format spec, the IPC spec, the rule format spec, the complete list of
   system changes Warden can make (each with its undo), and a phased plan with acceptance
   criteria. Deliver it, then **stop and wait for approval**.
2. **One phase at a time.** Phase N+1 starts only after Phase N is approved. Every phase
   ends with all tests passing, docs updated, `warden selftest` coverage for every new
   rule, and a short list of known gaps and false-positive risks.
3. **Windows reality first.** If a requirement conflicts with API limits, edition
   differences (Home/Pro, Windows 10/11) or required privileges, say so and propose the
   closest safe alternative. Never skip, stub or fake a feature silently.
4. **Dependencies.** Use the suggested crates (§5.3), pin versions, commit `Cargo.lock`
   and pin the toolchain in `rust-toolchain.toml`. Ask before adding any other crate,
   dev-dependencies included.
5. **Hard line.** Never write code that extracts, decrypts or uploads session, wallet or
   browser data. This covers features, tests, fixtures, selftests and tooling.

**Current status:** Phase 1 (Foundation) in progress. The owner approved the design package
in `THREAT_MODEL.md` on 2026-12-14 (D1 to D21 as recommended, plus the platform-profile
requirement recorded as D22) and D23 (every client edition) on 2026-12-15. Update this line
whenever a gate passes.

### Open design questions (settled by D1 to D4 in THREAT_MODEL.md §3; kept for context)
- **Scanner boundary vs principle 1.** M2 lists Notepad TabState, the Sticky Notes
  database, Ethereum keystores and Solana keypair JSON, which means reading content that
  sits close to principle 1. Define exactly what is read, keep it read-only, in memory and
  never persisted, and make each such source opt-in. KeePass databases are detected by
  path, extension and header only and are never opened. Browser, messenger and wallet-app
  data directories are excluded from content scanning; M6 covers them by path and events.
- **Windows 10 support window.** Decide how posture checks treat Windows 10 22H2 once
  consumer Extended Security Updates no longer cover it.
- **File-read telemetry on Home edition.** Verify SACL auditing (4663) on Home; otherwise
  use the ETW `Microsoft-Windows-Kernel-File` fallback.
- **Service account.** Justify LocalSystem versus a virtual service account.

---

## 3. Non-negotiable principles

1. **No secret contents.** Never read, decrypt, copy or transmit the contents of cookies,
   session tokens, browser/app databases, wallet files or password-manager vaults. Work
   only with paths, metadata, signatures, executable hashes and OS events. Warden must be
   useless to an attacker who takes control of it. This applies to tests and selftests too.
2. **Offline by default, zero telemetry.** Each optional network feature (update check,
   hash-only reputation lookup, Pwned Passwords k-anonymity check) is off by default, has
   its own toggle and is documented in `PRIVACY.md` with exactly what is sent.
3. **Consented, explained, journaled, reversible.** Every system change is recorded in the
   change journal and reverted by `warden undo <id>`. Uninstall reverts everything.
4. **Secrets in memory** use `secrecy` + `zeroize` (locked pages where practical) and never
   appear in logs, errors, panics, temp files or crash dumps. All output is redacted to the
   first 4 and last 2 characters.
5. **Complement the AV, never weaken it.** Warden works alongside Microsoft Defender or the
   installed AV and never asks the user to disable AV, Tamper Protection or SmartScreen.
6. **Least privilege** and no privilege-escalation surface (§7).
7. **Native APIs over shells.** Prefer WMI, COM and Win32/WinRT to spawning
   PowerShell/cmd. An unavoidable script is fixed and embedded, with no interpolation of
   untrusted input.

### What these mean in code
- Hash only executables, DLLs, scripts and application code (allowlisting, integrity).
  Never hash or fingerprint secret stores.
- Secret-bearing types wrap `secrecy` types, are zeroized on drop, never expose real
  content through `Debug`/`Display`, and are never serialized outside the vault.
- Logs (`tracing`), error types and panic messages go through the redaction helper in
  `warden-core`. File contents are never logged.
- Fixtures hold only fake or public test-vector material (official BIP-39 test vectors,
  provider-documented example tokens). Honeyfiles use invalid checksums. Generate
  token-shaped fixtures at test time rather than committing realistic-looking tokens, and
  never use real or funded credentials.
- Every system change (registry, ACL/SACL, firewall, Defender/ASR, Sysmon config, files)
  goes through the change-journal API. No ad-hoc writes.

---

## 4. Threat catalog (stable IDs: never renumber, merge or drop)

For every ID, `THREAT_MODEL.md` gives: the attacker goal; MITRE ATT&CK technique IDs
verified against the current ATT&CK release (record the version used); Warden controls
split into Prevent / Detect / Respond / Educate; the module, rule and test that implement
each control; and the residual risk.

| ID | Threat |
|---|---|
| **A** | **Initial access** |
| T01 | Trojanized software: cracks, keygens, cheats/mods, fake installers (VPNs, utilities, "AI" apps) via SEO poisoning, malvertising, GitHub/SourceForge/YouTube/TikTok links; DLL sideloading; compromised updates |
| T02 | Paste-and-run social engineering: ClickFix, fake CAPTCHA, FileFix, "fix this error" / "activate Windows" commands pasted into Win+R, a terminal or the Explorer address bar |
| T03 | Malicious files: LNK, ISO/IMG/VHD(X), HTML smuggling, password-protected archives, MSI, HTA, JS/VBS/WSF, CHM, SVG, OneNote, macro documents, WebDAV/search-ms delivery, double extensions, RTLO names, Mark-of-the-Web bypasses |
| T04 | Fake browser/driver updates, drive-by downloads, exploits against unpatched Windows, browsers and apps (incl. Windows 10 without ESU) |
| T05 | Developer and AI supply chain: malicious/typosquatted/slopsquatted npm and PyPI packages, IDE extensions, booby-trapped repos and fake interview tests (`tasks.json` runOn folderOpen, lifecycle scripts, obfuscated config code, git hooks, `.pth`), prompt injection, malicious MCP servers |
| T06 | Messaging lures on Discord, Telegram, Steam, Slack: "try my game", fake recruiters, fake support/admins, malicious file shares |
| T07 | Remote-access abuse: tech-support scams, unwanted RMM tools (AnyDesk, TeamViewer, ScreenConnect, NetSupport, RustDesk, Quick Assist, Chrome Remote Desktop, ...), exposed RDP |
| T08 | Malicious or hijacked browser extensions: risky permissions, sold/compromised extensions, sideloading via shortcut flags, developer mode, forced-install policies |
| T09 | Physical: BadUSB/HID injection, infected USB drives, malicious Bluetooth pairing, lost/stolen laptop, evil maid, DMA, shoulder surfing |
| **B** | **Credential and session theft on the device** |
| T10 | Browser data theft (cookies, passwords, autofill, cards, Local State keys; Chromium and Firefox); DPAPI abuse; App-Bound Encryption bypass via injection, remote-debugging/headless relaunch or memory reading |
| T11 | Session cookie/token replay bypassing password and MFA; refresh-token abuse; sessions stay valid after cleanup until revoked |
| T12 | Desktop-app session theft: Telegram tdata, Discord token (LevelDB) and client injection (`discord_desktop_core` `index.js`), Slack, WhatsApp, Signal, Steam, mail/FTP/VPN clients, game launchers |
| T13 | Developer and cloud credentials in files: `.env`, passphrase-less SSH keys, `.git-credentials`, CLI tokens, `.npmrc`, `.pypirc`, Docker, AWS/Azure/GCP/kube configs, Terraform state, Postman, notebooks, IDE/AI-tool/MCP configs, shell and PSReadLine history |
| T14 | Crypto wallet theft: extension vaults (MetaMask, Phantom, Rabby, ...), desktop wallets (Exodus, Electrum, Atomic, Bitcoin Core, ...), seeds/keys in text files, notes, screenshots, photos, password-manager notes, cloud-synced folders; offline brute force of stolen vaults |
| T15 | App tampering: modified Electron code (`app.asar`, core modules) in wallets and messengers; fake wallet apps/extensions |
| T16 | Clipboard attacks: address-swapping clippers, clipboard sniffing, clipboard history and cloud clipboard retaining secrets |
| T17 | Spying: keyloggers, form grabbers, screen capture, webcam/microphone access |
| T18 | Windows credential stores: Credential Manager, DPAPI master keys, Wi-Fi keys, saved RDP credentials, LSASS dumping, SAM/SYSTEM hive copies |
| T19 | Password-manager targeting: KeePass database + key-file theft, config abuse, extension vaults, master-password keylogging |
| T20 | Plaintext leftovers: Notepad unsaved tabs, Sticky Notes, Snipping Tool screenshots, Recall snapshots, crash dumps, temp files, Office AutoRecover, exported key files in Downloads |
| **C** | **Persistence and defense evasion** |
| T21 | Autostart persistence: Run/RunOnce, Startup folder, scheduled tasks (incl. hidden), services, WMI subscriptions, Winlogon, IFEO, AppInit/AppCert DLLs, COM hijacking, LNK tampering, browser policies, PowerShell profiles, Office add-ins, BITS jobs, DLL hijacking in user-writable app folders |
| T22 | Security tampering: Defender exclusions/disablement, UAC bypasses, BYOVD drivers, event-log clearing, AMSI/ETW patching, LOLBin proxy execution, masquerading, process injection/hollowing, timestomping, ADS hiding |
| T23 | Attacks on Warden: killing it, tampering with config/rules/allowlist, DLL hijacking, IPC privilege escalation, vault theft, spoofed or poisoned updates, fake "Warden" downloads |
| **D** | **Exfiltration and C2** |
| T24 | Telegram Bot API, Discord webhooks, paste and file-sharing sites, raw-IP HTTP, dead-drop resolvers, cloud storage, DNS tunneling, staged archives in Temp/AppData |
| **E** | **Network interception** |
| T25 | Hosts-file edits, DNS changes, proxy/PAC/WPAD hijack, rogue root certificates, evil-twin Wi-Fi, router DNS hijack, lookalike/homoglyph/punycode domains |
| **F** | **Account level (off device)** |
| T26 | Phishing and AiTM kits, OAuth consent phishing, malicious OAuth/GitHub apps, QR login/device-linking phishing, MFA fatigue, SIM swap, voicemail-code takeover, credential stuffing, attacker persistence (forwarding rules, app passwords, new SSH keys/PATs, recovery changes, linked devices, new 2FA methods) |
| T27 | Public leakage: keys committed to GitHub or pasted into chats, issues, AI tools, screenshots or logs |
| **G** | **Crypto-specific** |
| T28 | Address poisoning, malicious approvals/permits, blind signing, drainer sites, fake airdrops, fake support asking for seeds, exchange API keys with withdrawal rights, SIM swap on exchange accounts |
| **H** | **Other** |
| T29 | Ransomware/wipers and missing backups |
| T30 | Unpatched or unsupported software (OS feature versions, browsers, wallets, messengers, vulnerable drivers) |
| T31 | Social engineering and deepfakes (voice/video "support", recruiters, investment or romance scams): education only |

---

## 5. Architecture

### 5.1 Workspace crates (Rust stable, Cargo workspace)

| Crate | Responsibility | `unsafe` |
|---|---|---|
| `warden-core` | Types, TOML config, redaction, rule engine, event model, change journal | Forbidden |
| `warden-sys` | The only FFI layer: Win32/WinRT/COM/ETW through the `windows` crate | Allowed; every block carries a `// SAFETY:` comment |
| `warden-vault` | Vault format, crypto, Windows Hello unlock | Forbidden |
| `warden-scan` | Secret/seed scanner, repo inspector, file inspector | Forbidden |
| `warden-posture` | Posture checks and reversible hardening | Forbidden |
| `warden-svc` | Windows service: event collection, SACLs, Sysmon config, firewall and Defender actions | Forbidden |
| `warden-agent` | Per-user tray app: clipboard guard, notifications, UI, HKCU watchers | Forbidden |
| `warden-cli` | The `warden` command (clap) | Forbidden |

Layering rules:
- `#![forbid(unsafe_code)]` in every crate except `warden-sys`.
- `warden-core` has no OS-specific dependencies. Platform-independent logic (rule engine,
  redaction, detectors, parsers, vault format) builds and tests on any OS. Windows-only
  code is gated with `#[cfg(windows)]`.
- Registry, WMI, Event Log, file system and service access sit behind traits so posture
  checks and collectors can be mocked in tests.
- Only `warden-svc` runs privileged. The agent and CLI reach it through the IPC pipe (§7).

### 5.2 Telemetry sources
- **Sysmon:** built-in Sysmon on Windows 11 where available, standalone Sysinternals Sysmon
  on Windows 10, **never both**. Ship a tuned low-volume config. **Never enable** clipboard
  capture (event 24) or FileDelete archiving (event 23), because both store secrets on disk.
  Use event 26 instead. Alert on Sysmon config change or unload.
- **Event Log (`EvtSubscribe`):** Security (4663 via SACLs, 4624 type 10, 4697, 4698, 4720,
  4732, 1102), System (7045, 104), Defender Operational (1116, 1117, 5001, 5007, 5010,
  5012, 5013), Task Scheduler (106), WMI-Activity (5861), PowerShell 4104 (script block
  logging enabled only with consent), CodeIntegrity, firewall rule changes, Kernel-PnP
  (new devices), TerminalServices.
- **File reads on sensitive paths:** SACL auditing to 4663; fallback ETW
  `Microsoft-Windows-Kernel-File` with in-process filtering. Verify on Home edition.
- **Agent watchers:** clipboard listener, `RegNotifyChangeKeyValue` (HKCU),
  `ReadDirectoryChangesW` (Downloads, Desktop, Startup).
- **Periodic collectors:** autoruns, extensions, certificates, posture, app integrity.

### 5.3 Suggested crates (pin versions; ask before adding anything else)
`windows`, `windows-service`, `ferrisetw` (optional), `wmi`, `winreg`, `serde`, `toml`,
`rusqlite` (bundled), `argon2`, `chacha20poly1305`, `zeroize`, `secrecy`, `regex`,
`ignore`, `rayon`, `tracing`, `clap`, `tray-icon` or Tauri.

Approved additions (`THREAT_MODEL.md` D17, 2026-12-14): `serde_json`, `sha2`, `hkdf`,
`tracing-subscriber`, `idna`, a maintained YAML parser for rules (chosen in Phase 2),
`minisign-verify`, `gix` (default features off, read-only), the dev-dependency `proptest`,
and `libfuzzer-sys` for `cargo fuzz` targets. Approved on 2026-12-15: `hmac`, for the
HMAC-SHA256 integrity seal (`THREAT_MODEL.md` §4.7). Any other direct dependency still needs
the owner's approval.

### 5.4 Rules and allowlisting
- Rules are YAML in a documented Sigma-compatible subset (selections, conditions, filters,
  modifiers) plus correlation rules (sequence within a time window, same process tree).
- Every rule has: ID, severity, threat IDs, ATT&CK IDs, plain-language explanation,
  recommended action and test fixtures. The format is specified in `RULES.md`.
- Allowlist entries are Authenticode publisher + expected path (+ optional parent).
- 7-day audit-only learning mode, then user review. **Never** auto-allowlist unsigned
  binaries or anything in a user-writable path.

### 5.5 Storage
- `%ProgramData%\Warden`: service data, ACL limited to SYSTEM + Administrators.
- `%LOCALAPPDATA%\Warden`: user data and the vault, ACL limited to the owner.
- Event store: redacted SQLite with retention.

---

## 6. Modules by phase

### Phase 1: Foundation
- **M1 Vault** (T13 T14 T16 T20 T23 T27): Argon2id (calibrated, >= 0.5 s) +
  XChaCha20-Poly1305; versioned, documented, integrity-protected format; owner-only ACL.
  Master-password unlock, optional Windows Hello quick-unlock (user presence required)
  wrapping the vault key. **Never rely on DPAPI alone**: any process running as the user
  can decrypt DPAPI blobs. Clipboard copy sets `ExcludeClipboardContentFromMonitorProcessing`,
  `CanIncludeInClipboardHistory=0` and `CanUploadToCloudClipboard=0`, then auto-clears
  after 20 s. Vault windows use `WDA_EXCLUDEFROMCAPTURE`.
  `warden run --env KEY=vault:name -- <cmd>` injects secrets into the child process only
  (document that same-user malware can still read process memory). Per-secret metadata:
  service, scope, expiry, IP-restricted, rotation URL, last rotated, "present on this PC";
  flag long-lived, over-scoped or never-rotated keys. Seed phrases are allowed with a clear
  warning that a hardware wallet + offline backup is safer. Auto-lock on idle, sleep and
  session lock; unlock throttling; encrypted backup; opt-in k-anonymity breach check.
- **M2 Exposure scanner** (T13 T14 T19 T20 T27): user folders, Desktop, Documents,
  Downloads, OneDrive, repos (optional git history), PSReadLine history, Notepad TabState,
  Sticky Notes DB, Screenshots, IDE/AI-tool/MCP configs, cloud CLI configs, `.ssh`,
  `.git-credentials`, `.npmrc`, KeePass databases stored next to their key files (see the
  open questions in §2). Detectors: provider token formats, entropy + context, BIP-39 (all
  official wordlists, checksum-validated), Electrum/Monero seeds, PEM and unencrypted
  OpenSSH keys, WIF (Base58Check-validated), Ethereum keystores, Solana keypair JSON, hex
  keys with context, Discord/Telegram tokens, webhook URLs. Optional offline OCR
  (`Windows.Media.Ocr`) for seeds in images. Redacted table / JSON / SARIF output.
  Remediation is "move to vault, then **rotate** or move funds"; deleting alone is not
  enough because SSDs, backups and sync keep copies. Low CPU and I/O priority, resumable.
- **M3 Posture audit and reversible hardening** (T03 T04 T07 T09 T18 T21 T22 T25 T29 T30):
  every check shows status, why it matters and its threat IDs, and offers either **Fix**
  (scripted, previewed, journaled, undoable) or **Guide** (manual steps). Coverage: OS
  build, end of servicing, Windows 10 ESU enrollment, pending updates, last patch date;
  Defender (real-time, cloud, Tamper Protection, PUA, signature age, Network Protection,
  Controlled Folder Access, every exclusion listed and flagged, ASR rules in Audit before
  Block); Smart App Control, SmartScreen, Enhanced Phishing Protection, Memory Integrity,
  LSA protection, Credential Guard (where licensed), vulnerable driver blocklist, Secure
  Boot, TPM, Kernel DMA protection; BitLocker/Device Encryption + recovery key backup,
  screen-lock timeout, Windows Hello, auto-logon off; admin daily account, UAC level, local
  admins; firewall, RDP/Remote Assistance, SMBv1, PowerShell 2.0, script block logging,
  Windows Script Host, file extensions shown, AutoPlay off; Recall state and filters,
  clipboard history and cloud clipboard; browser versions, enhanced safe browsing,
  enterprise policies, developer-mode extensions, shortcut arguments; remote-access tools,
  non-default root CAs, hosts file, DNS/proxy; backups present (including offline).
  "Standard" and "Strict" profiles, 0-100 score, HTML/JSON report.
- **M4 Account and session hygiene** (T11 T26 T28 T31): per-service checklists (Google,
  Microsoft, GitHub, Slack, Telegram, WhatsApp, Discord, exchanges, wallets): passkeys and
  hardware keys, dropping SMS 2FA, Telegram two-step password + local passcode, WhatsApp
  two-step PIN, review of sessions, linked devices, OAuth apps, PATs, SSH keys, forwarding
  rules, app passwords and recovery info; exchange withdrawal allowlists and API keys
  without withdrawal rights; a separate browser profile for crypto; token-approval
  revocation. Opens official pages only (URLs in an updatable data file, verified as
  official). **No automated logins, no scraping.** Periodic review reminders.

### Phase 2: Real-time protection
- **M5** Telemetry pipeline + rule engine with dedup, rate limiting and severity scoring.
  Alerts in plain language: what happened, why it matters, what to do.
- **M6 Sensitive-path guard + honeyfiles** (T10 T12 T13 T14 T19 T23): a data file of
  sensitive paths (Chromium and Firefox profile stores, wallet extension IDs, desktop
  wallets, Telegram/Discord/Slack/WhatsApp/Signal/Steam data, KeePass databases, `.ssh`,
  cloud CLIs, Warden's own vault). Alert when a non-allowlisted process reads them; raise
  severity for unsigned, first-seen, MOTW-tagged or user-writable-path readers. Honeyfiles
  (decoy wallets, seed files, `.env` and key files) hold no real or valid credentials,
  are skipped by Warden's own scanner, and any read by a non-allowlisted process is
  **Critical** with optional automatic suspension. Allowlist Defender, Windows Search (or
  mark not-indexed) and backup/sync clients. Honeyfiles are easy to view and remove.
- **M7 Initial rule pack**: R01-R28 below, each with fixtures and a selftest.
- **M8 ClickFix and clipboard guard** (T02 T16 T28): `AddClipboardFormatListener`; honor
  the exclude-from-monitoring formats; analyze in memory and never store contents. Warn on
  command-like text copied from a browser. For crypto addresses: a fingerprint toast
  (first/last 6 chars), detection of replacement by another process, comparison with a
  verified address book, and flagging of poisoning lookalikes (same prefix/suffix,
  different middle).
- **M9 App integrity monitor** (T12 T15 T21): signed baselines of wallets, messengers,
  browser binaries/shortcuts and extension sets; diff after updates.
- **M10 Persistence monitor** (T21 T22): baseline + diff of every T21 location; one-click
  disable with backup.
- **M11 Network and interception watch** (T24 T25): hosts, DNS, proxy, WPAD, root CA
  stores, Wi-Fi profiles; Sysmon network/DNS events with process attribution.
- **M12 Download and file inspector** (T01 T03 T05): watches Downloads/Desktop.
  `warden inspect <file>` shows Zone.Identifier origin (HostUrl/ReferrerUrl), signature
  and publisher, real file type, double extension/RTLO, LNK target and arguments,
  archive/ISO contents and entropy; on-demand Defender scan; optional hash-only lookup.
- **M13 Device and remote-access watch** (T07 T09 T17): new HID/USB storage, camera/mic
  use, RMM inventory and sessions.

#### Rule pack (M7)
| Rule | Detects | Threats |
|---|---|---|
| R01 | Browser or Electron app (Slack, Discord, wallets) started with remote-debugging/inspect/headless flags by an unexpected parent | T10 T12 |
| R02 | Non-browser process reads browser cookie/login/Local State/key files | T10 |
| R03 | Non-allowlisted process reads messenger session or wallet data | T12 T14 |
| R04 | Honeyfile touched | T10-T14 |
| R05 | `explorer.exe` (Run dialog/address bar) spawns shells or LOLBins (mshta, rundll32, msiexec, curl, finger, conhost, ...) with download cradles, encoded commands or URLs; suspicious RunMRU entry | T02 |
| R06 | Command-like text placed on the clipboard while a browser is in front | T02 |
| R07 | Copied crypto address silently replaced | T16 |
| R08 | First-seen unsigned executable from Temp, AppData, Downloads, archive extraction folders, `C:\Users\Public`, or WebDAV/UNC paths | T01 T03 |
| R09 | Masquerading: OriginalFileName differs from image name, or system binary names outside System32 | T22 |
| R10 | Defender exclusion added, protection disabled, or Tamper Protection block | T22 |
| R11 | New autorun of any kind; higher if unsigned, user-writable, LOLBin or encoded PowerShell | T21 |
| R12 | Browser shortcut arguments changed, forced-install extension policy added, new extension with risky permissions | T08 |
| R13 | Non-allowlisted process contacts Telegram Bot API, Discord webhooks, paste/file-sharing hosts, dead-drop profiles or raw IPs | T24 |
| R14 | Correlation: sensitive-path read, then archive creation or network connection from the same process tree within 60 s (**Critical**) | T24 |
| R15 | Hosts file, DNS, proxy/PAC or root certificate store changed | T25 |
| R16 | Remote thread or memory read/write into browsers, messengers, wallets or LSASS by a non-allowlisted process | T10 T18 T22 |
| R17 | Credential-store dumping: `reg save` of SAM/SYSTEM/SECURITY, comsvcs MiniDump, Credential Manager or Wi-Fi key dumping | T18 |
| R18 | Vulnerable or unknown driver loaded | T22 |
| R19 | UAC-bypass registry hijacks, cmstp or auto-elevate abuse | T22 |
| R20 | Event log cleared | T22 |
| R21 | Wallet/messenger app files changed (`app.asar`, Discord core module) without a signed updater | T15 |
| R22 | Scripts/LNK/ISO content executed from Downloads or mounted images; Office, PDF readers or browsers spawning interpreters | T03 T04 |
| R23 | New keyboard HID device connected | T09 |
| R24 | First camera/microphone use by a new app (CapabilityAccessManager) | T17 |
| R25 | Remote-access tool installed/started; inbound RDP or remote session | T07 |
| R26 | Unsigned DLL loaded by a process running from a user-writable folder | T01 |
| R27 | Warden service/agent stopped; its binaries, config or rules modified; Sysmon unloaded or reconfigured | T23 |
| R28 | Lookalike/punycode/homoglyph domains of a protected-domain list in DNS queries or download origins | T25 T26 T28 |

### Phase 3: Response and recovery
- **M14 Response actions** (confirmation required unless the user enabled auto-response
  for a Critical rule): suspend/kill a process tree; block an executable's network with a
  tagged Windows Firewall rule; quarantine a file (ACL-locked folder, restorable, origin +
  hash kept); disable an autorun (with backup); Defender scan; emergency network isolation
  (block all except the allowlist); lock vault + wipe clipboard. All journaled and
  reversible.
- **M15 Panic mode** (T10-T14 T26 T28), a prioritized, resumable playbook:
  0. Assume full compromise. Do account actions from a **clean** device; passwords typed on
     an infected PC can be stolen.
  1. Isolate the PC (M14).
  2. Crypto first: move funds to a **new** wallet whose seed was created on a hardware
     wallet or a clean device; revoke token approvals.
  3. Sign out of all sessions and revoke tokens on every service (M4 steps).
  4. Change passwords; verify 2FA methods and recovery info; remove unknown OAuth apps,
     SSH keys, PATs, forwarding rules, app passwords and linked devices.
  5. Rotate every vault secret marked "present on this PC" (links + done-tracking).
  6. Save an evidence bundle (alerts, hashes, autoruns diff; never secrets).
  7. Clean reinstall of Windows from official media; restore data only, not programs.
  8. Post-incident monitoring checklist.
- **M16 Untrusted-code pre-flight** (T05): `warden repo inspect <path>` runs static checks
  only and **never executes anything**: `.vscode/tasks.json` (runOn folderOpen), risky
  `.vscode/settings.json`, npm lifecycle scripts, `binding.gyp`, Python build hooks,
  `.pth`, `conftest.py`, git hooks, Makefiles, obfuscated or very long one-line code in
  config files, base64 blobs, eval/exec/child_process on fetched data, references to
  wallet/browser/messenger paths. `warden sandbox <path|file>` generates and launches a
  Windows Sandbox `.wsb` (read-only mapped folder, networking off by default, clipboard
  redirection off, vGPU/audio/video input off). Where Windows Sandbox is missing (as on
  Home), explain VM alternatives.

### Phase 4: UI, packaging, updates
- Tray app + dashboard: status, alerts, posture score, vault, panic button.
- MSI installer (WiX), Authenticode-signed binaries, SBOM, reproducible builds.
- Updates and rule packs: opt-in check, signature-verified (Authenticode + minisign
  manifest), user-approved install.
- Uninstaller reverts every journaled change: SACLs, firewall rules, Sysmon config,
  Defender/ASR settings, registry hardening, honeyfiles.

---

## 7. Self-protection (T23)

- Justify LocalSystem versus a virtual service account. Keep only the required privileges
  (`SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO`). Set a service DACL so non-admins cannot stop
  or reconfigure the service.
- **IPC:** named pipe with a DACL for the interactive user + Administrators,
  `PIPE_REJECT_REMOTE_CLIENTS`, client image path and signature verified, versioned and
  length-limited messages, a **closed set of operations** (no "run command", no arbitrary
  file operations). Canonicalize paths and reject reparse points/junctions in a TOCTOU-safe
  way (open by handle, verify the handle, act on the handle). Fuzz the IPC parser.
- `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` at process start; install only
  under Program Files.
- Config, rules and allowlist are integrity-protected with an HMAC whose key only SYSTEM
  can read. Tampering raises an alert.
- Agent <-> service heartbeat; alert if either disappears.
- Warden processes are excluded from crash-dump collection.

---

## 8. Performance budget

- Idle CPU < 1 % on average.
- Service + agent RAM < 80 MB combined.
- Low Sysmon event volume.
- Scanners run at low CPU and I/O priority and pause on battery or in full-screen/gaming.
- Installer < 25 MB.

---

## 9. Code quality bar (zero tolerance)

A change is committed only when **every** gate below passes. Never claim a check passed
when it was not run. If something could only be type-checked (for example Windows code on
a Linux host), say exactly that.

### Rules
- Code compiles, is `rustfmt`-clean and has zero clippy warnings with `-D warnings`.
- No ignored, skipped or weakened tests to get a green run. No `todo!()`,
  `unimplemented!()`, placeholder logic, dead code or commented-out code in commits.
- No `unwrap()`, `expect()` or `panic!` in non-test code unless the invariant is proven
  and explained in a comment. Errors are typed and carry no secret material.
- `#![forbid(unsafe_code)]` everywhere except `warden-sys`; every `unsafe` block there has
  a `// SAFETY:` comment stating the invariants it relies on.
- Public items are documented. Security-relevant decisions are explained where they are
  made.
- Prefer native APIs; any embedded script is fixed text with no interpolation.

### Testing requirements
- Unit tests for every detector, with true positives **and** false-positive corpora.
- Every rule has JSON fixtures of real event shapes and a `warden selftest` simulation.
- Vault: round-trip, tamper, wrong-password tests and property tests of the format.
- Fuzzing: vault, IPC, rule parser, LNK/ZIP parsers.
- Registry/WMI behind traits so posture checks are tested with mocks.
- `warden selftest` runs benign simulations that trigger each rule end to end (a helper
  reading a honeyfile, a simulated clipboard address swap, a browser started with remote
  debugging on an empty temporary profile). It never touches real user data and reports
  coverage per threat ID.

### Local gate (run before every commit)
```bash
cargo fmt --all -- --check
```
```bash
cargo clippy --workspace --all-targets --all-features -- -D warnings
```
```bash
cargo test --workspace --all-features
```
```bash
cargo audit
```
```bash
cargo deny check
```
On a non-Windows host, also type-check the Windows code paths:
```bash
cargo clippy --workspace --all-targets --all-features --target x86_64-pc-windows-msvc -- -D warnings
```
(Crates with C build scripts, such as bundled SQLite, may need a C cross-compiler for that
target; if the check cannot run, report it instead of skipping it silently.)

### CI (windows-latest)
fmt, clippy `-D warnings`, tests, `cargo-audit`, `cargo-deny`. CI must stay green on `dev`.

---

## 10. Documentation

Keep these current with every phase: `README.md`, `THREAT_MODEL.md` (T01-T31 + coverage
matrix), `PRIVACY.md` (what is read, never read, stored, sent), `SECURITY.md`, `RULES.md`,
`HARDENING_GUIDE.md`, `INCIDENT_RESPONSE.md`, and an honest **LIMITATIONS** section:

- Cannot stop malware that already has admin/SYSTEM or kernel access (it can disable Warden).
- Not a replacement for antivirus/EDR; it complements Defender.
- Limited visibility into in-memory-only theft, keyloggers and screen capture from user mode.
- Detection is not prevention: stolen sessions stay valid until revoked.
- Cannot stop phishing on other devices or SIM swaps; it can only harden and guide.
- Some features need Pro or Windows 11 (Sandbox, Credential Guard, built-in Sysmon).

---

## 11. Git and commit rules (every commit, no exceptions)

### Branch
- The codebase branch is **`dev`**. Commit on `dev` and push to `origin dev`.
- Do not push to other branches, force-push `dev` or rewrite published history unless the
  owner explicitly asks for it.

### Identity
Author **and** committer are both `joeetzkorn <etzkornjoe@gmail.com>`. Set this in the
repository config so machine-wide settings cannot leak in:
```bash
git config user.name "joeetzkorn"
```
```bash
git config user.email "etzkornjoe@gmail.com"
```
Make sure no `GIT_AUTHOR_*` or `GIT_COMMITTER_*` environment variables override them.

### Unsigned commits, no "Unverified" badge
- Every commit is **unsigned**: no GPG, SSH or X.509 signature, even when the machine's
  global config turns signing on. Disable it in the repository and pass `--no-gpg-sign`:
  ```bash
  git config commit.gpgsign false
  ```
  ```bash
  git config tag.gpgsign false
  ```
- GitHub shows the **Unverified** badge when a commit carries a signature it cannot match
  to the author's account. An unsigned commit shows no badge as long as *vigilant mode* is
  off in the owner's GitHub settings. Never sign with a key supplied by a tool or the
  environment.

### Message format
- Exactly **one line, one sentence**: `<type>(<scope>): <description>`.
- Types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`,
  `chore`, `revert`.
- Scope is optional, lowercase, and names the area touched, e.g. `core`, `sys`, `vault`,
  `scan`, `posture`, `svc`, `agent`, `cli`, `rules`, `ipc`, `installer`, `deps`.
- Description: imperative mood, starts lowercase, no trailing period, specific and
  professional, as a senior developer would write it. Keep the whole line within 72
  characters.
- **No body and no trailers**: no `Co-Authored-By`, `Signed-off-by`, `Claude-Session`,
  "Generated with ..." lines, claude.ai links or any other Claude session link, and no AI
  model names.
- Never use the word "sprint" in commit messages or code comments.

Examples:
```text
feat(tools): add tool checkout 4-stage flow
fix(auth): handle expired PIN lockout correctly
docs: update API swagger descriptions
feat(vault): add Argon2id calibration with a 0.5 s floor
fix(ipc): reject reparse points before opening client paths
```

The subject must match:
```text
^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-z0-9][a-z0-9._-]*\))?: [a-z0-9].*[^.]$
```

### Commit procedure
1. Run the full local gate (§9). Everything must pass.
2. Review the staged diff: no secrets or real credentials, no session links, no debug
   leftovers, no forbidden words in comments.
3. One logical change per commit.
4. Commit:
   ```bash
   git commit --no-gpg-sign -m "<type>(<scope>): <description>"
   ```
5. Verify before pushing:
   ```bash
   git log -1 --format='author:    %an <%ae>%ncommitter: %cn <%ce>%nsubject:   %s'
   ```
   ```bash
   git cat-file -p HEAD | grep -c '^gpgsig'
   ```
   ```bash
   git log -1 --format=%B | sed '/^$/d' | wc -l
   ```
   Expected: author and committer `joeetzkorn <etzkornjoe@gmail.com>`, a signature
   count of `0`, and a message of exactly `1` line. If a tool appended trailers, amend the
   unpushed commit to remove them.
6. Push:
   ```bash
   git push -u origin dev
   ```
