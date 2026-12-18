# Warden: threat model and design package

| Field | Value |
|---|---|
| Status | Approved by the owner on 2026-12-14 (gate 1 of CLAUDE.md §2): D1 to D21 as recommended, plus the platform-profile requirement recorded as D22. D23 (every client edition) approved on 2026-12-15. Phase 1 is in progress (§13). |
| Version | 0.3, 2026-12-15 (approved; adds D23) |
| Platforms | Windows 10 22H2 and the Windows 11 feature versions in servicing, x64 (ARM64 nice to have), every client edition: Home, Pro, Enterprise and Education (D23) |
| ATT&CK release | Enterprise ATT&CK v20.1 and Mobile ATT&CK v20.1 (STIX bundles from `mitre-attack/attack-stix-data`, modified 2026-11-05). Every technique ID in this document was checked against those bundles: it exists, is not revoked and is not deprecated. Appendix B lists them all. |
| Normative words | MUST, MUST NOT, SHOULD and MAY follow RFC 2119 in the specifications (§8 to §11). |

## How to review this document

The owner approved this package on 2026-12-14, accepting D1 to D21 as recommended, and asked for
separate Windows 10 and Windows 11 behaviour, recorded as D22. Later design changes follow the
same path: they are approved and written here before the code changes. D23, approved on
2026-12-15, is one.

The owner's answers were needed in three places:

1. **§2 Windows reality check.** Nineteen places where the brief meets an API limit, an edition
   difference, a licence term or a support date. Each has a proposed alternative.
2. **§3 Decisions for approval.** The design decisions, each with a recommendation (D1 to D21 at
   approval; D22 records the platform profiles the owner asked for; D23 the support of every
   client edition, approved later).
3. **§13 Phased plan.** The acceptance criteria that decide when each phase is done.

The rest is the design package that gate 1 requires: the threat coverage matrix (§5), the
analysis of T01 to T31 (§6), the rule pack coverage (§7), the rule format (§8), the vault
format (§9), the IPC protocol (§10), every system change with its undo (§11), the posture
checks (§12), the test strategy (§14), known gaps (§15) and limitations (§16).

## Contents

- [1. Scope, assets and adversaries](#1-scope-assets-and-adversaries)
- [2. Windows reality check](#2-windows-reality-check)
- [3. Decisions for approval](#3-decisions-for-approval)
- [4. Architecture](#4-architecture)
- [5. Threat coverage matrix](#5-threat-coverage-matrix)
- [6. Threat analysis](#6-threat-analysis)
- [7. Detection rule pack](#7-detection-rule-pack)
- [8. Rule format specification](#8-rule-format-specification)
- [9. Vault format specification](#9-vault-format-specification)
- [10. IPC specification](#10-ipc-specification)
- [11. System changes and undo](#11-system-changes-and-undo)
- [12. Posture checks](#12-posture-checks)
- [13. Phased plan and acceptance criteria](#13-phased-plan-and-acceptance-criteria)
- [14. Test strategy](#14-test-strategy)
- [15. Known gaps and false-positive risks](#15-known-gaps-and-false-positive-risks)
- [16. Limitations](#16-limitations)
- [Appendix A. Verification log](#appendix-a-verification-log)
- [Appendix B. ATT&CK technique index](#appendix-b-attck-technique-index)

---

## 1. Scope, assets and adversaries

### 1.1 Assets

Warden protects the assets below by watching **paths, metadata, signatures, executable hashes
and OS events**. The last column is the hard line from CLAUDE.md §3 principle 1: Warden never
reads those contents, in production code, tests, fixtures or selftests.

| ID | Asset | Where it lives | Warden works with | Warden never reads |
|---|---|---|---|---|
| A1 | Web sessions and saved logins | Chromium and Firefox profiles (`Cookies`, `Login Data`, `Web Data`, `Local State`, `cookies.sqlite`, `logins.json`, `key4.db`) | Paths, file-access events, process identity, browser launch arguments, browser policies | Cookie, login, autofill and key material; `Local State` |
| A2 | Desktop app sessions | Telegram `tdata`, Discord and Slack LevelDB and cookies, WhatsApp, Signal, Steam, mail/FTP/VPN clients | Paths, file-access events, app binary signatures and integrity baselines | Any session store |
| A3 | Crypto wallets and seeds | Wallet extension storage, desktop wallet files, seeds in user documents, notes and images | Paths and events for wallet stores; content detectors on user-authored files only (D1) | Wallet files and extension vaults |
| A4 | Developer and cloud credentials | `.ssh`, `.aws`, `.azure`, `.kube`, `.docker`, `.git-credentials`, `.npmrc`, `.pypirc`, `.env`, IDE, AI-tool and MCP configs, shell history | Paths, events; scanner detectors on these files with redacted output (D1) | Nothing beyond the D1 boundary; values are never stored or shown in full |
| A5 | Password-manager databases | KeePass `.kdbx` and key files; password-manager extension vaults | Path, extension, file header magic, events | The database body; the extension vault |
| A6 | Windows credential stores | Credential Manager, DPAPI master keys, Wi-Fi profiles, SAM/SECURITY/SYSTEM hives, LSASS | Events and command lines that indicate dumping | Any of them; Wi-Fi keys are never requested in plaintext |
| A7 | Warden itself | Vault, config, rules, allowlist, change journal, event store, binaries | Integrity checks (HMAC, signatures), ACLs, heartbeat | Not applicable: the vault is Warden's own encrypted store |
| A8 | The user's online accounts | Off device | Checklists, official links, reminders (M4, M15) | No logins, no scraping, no automation |

### 1.2 Adversaries

| ID | Adversary | Typical capability | Priority |
|---|---|---|---|
| ADV1 | Commodity infostealer (Lumma-, RedLine-, Vidar-style kits) | Runs as the user, steals browser, messenger, wallet and developer stores in seconds, exfiltrates over Telegram, Discord or HTTP, often exits without persistence | Primary |
| ADV2 | Targeted crypto thief | Clippers, address poisoning, drainer sites, fake recruiters and "try my game" lures, RATs with persistence | Primary |
| ADV3 | Social engineer | ClickFix and fake CAPTCHA pages, tech-support scams with remote-access tools, deepfake calls | Primary |
| ADV4 | Supply-chain attacker | Malicious packages, IDE and browser extensions, booby-trapped repositories, compromised updates | Primary |
| ADV5 | Physical attacker | Stolen or lost laptop, evil maid, BadUSB, DMA, shoulder surfing | Secondary |
| ADV6 | Remote account attacker | Phishing and AiTM kits, OAuth consent phishing, MFA fatigue, SIM swap, credential stuffing | Secondary: off device, Warden can harden and guide only |
| ADV7 | Administrator or kernel-level attacker | Can disable or blind any user-mode tool, including Warden | Out of scope for prevention; Warden aims to detect the steps that lead here |

ADV1 sets the tempo. A stealer finishes in less time than a person needs to read a toast, so
detection alone often fires after the copy has left. Warden therefore weights **Prevent**
(fewer plaintext secrets, hardened configuration, blocked lures), **early Detect** (honeyfiles
and sensitive-path reads by unknown processes), fast **Respond** (suspend the process tree,
isolate the network) and **Recover** (revoke sessions and rotate keys, M15).

### 1.3 Trust boundaries

| ID | Boundary | What crosses it | Strength |
|---|---|---|---|
| TB1 | Network and PC | Downloads, web content, DNS, remote sessions | Strong when patched; the main initial-access path |
| TB2 | Standard user and administrator/SYSTEM | Elevation through UAC on the secure desktop | Meaningful for a standard daily account; Microsoft does not treat UAC in admin-approval mode as a security boundary (see PC-27) |
| TB3 | Processes of the same user at the same integrity level | Everything | **None by default.** Same-user malware can read every file the user can read and the memory of most of the user's processes. Warden adds process-DACL hardening for its agent (D6) but cannot create a real boundary here. |
| TB4 | Agent or CLI and the privileged broker | IPC requests (§10) | Strong by design: closed operation set, elevation required for downgrades |
| TB5 | Collector and broker | Alerts and response requests from the process that parses untrusted telemetry | Strong by design: the collector is unprivileged and its requests are re-validated (D4) |
| TB6 | Warden and its update source | Rule packs and binaries | Strong: Authenticode plus minisign, user-approved (Phase 4) |
| TB7 | PC and the user's accounts | Sessions, tokens | Outside Warden's control: stolen sessions stay valid until revoked (T11) |

### 1.4 Non-goals

- No kernel driver of Warden's own. Kernel visibility comes from Sysmon (Microsoft) where
  available; Warden ships no driver it would have to keep signed and safe.
- No TLS interception, local proxy or packet capture.
- No cloud backend, account, telemetry or remote control. Optional network features are
  listed in D15 and `PRIVACY.md`.
- No replacement for antivirus or EDR (CLAUDE.md §3 principle 5).
- No automated logins, scraping or account changes (M4).

---

## 2. Windows reality check

CLAUDE.md §2 gate 3 asks to report every place where the brief conflicts with Windows. Each row
gives the source and the proposed alternative. Items marked "re-verify" come from sources that
could not be fetched while drafting and are listed in Appendix A.

| ID | The brief says | Windows reality | Proposal |
|---|---|---|---|
| W1 | Standalone Sysmon on Windows 10 | Sysmon v15.3 (published 2026-12-09) lists "Client: Windows 11 and higher". The Sysinternals licence also forbids publishing or transferring the software, so Warden cannot bundle any version. | Windows 10 runs in **native telemetry mode** (§4.4): Security auditing, Event Log and ETW, with the per-rule coverage in §7. On Windows 11, use the in-box Sysmon feature where present (re-verify availability), otherwise a guided, consented download of the current release from the official Sysinternals source with Authenticode verification. Never both. |
| W2 | Support Windows 10 22H2 | Windows 10 reached end of support on 2025-10-14. Consumer ESU covered devices until 2026-10-13, so a Windows 10 22H2 PC of any edition that is not enrolled in commercial ESU receives no security updates today; the LTSC releases follow their own lifecycle dates (re-verify dates). | Keep Windows 10 22H2 support for a fixed window with a Critical posture finding (D2). Warden cannot compensate for an unpatched OS and says so. |
| W3 | SACL auditing on sensitive files | `ReplaceFile` keeps the DACL, streams and attributes but does not list SACLs among preserved data; apps that save by replace (Chromium's `ImportantFileWriter`, many Electron apps) can drop a per-file SACL. | Set inheritable SACLs on parent directories, re-check SACLs on change notifications and every 15 minutes, and alert when one disappears (D3). |
| W4 | File-read telemetry on Home | Whether object-access auditing (4663) works on Home edition is unverified. | Phase 2 starts with IT-sacl-home on a Home VM. The choice is made per PC, not per edition (D23): at start the broker reads a canary file under its own audit SACL and uses the ETW `Microsoft-Windows-Kernel-File` fallback (D3) when no 4663 event follows. |
| W5 | LSA protection as a Fix | `RunAsPPL=1` on a Secure Boot device stores a UEFI variable that the registry cannot undo (removal needs Microsoft's opt-out tool). `RunAsPPL=2` sets protection without the UEFI lock but is "only enforced on Windows 11 22H2 and later". | Fix with value 2 on Windows 11 22H2 and later, after an audit period (`AuditLevel=8`, CodeIntegrity 3065/3066). Guide only on Windows 10. Warden never writes value 1. |
| W6 | Credential Guard check | Credential Guard requires Enterprise or Education licensing (re-verify). | Status on every PC from `Win32_DeviceGuard` (configured, running). The Guide is offered where Windows reports Credential Guard as available; if no API reports the licence, the check shows the status with a note on the licence terms and is left out of the score instead of guessing from the edition (D23). |
| W7 | `warden sandbox` | Windows Sandbox is not available on Home (re-verify). | Where the Windows Sandbox feature is missing, as on Home, `warden sandbox` explains the alternatives (a separate VM in a free hypervisor, a separate standard account) and never falls back to running the file (D23). |
| W8 | Fix for every posture check where possible | Tamper Protection cannot be changed programmatically by design; Smart App Control is changed only in Windows Security (re-verify current rules). | These checks are Guide-only. Warden never asks the user to turn them off (principle 5). |
| W9 | Windows Hello quick-unlock with user presence | Without a TPM, Hello keys are "encrypted and protected by software". A PIN reset deletes Hello keys. Hello operations need a user gesture, but a same-user process can request one. | Keep the password keyslot mandatory; warn when Hello has no TPM and allow the owner to forbid software Hello; re-enrol after a PIN reset (D7). |
| W10 | Clipboard copy sets exclusion formats | `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory=0` and `CanUploadToCloudClipboard=0` are honoured by Windows clipboard history, cloud clipboard and cooperating monitors. Malware ignores them. | Set all three, clear after 20 s only if the clipboard sequence number is unchanged, and document that a clipboard sniffer still sees the value (T16 residual). |
| W11 | Detect memory reads of browsers, wallets and LSASS (R16) | User mode has no general process-access telemetry. Sysmon events 8 and 10 provide it; the ETW Threat-Intelligence provider needs a protected anti-malware service. | Full R16 coverage in Sysmon mode only. Native mode keeps the LSASS handle audit (re-verify) and says R16 is degraded. |
| W12 | CI on `windows-latest` | GitHub's Windows runners are Windows Server images. Client-only APIs (Security Center WMI, Windows Hello, Windows Sandbox, Recall, consumer Defender UI) do not exist or differ there. | CI runs unit, mock, fixture and server-compatible integration tests. Client behaviour is verified on a VM matrix per phase (D19, §14). |
| W13 | R01 browser remote debugging | Chrome refuses remote debugging on the default user-data directory and when the `RemoteDebuggingAllowed` policy (Chrome 93+) is false. Stealers therefore copy the profile and relaunch with `--user-data-dir`. | R01 matches debugging and headless flags together with a non-default `--user-data-dir`; R02 catches the profile copy. The Edge equivalent policy is re-verify. |
| W14 | Vault "useless to an attacker who takes control" | A process of the same user can read an unhardened process's memory, including an unlocked vault. | The unlocked vault lives only in the hardened agent (D6). With the vault locked, theft of the vault file gives only an Argon2id-protected blob. |
| W15 | Principles 3 and 5 together | Undoing a change that strengthened Defender (for example removing an exclusion) would weaken Defender. | Warden never weakens Defender itself: the undo of a Defender-strengthening change is a Guide (D13). |
| W16 | Recall checks | Recall exists only on Copilot+ PCs. | PC-38 reports "not applicable" elsewhere. |
| W17 | Locked pages for secrets | `VirtualLock` keeps pages out of the page file, not out of the hibernation file or a full memory dump. | Locked pages plus zeroize, WER exclusion of vault buffers, and the BitLocker or Device Encryption posture check (PC-23). |
| W18 | Agent process hardening | A process DACL that denies memory access to the user does not stop an administrator with `SeDebugPrivilege`, and it also stops Task Manager from ending the agent. | Accept both: the tray menu quits the agent cleanly; admin-level attackers are out of scope (ADV7). |
| W19 | Defender posture | When a third-party AV is registered, Defender runs in passive mode and its settings do not apply. | Detect the active AV through Security Center (client SKUs) and adapt the Defender checks; never ask the user to remove their AV. |

---

## 3. Decisions for approval

Each decision closes an open question from CLAUDE.md §2 or a design choice this document
needs. The recommendation is what this package assumes everywhere else.

| ID | Topic | Recommendation | Alternatives and trade-offs |
|---|---|---|---|
| D1 | Scanner boundary (CLAUDE.md §2 open question) | The scanner reads content only from **user-authored files**: text, documents, configs, history, code, and images when OCR is on. Reads are read-only, in memory, never persisted, and every finding is redacted to first 4 and last 2 characters. **Opt-in sources**, each with its own toggle and off by default: Notepad TabState, the Sticky Notes database, Ethereum keystore JSON, Solana keypair JSON, OCR of images. KeePass databases are detected by path, extension and the 4-byte KDBX signature only, never opened past the header. Browser profiles, messenger and wallet-app data directories, password-manager stores and `%APPDATA%\Microsoft\{Protect,Credentials}` are on a hard exclusion list that the scanner cannot be configured to read; M6 covers them by path and events. | Exclude TabState and Sticky Notes entirely (safer, misses T20 leftovers). Read them by default (more findings, closer to principle 1). |
| D2 | Windows 10 support window | Windows 10 22H2 stays supported until **2027-10-12** (end of commercial ESU year 2, re-verify). Posture marks the OS **Critical** unless ESU coverage is detected, shows the upgrade path or the hardware alternative, and Warden runs in native telemetry mode there. After the window, Warden still installs on Windows 10 but is unsupported. | Drop Windows 10 now (less code, but abandons users who cannot upgrade). Support it indefinitely (honest only if Microsoft keeps patching). |
| D3 | File-read telemetry | Primary: SACL auditing with 4663 on inheritable directory SACLs, re-applied when lost (W3). Fallback: ETW `Microsoft-Windows-Kernel-File` create events with in-process path filtering, used wherever the start-up canary read produces no 4663 event (W4, D23) and whenever a SACL cannot be set. Security log raised to 256 MiB (SC-T04). | ETW only (no Security log changes, higher CPU, no persistence across a service crash). SACL only (fails on Home if unsupported). |
| D4 | Service account (CLAUDE.md §2 open question) | **Two services from `warden-svc`.** `WardenCollector` runs as the virtual account `NT SERVICE\WardenCollector`, consumes and parses all untrusted telemetry and runs the rule engine, holding no privileges beyond `SeChangeNotifyPrivilege`. `WardenBroker` runs as LocalSystem with only `SeSecurityPrivilege` (SACLs, audit policy), `SeBackupPrivilege` and `SeRestorePrivilege` (quarantine and backups regardless of file ACLs), `SeDebugPrivilege` (suspending elevated processes) and `SeChangeNotifyPrivilege`, set through `SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO`; `SeSystemProfilePrivilege` is added only if the ETW fallback proves to need it (Phase 2). It parses only Warden's own IPC frames and performs the closed set of system changes. Neither holds `SeImpersonatePrivilege`, `SeTcbPrivilege`, `SeAssignPrimaryTokenPrivilege` or `SeLoadDriverPrivilege`. | One LocalSystem service (simpler; a parser bug in event handling becomes SYSTEM code execution). One virtual-account service (cannot set SACLs, change audit policy, firewall or Defender settings). |
| D5 | Sysmon strategy | Windows 11: in-box Sysmon if the feature exists, else a guided download of the current Sysinternals release, verified by Authenticode (publisher Microsoft Corporation) before install. Windows 10: native mode. The user accepts the Sysinternals licence terms in Warden's consent screen before Warden passes `-accepteula`. Warden never bundles Sysmon, never runs two Sysmon instances and never enables events 23 or 24. If the user already runs Sysmon with their own config, Warden reads its events, reports coverage gaps and changes nothing without consent. | Native mode everywhere (no third-party install, weaker R16, R18, R26). |
| D6 | Where the unlocked vault lives | Only in `warden-agent`. The agent is started by a logon scheduled task (SC-I06) so no user process holds a handle to it, sets a process DACL that denies memory, thread and handle-duplication rights to the user (with an `OWNER RIGHTS` entry so the owner cannot regain them), enables the binary-signature mitigation (Microsoft-signed DLLs only) and excludes itself from WER. The CLI asks the agent for vault operations and each secret release needs confirmation in the agent; the CLI unlocks the vault itself only when the agent is not running. | Vault in the broker (SYSTEM): stronger against same-user malware, but puts user secrets and their parser in a privileged process and makes the broker an oracle for anyone who can talk to it. |
| D7 | Windows Hello quick-unlock | Hello wraps a key-encryption key for the vault key; the password keyslot is always kept. Mechanism chosen by a Phase 1 prototype: (a) `KeyCredentialManager` signature over a per-vault challenge, used only if the signature is proven deterministic, or (b) a Hello key in the Microsoft Passport key storage provider used to decrypt a wrapped secret. Hello is refused without a TPM unless the owner allows software keys. A Hello slot is invalidated by a PIN reset and re-created after the next password unlock. | No Hello in Phase 1 (simpler, worse usability). |
| D8 | Browser configuration reads | M3, M9 and R12 need extension inventories and settings. Warden reads extension `manifest.json` files and an **allowlist of keys** from Chromium `Preferences`/`Secure Preferences` and Firefox `extensions.json`/`prefs.js` (extension IDs, install location, permissions, developer mode, safe-browsing level). It never opens `Local State`, `Cookies`, `Login Data`, `Web Data`, `History`, `cookies.sqlite`, `logins.json`, `key4.db` or extension storage. Parsing discards every non-allowlisted key without logging it. | Policies and file metadata only (no extension permission review, weaker T08). |
| D9 | PowerShell script block logging (4104) | Off by default. When the user enables it, Warden explains that script blocks can contain typed secrets, the collector redacts token-shaped strings before storage, and the Security-sensitive 4104 text never leaves the event store. | On by default in Strict profile. |
| D10 | Honeyfiles | Default set: generic lures in Documents and Desktop (`wallet-backup.txt`, `seed-phrase.txt`, `.env`, `id_ed25519` in a decoy folder) containing invalid-checksum seeds, invalid keys and documentation-style tokens. App-shaped decoys (a fake wallet store) only when that app is not installed, opt-in, and removed if the app is installed later. Honeyfiles get the not-content-indexed attribute, are excluded from Warden's scanner, and are listed in the UI with a one-click remove. Defender, Windows Search and the user's sync clients are allowlisted readers. | No honeyfiles by default (fewer surprises, loses the best early signal against stealers). |
| D11 | Emergency network isolation | Turn on Windows Firewall for all profiles, set default outbound to block and inbound to block-all, and add allow rules only for Defender's processes and DHCP/DNS of the system. Pre-existing enabled outbound allow rules are disabled for the duration and recorded in the journal. Isolation survives reboot. Turning it off is an elevated operation. With a third-party firewall in control, isolation is Guide-only. | Block only the alerting process (M14 per-exe rule): weaker against a stealer with several processes. |
| D12 | Kill versus suspend | Default response is **suspend** the process tree (reversible). Kill is offered but recorded as irreversible. Every action opens process handles first and checks the creation time to defeat PID reuse. | Kill by default (simpler, not undoable). |
| D13 | Undo of Defender-strengthening changes (W15) | `warden undo` restores weakened-to-stronger Defender settings only as a Guide: it shows the exact setting and where to change it in Windows Security. All other changes undo automatically. | Automatic undo (violates principle 5). No undo (violates principle 3). |
| D14 | Event store redaction | Command lines, URLs, registry values and file names pass the redaction helper before storage: token-shaped substrings are cut to first 4 and last 2 characters, URL query strings and fragments are dropped, user names in paths become `%USERPROFILE%`. Retention 30 days or 200 MiB, whichever is smaller. | Store raw events (better forensics, stores secrets that appear in command lines). |
| D15 | Optional network features | Each off by default with its own toggle: (1) update check against the project's GitHub Releases, signature-verified; (2) Pwned Passwords range API (first 5 hex characters of the SHA-1 only); (3) hash-only reputation lookup against a provider the owner chooses later, using the user's own API key, sending a SHA-256 only. All three are listed in `PRIVACY.md` with the exact request. | Any additional endpoint needs a new decision. |
| D16 | Apps installed in user-writable paths | Discord, Slack, Telegram, Exodus and per-user Chrome live under `%LOCALAPPDATA%`. The sensitive-path data file names the **owner application** for each store (publisher, image name, install-path pattern). A reader matches the owner only with a valid Authenticode signature from that publisher and an intact M9 integrity baseline. This is curated data reviewed per release, not learning-mode allowlisting, which stays forbidden for unsigned binaries and user-writable paths. | Treat every user-writable reader as unknown (unusable: Discord would alert on itself constantly). |
| D17 | Dependencies beyond CLAUDE.md §5.3 | Requested, each pinned and checked by `cargo deny`: `serde_json` (JSON fixtures, reports), `sha2` and `hkdf` (hashes in core, Hello KEK derivation), `tracing-subscriber` (log output through the redaction layer), `idna` (punycode for R28), a maintained YAML parser for rules (candidates evaluated in Phase 2 because `serde_yaml` is archived), `minisign-verify` (Phase 4 updates), `gix` with default features off for the optional git-history scan (Warden reads blobs from the object database and never runs hooks, filters or external diff drivers; spawning `git.exe` is rejected because repository-local config such as `core.fsmonitor`, `diff.external` or a textconv driver can run commands from a booby-trapped repository, T05) and the dev-dependency `proptest`. Fuzzing uses `cargo fuzz` with `libfuzzer-sys`. Added with the owner's approval on 2026-12-15: `hmac`, for the HMAC-SHA256 seal of the configuration, the rules, the allowlist and the change journal (§4.7, §11.1). | Hand-written replacements for some of them (more code to audit). |
| D18 | UI technology and RAM budget | `tray-icon` plus native Win32 windows for the tray, toasts, the vault unlock dialog and confirmations (needed for `WDA_EXCLUDEFROMCAPTURE` on a window Warden owns). The Phase 4 dashboard choice (native or WebView2) is made then. The 80 MB budget is the **steady state** of collector, broker and agent; the Argon2id unlock spike (64 MiB or more for about a second) and an open dashboard are reported separately. | Tauri from Phase 1 (WebView2 processes alone exceed the budget while open). |
| D19 | Test infrastructure | CI on `windows-latest` runs everything that does not need a client SKU. A VM matrix (Windows 10 22H2 Home and Pro, Windows 11 current Home and Pro, one ARM64 if available) and the owner's Windows 10 Enterprise PC in Windows Sandbox (D23) run the integration and manual tests at the end of each phase, recorded in `docs/test-matrix.md`. Fuzzing runs on Linux for platform-independent parsers. | Self-hosted client runner (needs owner infrastructure). |
| D20 | Selftest boundary | `warden selftest` is end to end where a benign trigger exists. R10, R18, R19 and R23 run as **pipeline replays** of recorded events because a real trigger would weaken Defender, load a driver, arm a live UAC bypass or need hardware. R24 is end to end only with `--include-devices`. The report marks each rule E2E or replay. | Skip those rules (loses pipeline coverage). |
| D21 | Several Windows users on one PC | One agent, vault and honeyfile set per user session; consent is per user; posture fixes that affect all users need elevation. The broker serves each session on its own pipe. | Single-user only (simpler, wrong for family PCs). |
| D22 | Platform profiles: Windows 10 and Windows 11 (owner requirement, 2026-12-14) | One build with two built-in profiles, selected at every start from the version that `RtlGetVersion` reports (it is not subject to the compatibility shims that affect `GetVersionEx`) and the product type. **Windows 10** covers client builds 19041 to 19045 (2004 to 22H2); builds before 22H2 run but PC-01 reports them as out of servicing. **Windows 11** covers client builds 22000 and later. The profile decides the telemetry mode (Windows 10: native only, W1; Windows 11: Sysmon after consent, otherwise native), which posture checks apply and whether they offer a Fix or a Guide (PC-02 only on Windows 10; PC-13, PC-15 and PC-38 only on Windows 11; PC-17 is a Fix on Windows 11 22H2 and later and a Guide elsewhere), and the support window (D2). `warden status` shows the active profile. Builds before 19041 (no `WDA_EXCLUDEFROMCAPTURE`) and server editions are refused with an explanation. There is no manual override: a profile that contradicts the running OS would offer Fixes that Windows ignores (W5) or a telemetry mode that cannot run (W1). | A user-selectable profile (can contradict the OS). Separate builds per OS (two artifacts to sign and ship for one behavioural switch). |
| D23 | Editions and managed PCs (owner decision, 2026-12-15) | Every client edition is supported: Home, Pro, Enterprise, Education and the other editions that report `VER_NT_WORKSTATION`. Warden decides from what it finds on the PC, never from the edition name. (1) Only the build selects the profile (D22). (2) A Fix is offered only for a setting that no policy controls. Before offering one, the check reads the Group Policy and MDM values for the setting (re-verify the locations per setting); when a policy controls it, the check shows the status and a Guide that names the policy, and Warden never writes over it. On a PC that no organization manages (not joined to a domain or Entra ID, not enrolled in MDM), a policy that weakens protection is reported as possible tampering (T22) with a Guide to remove it; R10 covers the Defender policies in real time from Phase 2. (3) PC-02 reads the ESU licence, consumer or commercial, whatever the edition. (4) Features that Windows offers only on some editions (Windows Sandbox, Credential Guard, the RDP host, object-access auditing on Home) are detected on the PC itself: the feature's presence, a state Windows reports, or a self-check such as the start-up canary read for 4663 (W4). Where Windows gives no direct answer, the check says so instead of guessing from the edition. (5) The owner's Windows 10 Enterprise PC joins the test matrix through Windows Sandbox (§14.2). | Home and Pro only, as first written (other editions ran untested, and a Fix could fight a company's policy and lose at every policy refresh). Rules keyed to edition names (a Pro PC can be company-managed, software sets policies on Home, organizations buy ESU for Pro). |

---

## 4. Architecture

### 4.1 Processes

| Process | Crate (binary) | Runs as | Privileges | Parses untrusted input | Responsibilities |
|---|---|---|---|---|---|
| Collector | `warden-svc` (`warden-collector.exe`) | `NT SERVICE\WardenCollector` (virtual account, member of Event Log Readers) | None beyond `SeChangeNotifyPrivilege` | **Yes**: event data, command lines, agent submissions | Event Log and ETW consumption, normalisation, enrichment, rule engine, correlation, event store, alerts |
| Broker | `warden-svc` (`warden-broker.exe`) | LocalSystem, restricted privilege set (D4) | `SeSecurity`, `SeBackup`, `SeRestore`, `SeDebug`, `SeChangeNotify` | Only Warden IPC frames (§10) | Every system change through the change journal (§11), SACLs, audit policy, ETW session ownership, Sysmon config, firewall, Defender settings, quarantine, process suspend, privileged posture reads |
| Agent | `warden-agent` (`warden-agent.exe`) | The interactive user, one per session | Standard user | Clipboard text, foreground window, HKCU values, new files in watched folders | Tray, toasts, vault session (D6), clipboard guard (M8), HKCU and folder watchers, M4 reminders |
| CLI | `warden-cli` (`warden.exe`) | The user; elevated only for E-class operations | Standard or elevated | User-chosen files and repositories | `scan`, `inspect`, `repo inspect`, `sandbox`, `vault`, `run`, `posture`, `undo`, `selftest`, `panic` |
| Parser sandbox | `warden-cli` (`warden.exe inspect --sandboxed`) | The user, **low integrity**, inside a job object (no child processes, 256 MiB memory cap, 30 s CPU cap) | None | **Yes**: LNK, ZIP, ISO, PE headers, Zone.Identifier of downloaded files | Short-lived parsing of attacker-controlled files for M12 and M16; returns a JSON verdict |
| Selftest helper | `warden-cli` (`warden-selftest-helper.exe`) | The user | Standard user | None | Benign triggers for `warden selftest` (§7.4) |

The collector is the only long-running process that parses attacker-influenced data, and it
holds no privilege worth stealing. The broker trusts nothing it receives: each request is
validated against the closed operation set and, for downgrades, against an elevated client
token. Files that an attacker controls completely (downloads, archives, repositories) are
parsed at low integrity in a job object.

### 4.2 Architecture diagram

```mermaid
flowchart LR
  subgraph USR["User session, medium integrity"]
    AG["warden-agent<br/>tray, toasts, clipboard guard,<br/>vault session, HKCU and folder watchers"]
    CLI["warden CLI<br/>scan, inspect, vault, posture, undo"]
    SBX["Parser sandbox<br/>low integrity, job object"]
    VF[("Vault file<br/>LOCALAPPDATA Warden<br/>owner-only ACL")]
  end
  subgraph SVC["Services, session 0"]
    COL["WardenCollector<br/>virtual account, no privileges<br/>rule engine, event store"]
    BRK["WardenBroker<br/>LocalSystem, restricted privileges<br/>change journal, response actions"]
  end
  subgraph WIN["Windows"]
    SYS["Sysmon<br/>Windows 11 only"]
    EVT["Event Log<br/>Security, System, Defender,<br/>TaskScheduler, WMI, CodeIntegrity"]
    ETW["ETW sessions<br/>owned by the broker"]
    CFG["Registry, SACLs, audit policy,<br/>Firewall, Defender WMI, Sysmon config"]
  end
  subgraph PD["ProgramData Warden, SYSTEM and Administrators"]
    JRN[("Change journal,<br/>quarantine, backups")]
    EST[("Redacted event store")]
    RUL[("Config, rules, allowlist<br/>HMAC protected")]
  end
  subgraph INET["Internet, opt-in only"]
    NET["update check, Pwned Passwords range API,<br/>hash-only reputation lookup (D15)"]
  end

  SYS --> EVT
  EVT -->|"EvtSubscribe"| COL
  ETW -->|"real-time consumer"| COL
  AG -->|"agent events pipe"| COL
  COL -->|"alerts"| AG
  COL -->|"internal pipe: verified config,<br/>response requests"| BRK
  AG -->|"control pipe, R and P ops"| BRK
  CLI -->|"control pipe, R, P and E ops"| BRK
  CLI -->|"vault pipe"| AG
  AG -.->|"spawns"| SBX
  CLI -.->|"spawns"| SBX
  AG --> VF
  BRK --> CFG
  BRK --> JRN
  BRK --> ETW
  COL --> EST
  BRK -->|"verifies HMAC"| RUL
  AG -.->|"opt-in, off by default"| NET
```

Trust boundaries from §1.3: TB3 runs inside the user session box (no real boundary between the
user's processes), TB4 is every arrow into the broker from the user session, TB5 is the arrow
from the collector to the broker, and TB1 and TB6 are the dotted network arrow. Only processes
in the user session reach the network, and only for the opt-in features of D15; the two
services never open a network connection. The collector receives config and rules from the
broker after HMAC verification (`GetVerifiedConfig`, §10.5) instead of trusting the files.

### 4.3 Crates and layering

| Crate | Depends on | Notes |
|---|---|---|
| `warden-core` | `serde`, `toml`, `regex`, `tracing`, `tracing-subscriber` (D17), `secrecy`, `zeroize`, `serde_json` (D17), `sha2` (D17), `hmac` (D17) | Event model, field taxonomy, rule parser and engine, correlation, scoring, redaction, change-journal model, config, IPC frame and TLV codec (§10), platform traits (`Registry`, `Wmi`, `EventSource`, `FileSystem`, `ServiceControl`, `Firewall`, `Defender`, `Clock`). No OS-specific dependency; builds and tests on any OS. |
| `warden-sys` | `windows`, `windows-service`, `wmi`, `winreg`, `warden-core` | The only crate with `unsafe`. Implements the platform traits, Authenticode (`WinVerifyTrust`), ACL and SACL handling, pipes, ETW, `EvtSubscribe`, clipboard, `SetWindowDisplayAffinity`, Windows Hello, locked memory regions, WER exclusions, process mitigations, job objects and low-integrity launch. |
| `warden-vault` | `warden-core`, `argon2`, `chacha20poly1305`, `secrecy`, `zeroize`, `hkdf` (D17) | Format (§9), keyslots, payload codec. Memory locking and Hello come in through traits that `warden-sys` implements. |
| `warden-scan` | `warden-core`, `ignore`, `rayon`, `regex`, `sha2` (D17), `zeroize`, `gix` (D17) | Detectors (§6 T13, T14, T20), file walker with the D1 boundary, LNK, ZIP and ISO parsers, repository inspector (M16). |
| `warden-posture` | `warden-core` | Posture checks (§12) and hardening plans, written against the platform traits and tested with mocks. |
| `warden-svc` | `warden-core`, `warden-sys`, `warden-posture`, `rusqlite` (bundled) | Two binaries: `warden-collector` and `warden-broker`. |
| `warden-agent` | `warden-core`, `warden-sys`, `warden-vault`, `tray-icon` | Tray, toasts, vault session, M8 clipboard guard, watchers. |
| `warden-cli` | `warden-core`, `warden-sys`, `warden-vault`, `warden-scan`, `warden-posture`, `clap` | `warden.exe`, the parser sandbox entry point and the selftest helper. |

Every crate except `warden-sys` carries `#![forbid(unsafe_code)]`. Windows-only code is gated
with `#[cfg(windows)]`; the platform-independent parts (rule engine, redaction, detectors,
parsers, vault format) run their tests on any OS and are fuzzed on Linux (D19).

### 4.4 Telemetry modes

Warden selects a mode at install time and re-checks it at every service start.

- **Mode S (Sysmon):** Windows 11 with in-box Sysmon or the current standalone release (D5).
- **Mode N (native):** Windows 10, or Windows 11 when the user declines Sysmon.

| Signal | Mode S source | Mode N source |
|---|---|---|
| Process creation | Sysmon 1 | Security 4688 with command line (SC-T03), ETW `Microsoft-Windows-Kernel-Process` |
| Network connection | Sysmon 3 | ETW `Microsoft-Windows-Kernel-Network` |
| DNS query | Sysmon 22 | ETW `Microsoft-Windows-DNS-Client` |
| Driver load | Sysmon 6, CodeIntegrity Operational | System 7045 (kernel driver service), CodeIntegrity Operational |
| Image load | Sysmon 7, filtered to unsigned images in user-writable paths | ETW Kernel-Process image load plus Warden's cached signature check |
| Remote thread, process access | Sysmon 8 and 10, filtered to protected targets | Not available; LSASS handle auditing only (re-verify) |
| File creation | Sysmon 11 and 29, filtered | ETW `Microsoft-Windows-Kernel-File` create, filtered; agent `ReadDirectoryChangesW` on Downloads, Desktop and Startup |
| File read on sensitive paths | SACL 4663 or ETW Kernel-File (D3) | Same |
| Registry changes | Sysmon 12, 13, 14, filtered to persistence, policy, proxy and Defender keys | ETW `Microsoft-Windows-Kernel-Registry` filtered; agent `RegNotifyChangeKeyValue` for HKCU |
| Mark of the Web | Sysmon 15 (`Zone.Identifier` stream) | Agent reads the `Zone.Identifier` stream of new files in watched folders |
| WMI subscriptions | Sysmon 19, 20, 21 and WMI-Activity 5861 | WMI-Activity 5861 |
| Timestomping, raw disk reads | Sysmon 2 and 9, filtered | Not available |
| Process tampering | Sysmon 25 | Not available |
| Sysmon health | Sysmon 4 and 16, service state | Not applicable |

Sources common to both modes: Security 4624 (logon type 10), 4697, 4698, 4720, 4732, 1102;
System 7045 and 104; Defender Operational 1116, 1117, 5001, 5007, 5010, 5012, 5013; Task
Scheduler 106; WMI-Activity 5861; PowerShell 4104 (consent, D9); CodeIntegrity; Windows Firewall
rule changes; Kernel-PnP device arrival; TerminalServices session events. Event IDs for the
firewall, Kernel-PnP and TerminalServices channels are confirmed per Windows version in Phase 2
(re-verify).

**Sysmon configuration.** The config is generated from the rules: each rule declares the Sysmon
events and filters it needs (§8.7) and the generator emits their union, so every enabled event
traces back to a rule. Event 4 and 16 are always on. Events 23 (FileDelete archived) and 24
(ClipboardChange) MUST NOT appear in any generated config; a unit test and the R27 health check
enforce this. Event 26 (FileDeleteDetected) is used where a rule needs deletes.

**Volume budget.** Phase 2 acceptance includes measured volumes on the reference VMs: at most
1,000 Sysmon events per hour when idle and 10,000 per hour under the scripted desktop workload
(§13).

### 4.5 Event pipeline

1. **Collect:** `EvtSubscribe` pull subscriptions per channel with bookmarks persisted every
   30 s, ETW real-time sessions created by the broker with consume rights granted to the
   collector's service SID, and agent submissions over the agent-events pipe.
2. **Normalise:** values are read with `EvtRender` value contexts (XPath per field), not by
   parsing event XML, and mapped onto the field taxonomy (§8.3).
3. **Enrich:** signature cache keyed by file ID, size and last-write time; first-seen database of
   image hashes; path classes (user-writable, sensitive class, honeyfile); process tree with a
   `ProcessTreeId`; Mark-of-the-Web origin.
4. **Redact:** D14 redaction before anything is stored or shown.
5. **Evaluate:** single-event rules, then correlation state machines (§8.6).
6. **Score, deduplicate, rate-limit** (§8.8), store the alert, notify the agent.
7. **Respond:** only after user confirmation, or automatically for a Critical rule the user
   opted into, through the internal pipe to the broker (§10.6).

**Redaction (D14).** `TextRedactor` in `warden-core` applies five rules, in this order, to every
command line, URL, registry value, file name and journal target before it is stored, logged or
shown:

1. **Profile paths.** A profile directory becomes `%USERPROFILE%`. Profiles listed under
   `ProfileList` are matched exactly, spaces included; any other name directly under the
   profiles root is replaced up to the end of its path segment. `Public`, `Default`,
   `Default User` and `All Users` stay. Matching ignores case and accepts `/`, doubled
   separators, administrative shares (`\\host\C$\Users\...`) and NT device paths given as extra
   roots.
2. **URLs.** Everything from `://` to the end of the URL is a URL, whatever comes before it.
   User information becomes `****@`, the query string and the fragment become `?****` or
   `#****`, path segments go through rules 3 and 4, and the host stays. A URL nested in the path
   of another has its user information masked as well.
3. **Secret-bearing names.** The value after a secret-bearing name becomes `****` whatever its
   shape. These are the names that end in `password`, `passwd`, `pwd`, `pw`, `pass`, `phrase`,
   `pin`, `token`, `secret`, `key`, `credential`, `credentials`, `auth`, `authorization`,
   `bearer`, `cookie`, `mnemonic`, `seed`, `sig`, `signature`, `sessid` or `sessionid`
   (`AccountKey`, `GITHUB_TOKEN`, `DB_PASS`, the `-storepass` of Java's `keytool`, npm's
   `_auth`, `PHPSESSID`, Django's `sessionid`), and `rp`, the run-as password of `schtasks`,
   which counts only on its own because as an ending it would match ordinary words (`corp`). The
   forms are `name=value`, `name: value`, JSON and YAML keys, `--name value`, `/name:value` and
   `CONFIG_NAME value`. An `Authorization` value keeps its scheme word (`Bearer ****`) and the
   rest of the line is masked, as is a cookie list; after any other name, a scheme word is
   masked together with the credential after it (`X-Auth: **** ****`). `-u`, `--user` and
   `--proxy-user` keep the user and mask the part after the colon.
4. **Token-shaped runs** are cut to their first 4 and last 2 characters. A run is token-shaped
   when it starts with a documented provider prefix (`ghp_`, `github_pat_`, `AKIA`, `xoxb-`,
   `sk-`, `glpat-`, `eyJ` and others) followed by at least 8 characters, or by its mix: at least
   20 characters in both cases whose character class changes often, or at least 32 letters and
   digits of one case that alternate often. UUIDs, SIDs and Microsoft publisher IDs never count.
5. **Unsafe characters.** Control characters other than tab and line feed, and bidirectional
   formatting characters, are written as `<U+XXXX>`; CRLF becomes LF.

Redacting a redacted text changes nothing, and the work is linear in the length of the input,
without recursion that grows with it. UT-CORE-redact holds the true-positive and false-positive
corpora and checks the linear time on crafted text three times the longest Windows command
line; PT-CORE-redact checks on generated text that the output is safe to echo, that redaction
is idempotent, and that profile names, named secrets, URL passwords and prefixed tokens never
survive.

Rule 4 alone, on random strings with no name and no prefix (10,000 seeded samples per length):

| Alphabet | Lengths | Recognised |
|---|---|---|
| Base62 | 20 / 40 | 98.0 % / 99.9 % |
| Base64 | 20 / 40 | 97.5 % / 99.9 % |
| Hex, lower case | 32 / 64 | 100 % / 100 % |
| Base36, lower case | 32 / 64 | 97.2 % / 99.8 % |
| Base32, upper case | 32 / 64 | 80.1 % / 92.4 % |
| Hex at 31, Base62 at 19 | Below the minimum | 0 % |

What the rules miss, and therefore store as typed (G20):

- Passwords given by position, with no name: `net use Z: \\host\share hunter2`,
  `ConvertTo-SecureString 'hunter2' -AsPlainText`.
- Single-letter switches other than `-u`, and values glued to a switch: `mysql -p hunter2`,
  `-phunter2`, `curl -ualice:hunter2`.
- Seed phrases written as plain words without a name, tokens below the minimum lengths (random
  ones under 20 characters, single-case ones under 32, such as short base32 TOTP seeds), and
  secrets shaped like UUIDs.
- XML elements (`<password>hunter2</password>`).
- On one line, a secret-bearing name whose value is missing takes the next word as its value:
  in `"secret": --password hunter2`, `--password` is masked and `hunter2` is not.
- Profile paths without a drive or root (`..\alice\x`); an unknown profile whose name contains
  a space keeps the words after the first one.

What the rules hide that is not secret: long mixed-case identifiers with digits
(`Win32_QuickFixEngineering`, `MediaCreationTool22H2`, `Win11_24H2_English_x64`), Git commit
hashes, the `PublicKeyToken` of .NET assembly names, Windows session numbers after a `SessionId`
name (`wmic process where SessionId=1`), the pass number of two-pass encoders
(`ffmpeg -pass 1`), values after ordinary words that end in a short secret-bearing name
(`bypass=1`, `spin=3`), and the payload of `-EncodedCommand`. Rules see redacted text (step 4
comes before step 5), so a selection can match the `-EncodedCommand` switch but not the decoded
script; rule fixtures (FX-Rnn) go through the same redaction, so a selection that redaction
breaks fails its own true-positive fixture.

**Log output.** Every Warden process writes its diagnostics through `RedactingLayer` in
`warden-core`, a `tracing` layer that turns each event into one line:

```text
<time> <level> <target>:[ <span>[{<fields>}]:]...[ <message>][ <name>=<value>]...
```

`<time>` is UTC with whole seconds (`2026-12-15T09:41:07Z`, or `0000-00-00T00:00:00Z` when the
clock reads a time before 1970), `<level>` is right-aligned to five characters, spans run from
the outermost to the innermost, and values are written without quotes. The message and every
value of an event or a span go through the five rules one by one before any byte reaches the
sink, so a secret in one value cannot hide the next field. A field whose name rule 3 treats as
secret-bearing is written as `name=****`, and its value is never formatted. Line feeds left by
rule 5 and the Unicode line and paragraph separators are written as `<U+XXXX>`, so each event is
exactly one line. Text before redaction sits in buffers that are wiped when they grow and when
they are dropped. Each line goes to the sink in one `write_all` call and is flushed, so a
process that aborts keeps what it logged before; a line the sink refuses is dropped, and an
event raised on a thread that is already writing one is dropped instead of deadlocking.
UT-CORE-log covers the format, the redaction of messages, event fields and span fields, the
unformatted secret-bearing fields, the level filter, failing and panicking sinks and the
global-subscriber case; PT-CORE-log checks on generated text that every event gives one redacted
line that is safe to echo.

### 4.6 Storage

| Location | ACL | Contents |
|---|---|---|
| `%ProgramFiles%\Warden` | Inherited Program Files ACL: only SYSTEM, Administrators and TrustedInstaller can write; Users read and execute | Binaries only. Warden refuses to run from any other directory (§4.7). |
| `%ProgramData%\Warden\config` | SYSTEM and Administrators full; collector read | `warden.toml`, `allowlist.toml`, per-user security settings, each with an HMAC (§4.7) |
| `%ProgramData%\Warden\rules` | SYSTEM and Administrators full; collector read | Rule pack (signed in Phase 4) with an HMAC |
| `%ProgramData%\Warden\journal` | SYSTEM and Administrators | Change journal (SQLite), backups taken before each change |
| `%ProgramData%\Warden\quarantine` | SYSTEM only | Quarantined files with origin, hash and original ACL |
| `%ProgramData%\Warden\events` | SYSTEM and Administrators full; collector modify | Redacted event and alert store (SQLite, D14 retention) |
| `%ProgramData%\Warden\state` | SYSTEM and Administrators full; collector modify | First-seen hashes, M9 and M10 baselines, honeyfile registry, vault generation counters |
| `%ProgramData%\Warden\keys` | SYSTEM only | HMAC key for config, rules and allowlist |
| `%LOCALAPPDATA%\Warden` | The user only, inheritance disabled | `vault\vault.wdv` and its backup, scan checkpoints (paths and offsets, never content), UI preferences, redacted logs |

Security-relevant per-user settings (clipboard guard on or off, honeyfiles, auto-response) live
in the broker's per-user config, not in `%LOCALAPPDATA%`, so same-user malware cannot switch
them off by editing a file. Turning a protection off is an E-class operation (§10.5).

### 4.7 Self-protection (T23)

| Requirement (CLAUDE.md §7) | Design |
|---|---|
| Service account and privileges | D4. Required-privilege lists set at install and verified at every start; the broker refuses to run if its token holds any privilege outside its list. |
| Service DACL | Both services: SYSTEM and Administrators full control; Interactive Users query status and configuration only. Non-admins cannot stop, pause or reconfigure them. |
| DLL search order | Every Warden process calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` before anything else and refuses to run unless its image path is under `%ProgramFiles%\Warden` (development builds excepted by a build flag that release builds cannot set). |
| Process mitigations | Services: image-load policy (no remote images, no low-label images, prefer System32), extension-point disable, Microsoft-signed-only image loading, dynamic-code prohibition and strict handle checks. Agent: the same set except extension-point disable; the Microsoft-signed-only policy also keeps third-party input methods out of Warden's own windows (§15). Each policy is verified by an IT test reading it back with `GetProcessMitigationPolicy`. |
| IPC | §10: pipe DACLs, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, client image and signer checks, versioned length-limited frames, closed operation set, handle-based path handling, fuzzing. |
| Config, rules, allowlist integrity | HMAC-SHA256 with a key only SYSTEM can read. The broker verifies on load and every 10 minutes; a mismatch raises R27 and keeps the last verified copy in memory. This stops edits by anyone who cannot become SYSTEM and makes edits by those who can visible. |
| Heartbeat | Agent to broker every 30 s; collector to broker every 30 s. Missing for 90 s raises R27. If the agent is gone, the broker reports it in the user's session with `WTSSendMessage` (re-verify for session 0 services); the user restarts it from the Start menu and the logon task's restart-on-failure setting covers crashes. |
| Crash dumps | `WerAddExcludedApplication` for every Warden binary, `WerRegisterExcludedMemoryBlock` for vault buffers, Rust `panic = "abort"` with a panic hook that reports only where the panic happened, as an `ERROR` log event and on standard error, never its payload (UT-CORE-panic), and a posture check (PC-55) for `LocalDumps` entries that target Warden, browsers, messengers or wallets. |
| Pipe squatting | The broker creates its pipes with `FILE_FLAG_FIRST_PIPE_INSTANCE`; if the name already exists, startup fails closed and raises R27. Clients verify the server process with `GetNamedPipeServerProcessId` before sending anything. |
| Updates | Phase 4: Authenticode plus a minisign-signed manifest, user-approved install, no automatic execution of downloaded code. |

**Sealed files, format 1.** `warden.toml`, `allowlist.toml` and each user's security settings
(§4.6) are UTF-8 text: a seal line, a line feed, then the body (`warden_core::sealed`).

```text
#warden-seal v1 <generation> <tag>
<body>
```

The tag is 64 lower-case hexadecimal digits: HMAC-SHA256 with the config key over
`warden.sealed.file.v1`, a NUL byte, the file's label (`config`, `allowlist`, or `user:` and the
user's SID), a NUL byte, the generation as 8 bytes big-endian, and the body. The label ties each
file to its purpose and its user, so no sealed file can stand in for another, and the domain
prefix differs from the journal's (§11.1), so a tag of one kind never passes for the other. The
seal line starts with `#` so that the file still reads as TOML, and it has one valid spelling:
single spaces, decimal numbers without leading zeros, lower-case hexadecimal, no carriage
return. A hand edit, a conversion to CRLF line ends or an added byte order mark therefore fails
like any other change: R27 fires and the last verified copy stays in force. Settings and
allowlist entries change only through the operations of §10.5, after which the broker seals and
writes the new file. A reader checks the length (at most 1 MiB), then the seal line, then the
tag, in constant time, and reads nothing of the body before the tag verifies. The broker raises
the generation by one at every write and refuses a file older than the copy it holds, so a file
put back while it runs raises R27 too; one put back while it is stopped is not detected (G21).
UT-CORE-sealed checks the format against tags computed outside Warden, the binding to the key,
the purpose, the user and the generation, the one spelling of the seal line, the length limit,
the order of the checks and every changed, missing or added byte; PT-CORE-sealed checks round
trips, the binding to the purpose and changed bytes on generated files.

---

## 5. Threat coverage matrix

Letters: **P** prevent, **D** detect, **R** respond, **E** educate. M5 (pipeline and rule engine)
and M7 (rule pack) underlie every rule in the "Rules" column. Phases: M1 to M4 ship in Phase 1,
M5 to M13 in Phase 2, M14 to M16 in Phase 3 (§13). Residual risk is the rating after all
controls, explained in each section of §6. Self-protection (§4.7) adds to T23.

| Threat | M1 | M2 | M3 | M4 | M6 | M8 | M9 | M10 | M11 | M12 | M13 | M14 | M15 | M16 | Rules | Residual |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T01 Trojanized software |  |  | P E |  |  |  | D |  |  | P E |  | R | R | P | R08 R09 R22 R26 | Medium |
| T02 Paste-and-run social engineering |  |  | P |  |  | P D E |  |  |  |  |  | R | R |  | R05 R06 | Medium |
| T03 Malicious files |  |  | P E |  |  |  |  |  |  | P E |  | R |  |  | R08 R22 R28 | Medium |
| T04 Fake updates, drive-by downloads and exploits |  |  | P E |  |  |  |  |  |  | P E |  | R | R |  | R08 R22 R28 | Medium (High on an unpatched Windows 10) |
| T05 Developer and AI supply chain | P | P | P | E | D |  |  | D |  | P |  | R | R | P E | R02 R03 R04 R08 R11 R13 R14 R26 | High |
| T06 Messaging lures |  |  | P | P E |  |  |  |  |  | P |  | R | R |  | R08 R22 R28 | Medium |
| T07 Remote-access abuse |  |  | P E | E |  |  |  |  |  |  | D | R | R |  | R25 | Medium |
| T08 Malicious or hijacked browser extensions |  |  | P | E |  |  | P D |  |  |  |  | R |  |  | R12 | High |
| T09 Physical attacks | P |  | P E |  |  |  |  |  |  |  | D | R | R E |  | R22 R23 | Medium |
| T10 Browser data theft |  |  | P | P E | D |  |  |  |  |  |  | R | R E |  | R01 R02 R04 R13 R14 R16 | High |
| T11 Session token replay | P |  |  | P R E | D |  |  |  |  |  |  |  | R E |  | R02 R03 R04 R14 | High |
| T12 Desktop-app session theft |  |  |  | P E | D |  | D |  |  |  |  | R | R |  | R01 R03 R04 R14 R16 R21 | High |
| T13 Developer and cloud credentials in files | P | P E |  |  | D |  |  |  |  |  |  | R | R |  | R03 R04 R13 R14 | Medium |
| T14 Crypto wallet theft | P | P |  | P E | D | D | D |  |  |  |  | R | R E |  | R03 R04 R07 R13 R14 R16 R21 | Medium |
| T15 App tampering |  |  |  |  |  |  | D |  |  | P E |  | R | R |  | R09 R12 R21 R26 | Medium |
| T16 Clipboard attacks | P |  | P |  |  | P D E |  |  |  |  |  | R |  |  | R07 | Medium |
| T17 Spying | P |  | P E |  |  |  |  |  |  |  | D | R |  |  | R08 R11 R24 R26 | High |
| T18 Windows credential stores |  |  | P E |  | D |  |  |  |  |  |  | R | R |  | R03 R16 R17 | Medium |
| T19 Password-manager targeting |  | P |  | P E | D |  | D |  |  |  |  | R | R |  | R03 R04 R14 R16 R21 | Medium |
| T20 Plaintext leftovers | R | P R E | P |  |  |  |  |  |  |  |  |  |  |  | none | Medium |
| T21 Autostart persistence |  |  | P |  |  |  | D | D R E |  |  |  | R |  |  | R11 R12 R19 R26 | Medium |
| T22 Security tampering |  |  | P E |  |  |  |  | D |  |  |  | R |  |  | R08 R09 R10 R16 R18 R19 R20 R26 R27 | Medium (High against ADV7) |
| T23 Attacks on Warden | P |  | P |  | D |  |  |  |  | E |  | R |  |  | R03 R27 | Medium |
| T24 Exfiltration and command and control |  |  |  |  |  |  |  |  | D E |  |  | P R | R E |  | R13 R14 | High |
| T25 Network interception |  |  | P E |  |  |  |  |  | D |  |  | R |  |  | R15 R28 | Low |
| T26 Account-level attacks | P |  |  | P R E |  |  |  |  |  |  |  |  | R |  | R28 | High |
| T27 Public leakage | P | P D R E |  | P D E |  |  |  |  |  |  |  |  | R |  | none | Medium |
| T28 Crypto-specific attacks | P |  |  | P E |  | P D E |  |  |  |  |  |  | R |  | R07 R28 | High |
| T29 Ransomware, wipers and missing backups |  |  | P E |  |  |  |  |  |  |  |  | R | R |  | R08 R11 R14 | Medium (High without an offline backup) |
| T30 Unpatched or unsupported software |  |  | P E |  |  |  | D |  |  |  |  | R |  |  | R18 | Medium |
| T31 Social engineering and deepfakes |  |  |  | E |  |  |  |  |  |  |  |  | E |  | none | High |

---

## 6. Threat analysis

Each threat lists the attacker goal, the ATT&CK v20.1 techniques, the controls with the module,
rule and tests that implement them (test IDs are defined in §14), and the residual risk.

### T01. Trojanized software

**Goal.** Get the user to run a stealer or loader disguised as a crack, keygen, cheat, mod or
fake installer (VPN, utility, "AI" app) found through SEO poisoning, malvertising or links on
GitHub, SourceForge, YouTube and TikTok; or ride a DLL sideload or a compromised update.

**ATT&CK.** `T1204.002` User Execution: Malicious File; `T1204.001` User Execution: Malicious Link; `T1608.006` Stage Capabilities: SEO Poisoning; `T1583.008` Acquire Infrastructure: Malvertising; `T1195.002` Supply Chain Compromise: Compromise Software Supply Chain; `T1574.001` Hijack Execution Flow: DLL; `T1036.005` Masquerading: Match Legitimate Resource Name or Location; `T1105` Ingress Tool Transfer.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | SmartScreen for apps and files on; Smart App Control status; ASR "block executables unless they meet prevalence, age or trusted-list criteria" in audit, then block | M3 PC-14, PC-13, PC-12 | UT-PC14, UT-PC13, UT-PC12, DT-asr |
| Prevent | Standard daily account, so installers need elevation | M3 PC-27 | UT-PC27 |
| Prevent | `warden inspect` before running a download: signature and publisher, origin from `Zone.Identifier` (`HostUrl`, `ReferrerUrl`), real file type, first-seen hash | M12 | UT-INS-pe, UT-INS-motw, FZ-pe, IT-INS-signature |
| Prevent | Run unknown programs in Windows Sandbox instead of on the host | M16 `warden sandbox` | UT-SBX-wsb, MT-sandbox |
| Detect | First-seen unsigned executable started from Downloads, Temp, AppData, archive extraction folders, `C:\Users\Public` or WebDAV/UNC paths | R08 | FX-R08, ST-R08 |
| Detect | Masquerading names (`OriginalFileName` mismatch, system binary names outside System32) | R09 | FX-R09, ST-R09 |
| Detect | DLL sideloading: unsigned DLL loaded by a process running from a user-writable folder | R26 | FX-R26, ST-R26 |
| Detect | Scripts and shortcut targets run from Downloads or mounted images | R22 | FX-R22, ST-R22 |
| Detect | Compromised update: a baselined app's publisher or signing chain changes after an update | M9 | UT-INT-signer, IT-INT-baseline |
| Respond | Suspend the process tree, quarantine the file, block its network, run a Defender scan; open M15 if a sensitive-path read followed | M14, M15 | IT-RSP-suspend, IT-RSP-quarantine, IT-RSP-fwblock |
| Educate | Alert and `inspect` texts explain that cracks, keygens and "free" installers from ads and video links are the main stealer delivery route, and point to the official download source | M12, M3 | Alert text review (§14.6) |

**Residual risk: Medium.** Signed malware (abused or stolen certificates) passes signature
checks; SmartScreen reputation can be gamed; a user can click through every warning. R08 fires
when the program starts, but a stealer needs only seconds, so Respond and M15 carry the rest.

### T02. Paste-and-run social engineering

**Goal.** Make the user paste and run an attacker command (ClickFix, fake CAPTCHA, FileFix,
"fix this error", "activate Windows") in Win+R, a terminal or the Explorer address bar.

**ATT&CK.** `T1204.004` User Execution: Malicious Copy and Paste; `T1059.001` Command and Scripting Interpreter: PowerShell; `T1059.003` Command and Scripting Interpreter: Windows Command Shell; `T1218.005` System Binary Proxy Execution: Mshta; `T1218.007` System Binary Proxy Execution: Msiexec; `T1218.011` System Binary Proxy Execution: Rundll32; `T1105` Ingress Tool Transfer; `T1027.010` Obfuscated Files or Information: Command Obfuscation; `T1684.001` Social Engineering: Impersonation.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Clipboard guard: command-like text (shell invocations, `mshta`, `curl` or `iwr` piped to an interpreter, encoded PowerShell, `conhost --headless`, `finger`, URLs inside commands) copied while a browser or messenger is in front triggers an immediate warning before the paste | M8 | UT-CLIP-cmdlike (TP and FP corpora), IT-CLIP-listener |
| Prevent | Strict profile: Run dialog disabled for the user; `.js`, `.vbs`, `.wsf`, `.hta` open in Notepad; ASR rules against obfuscated scripts and scripts launching downloads (audit first) | M3 PC-54, PC-35, PC-12 | UT-PC54, UT-PC35, UT-PC12 |
| Detect | `explorer.exe` (Run dialog, address bar) spawning shells or LOLBins with download cradles, encoded commands or URLs; suspicious `RunMRU` and `TypedPaths` entries read by the agent in memory | R05 | FX-R05, ST-R05 |
| Detect | Command-like text placed on the clipboard while a browser is in front | R06 | FX-R06, ST-R06 |
| Respond | Suspend or kill the spawned chain, block its network, open M15 when the payload reached sensitive paths | M14, M15 | IT-RSP-suspend, IT-RSP-fwblock |
| Educate | The warning names the trick: "No legitimate website asks you to press Win+R or paste commands" | M8 | Alert text review |

**Residual risk: Medium.** A user who pastes into an already open terminal produces no
`explorer.exe` parent, so R05 misses it; R06 still warns at copy time and the payload's next
steps meet R08, R13 and R14. Copy sources other than browsers and messengers (PDF readers,
e-mail clients) are covered only by R05.

### T03. Malicious files

**Goal.** Deliver code in a file the user opens: LNK, ISO/IMG/VHD(X), HTML smuggling,
password-protected archives, MSI, HTA, JS/VBS/WSF, CHM, SVG, OneNote, macro documents,
WebDAV and `search-ms` delivery, double extensions, right-to-left override names, and
Mark-of-the-Web bypasses.

**ATT&CK.** `T1566.001` Phishing: Spearphishing Attachment; `T1566.002` Phishing: Spearphishing Link; `T1204.002` User Execution: Malicious File; `T1027.006` Obfuscated Files or Information: HTML Smuggling; `T1027.012` Obfuscated Files or Information: LNK Icon Smuggling; `T1027.013` Obfuscated Files or Information: Encrypted/Encoded File; `T1027.017` Obfuscated Files or Information: SVG Smuggling; `T1553.005` Subvert Trust Controls: Mark-of-the-Web Bypass; `T1036.007` Masquerading: Double File Extension; `T1036.002` Masquerading: Right-to-Left Override; `T1218.001` System Binary Proxy Execution: Compiled HTML File; `T1218.005` System Binary Proxy Execution: Mshta; `T1218.007` System Binary Proxy Execution: Msiexec; `T1059.005` Command and Scripting Interpreter: Visual Basic; `T1059.007` Command and Scripting Interpreter: JavaScript; `T1187` Forced Authentication.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | File extensions shown; AutoPlay off; Windows Script Host off or script types opened in Notepad; Office macros from the internet blocked; ASR rules for Office child processes, executable content from e-mail, obfuscated scripts | M3 PC-36, PC-37, PC-35, PC-51, PC-12 | UT-PC36, UT-PC37, UT-PC35, UT-PC51, UT-PC12 |
| Prevent | Inspector on every new file in Downloads, Desktop and messenger download folders, run in the parser sandbox: real type versus extension, double extensions, RTLO characters, LNK target and arguments, archive and ISO listings, encrypted archives, HTML files carrying large encoded blobs, missing Mark of the Web on files extracted from an internet archive | M12 | UT-INS-lnk, UT-INS-zip, UT-INS-iso, UT-INS-rtlo, UT-INS-doubleext, UT-INS-html, FZ-lnk, FZ-zip, FZ-iso |
| Detect | Unsigned first-seen executables from archive extraction folders, WebDAV or UNC paths | R08 | FX-R08, ST-R08 |
| Detect | Scripts, LNK targets and ISO content executed from Downloads or mounted images; Office, PDF readers or browsers spawning interpreters | R22 | FX-R22, ST-R22 |
| Detect | Download origin on a lookalike of a protected domain | R28 | FX-R28, ST-R28 |
| Respond | Quarantine the file (restorable), suspend the chain, on-demand Defender scan | M14 | IT-RSP-quarantine, IT-RSP-scan |
| Educate | `warden inspect` explains each finding in plain language ("this shortcut runs PowerShell with a hidden window") | M12, M3 | Alert text review |

**Residual risk: Medium.** New container formats and MOTW-bypass bugs appear faster than
heuristics; archive formats other than ZIP and ISO 9660 (RAR, 7z, UDF-only images) are
identified but not listed (§15).

### T04. Fake updates, drive-by downloads and exploits

**Goal.** Run code through a fake browser or driver update page, a drive-by download, or an
exploit against an unpatched Windows, browser or application, including Windows 10 without
ESU.

**ATT&CK.** `T1189` Drive-by Compromise; `T1203` Exploitation for Client Execution; `T1608.004` Stage Capabilities: Drive-by Target; `T1204.002` User Execution: Malicious File; `T1036.005` Masquerading: Match Legitimate Resource Name or Location; `T1068` Exploitation for Privilege Escalation.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | OS servicing, ESU status, pending updates, browser versions, safe-browsing level, SmartScreen, Network Protection, Memory Integrity, vulnerable driver blocklist | M3 PC-01, PC-02, PC-03, PC-40, PC-41, PC-14, PC-09, PC-16, PC-19 | UT-PC01 to UT-PC03, UT-PC40, UT-PC41, UT-PC14, UT-PC09, UT-PC16, UT-PC19, DT-servicing |
| Prevent | Inspector flags "update" files (`*update*.exe`, `*.js`, `*.msix`) whose origin is not the vendor's domain | M12 | UT-INS-fakeupdate |
| Detect | Browsers spawning interpreters (the usual fake-update JavaScript chain); unsigned first-seen executables | R22, R08 | FX-R22, ST-R22, FX-R08, ST-R08 |
| Detect | Lookalike domains in the download origin or DNS | R28 | FX-R28, ST-R28 |
| Respond | Suspend, quarantine, scan; M15 if the exploit chain reached sensitive paths | M14, M15 | IT-RSP-suspend, IT-RSP-quarantine |
| Educate | "Browsers update themselves; a page that tells you to download an update is fake"; the Windows 10 end-of-support explanation | M3, M12 | Alert text review |

**Residual risk: Medium (High on an unpatched Windows 10).** A browser zero-day with a sandbox
escape is visible only through what it does afterwards.

### T05. Developer and AI supply chain

**Goal.** Run code on a developer machine through malicious, typosquatted or slopsquatted npm
and PyPI packages, IDE extensions, booby-trapped repositories and fake interview tests
(`tasks.json` with `runOn: folderOpen`, lifecycle scripts, obfuscated config code, git hooks,
`.pth` files), prompt injection against AI coding tools, and malicious MCP servers.

**ATT&CK.** `T1195.001` Supply Chain Compromise: Compromise Software Dependencies and Development Tools; `T1195.002` Supply Chain Compromise: Compromise Software Supply Chain; `T1204.005` User Execution: Malicious Library; `T1176.002` Software Extensions: IDE Extensions; `T1546.018` Event Triggered Execution: Python Startup Hooks; `T1059.006` Command and Scripting Interpreter: Python; `T1059.007` Command and Scripting Interpreter: JavaScript; `T1127` Trusted Developer Utilities Proxy Execution; `T1027` Obfuscated Files or Information; `T1698` Indirect Prompt Injection; `T1700` AI-Enabled Exfiltration.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | `warden repo inspect <path>`, static only, never executing anything: `.vscode/tasks.json` with `runOn: folderOpen`, risky `.vscode/settings.json`, npm lifecycle scripts, `binding.gyp`, Python build hooks, `.pth`, `conftest.py`, git hooks, Makefiles, very long one-line or obfuscated code in config files, base64 blobs, `eval`/`exec`/`child_process` on fetched data, references to wallet, browser and messenger paths, invisible Unicode (tag characters, zero-width) in agent instruction files such as `AGENTS.md`, `CLAUDE.md`, `.cursorrules` and `SKILL.md`, and MCP server definitions | M16 | UT-REPO-tasks, UT-REPO-npm, UT-REPO-pth, UT-REPO-hooks, UT-REPO-gyp, UT-REPO-conftest, UT-REPO-oneliner, UT-REPO-b64, UT-REPO-eval, UT-REPO-paths, UT-REPO-unicode, UT-REPO-mcp, FZ-repo |
| Prevent | `warden sandbox` for running untrusted code: read-only mapped folder, networking off, clipboard redirection off, vGPU, audio and video input off | M16 | UT-SBX-wsb, MT-sandbox |
| Prevent | Inspector on downloaded tools and package archives | M12 | UT-INS-zip, FZ-zip |
| Prevent | Developer tool safety: VS Code Workspace Trust on, `ignore-scripts` guidance for npm, inventory of configured MCP servers with unpinned packages flagged | M3 PC-58 | UT-PC58 |
| Prevent | Move tokens out of `.env`, `.npmrc`, `.pypirc` and IDE configs into the vault, then inject them per process with `warden run` | M2, M1 | UT-DET-tokens, IT-VLT-run |
| Detect | Package scripts or dev tools reading browser, wallet or messenger stores, or honeyfiles | R02, R03, R04, M6 | FX-R02 to FX-R04, ST-R02 to ST-R04 |
| Detect | New persistence and new IDE or MCP auto-run entries (`tasks.json`, MCP server configs, IDE extension folders) | R11, M10 | FX-R11, ST-R11, UT-PER-ide |
| Detect | Unsigned binaries dropped and run, unsigned DLLs loaded from the project tree; exfiltration to webhooks and bot APIs; read-then-archive or read-then-connect chains | R08, R26, R13, R14 | FX-R08, FX-R26, FX-R13, FX-R14, ST-R08, ST-R26, ST-R13, ST-R14 |
| Respond | Suspend or kill, block network; rotate every vault secret marked "present on this PC" | M14, M15 | IT-RSP-suspend, UT-PANIC-rotate |
| Educate | The fake-recruiter take-home test pattern; never open an unknown repository in an IDE with trust enabled | M16, M4 | Alert text review |

**Residual risk: High.** Developer tools run arbitrary code by design, and a package that only
reads environment variables in its own process and exfiltrates through an endpoint the
developer uses (GitHub, npm) leaves almost nothing to detect. Prompt injection cannot be
detected in general; M16 only flags hidden instructions it can see.

### T06. Messaging lures

**Goal.** Deliver malware or steal credentials through Discord, Telegram, Steam or Slack
contacts: "try my game", fake recruiters, fake support or admins, malicious file shares.

**ATT&CK.** `T1566.003` Phishing: Spearphishing via Service; `T1204.001` User Execution: Malicious Link; `T1204.002` User Execution: Malicious File; `T1684.001` Social Engineering: Impersonation.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Inspector also watches messenger download folders (`Downloads\Telegram Desktop` and the configured Discord and Slack download paths) | M12 | UT-INS-watchlist |
| Prevent | Messenger privacy checklists: Discord DMs from server members off, Telegram privacy for calls and groups, Steam Guard | M4 | DT-urls, UT-ACC-checklist |
| Prevent | SmartScreen for apps and files | M3 PC-14 | UT-PC14 |
| Detect | First-seen unsigned executables from download folders; scripts from Downloads; lookalike domains | R08, R22, R28 | FX-R08, FX-R22, FX-R28, ST-R08, ST-R22, ST-R28 |
| Respond | Suspend, quarantine, M15 if a stealer ran | M14, M15 | IT-RSP-quarantine |
| Educate | Scenario cards for the "try my game", fake recruiter and fake moderator scripts | M4 | Content review |

**Residual risk: Medium.** The user runs the file deliberately; Warden adds friction and early
detection, not certainty.

### T07. Remote-access abuse

**Goal.** Gain interactive control through a tech-support scam or unwanted RMM tool (AnyDesk,
TeamViewer, ScreenConnect, NetSupport, RustDesk, Quick Assist, Chrome Remote Desktop) or
exposed RDP.

**ATT&CK.** `T1219` Remote Access Tools; `T1219.002` Remote Access Tools: Remote Desktop Software; `T1219.001` Remote Access Tools: IDE Tunneling; `T1021.001` Remote Services: Remote Desktop Protocol; `T1133` External Remote Services; `T1110.001` Brute Force: Password Guessing; `T1078` Valid Accounts; `T1684.001` Social Engineering: Impersonation.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | RDP off unless needed, Network Level Authentication on, Remote Assistance off; firewall on; inventory of installed remote-access tools | M3 PC-31, PC-30, PC-45 | UT-PC31, UT-PC30, UT-PC45, DT-rmm |
| Detect | RMM tool installed or started (signer, service, image names from DT-rmm), inbound RDP (4624 logon type 10), TerminalServices session events | R25, M13 | FX-R25, ST-R25 |
| Respond | Kill or suspend the RMM process, block its network, disconnect the remote session, M15 if the session reached sensitive paths | M14, M15 | IT-RSP-suspend, IT-RSP-fwblock, IT-RSP-session |
| Educate | "Microsoft, your bank or Warden will never call you and ask for remote access" | M3, M4 | Alert text review |

**Residual risk: Medium.** RMM tools are legitimate and signed; a user under pressure grants
access anyway, and a scammer with an admin session can stop Warden.

### T08. Malicious or hijacked browser extensions

**Goal.** Steal sessions and wallet data from inside the browser through an extension with
risky permissions, a sold or compromised extension, sideloading via shortcut flags or
developer mode, or forced-install policies.

**ATT&CK.** `T1176.001` Software Extensions: Browser Extensions; `T1185` Browser Session Hijacking; `T1195.002` Supply Chain Compromise: Compromise Software Supply Chain; `T1539` Steal Web Session Cookie; `T1112` Modify Registry.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Unexpected enterprise policies (forced installs, proxy, debugging) flagged; developer mode blocked by policy (`ExtensionDeveloperModeSettings=1`, Chrome 128+); browser shortcut arguments repaired (`--load-extension`, `--remote-debugging-port`, `--user-data-dir`, `--disable-*`) | M3 PC-42, PC-43, PC-44 | UT-PC42, UT-PC43, UT-PC44, FZ-lnk |
| Prevent | Extension permission review from manifests and allowlisted `Preferences` keys (D8) | M3, M9 | UT-INT-extperm |
| Detect | Shortcut arguments changed, forced-install policy added, new extension with risky permissions | R12 | FX-R12, ST-R12 |
| Detect | Extension set diff: new, removed, updated, permissions widened, install location changed to unpacked | M9 | UT-INT-extdiff |
| Respond | Remove the forced-install policy and repair shortcuts (journaled); Guide to remove the extension in the browser (Warden never edits profile data) | M14 | IT-RSP-policy, IT-RSP-lnk |
| Educate | What extension ownership changes mean; separate browser profile for crypto | M4 | Content review |

**Residual risk: High.** An extension updated through the store with malicious code keeps the
same ID and permissions; M9 sees only a version change. Theft through extension APIs leaves no
file-read event.

### T09. Physical attacks

**Goal.** Use physical access: BadUSB and HID injection, infected USB drives, malicious
Bluetooth pairing, a lost or stolen laptop, evil maid, DMA, shoulder surfing.

**ATT&CK.** `T1200` Hardware Additions; `T1674` Input Injection; `T1091` Replication Through Removable Media; `T1052.001` Exfiltration Over Physical Medium: Exfiltration over USB; `T1011.001` Exfiltration Over Other Network Medium: Exfiltration Over Bluetooth; `T1542` Pre-OS Boot.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | BitLocker or Device Encryption with a recovery key backup, Secure Boot, TPM, Kernel DMA protection, screen-lock timeout, Windows Hello, auto-logon off, AutoPlay off | M3 PC-23, PC-20, PC-21, PC-22, PC-24, PC-25, PC-26, PC-37 | UT-PC20 to UT-PC26, UT-PC37 |
| Prevent | Vault auto-locks on sleep, session lock and idle; secrets masked until revealed | M1 | UT-VLT-autolock, IT-VLT-lock |
| Detect | New keyboard HID device | R23 | FX-R23, ST-R23 (replay) |
| Detect | New USB storage and Bluetooth pairing; content run from removable or mounted media | M13, R22 | UT-DEV-pnp, FX-R22 |
| Respond | One-click disable of the new device (journaled, re-enable on undo); M15 for a lost device (revoke sessions) | M14, M15 | IT-RSP-device |
| Educate | Lost-laptop steps; why the recovery key must live off the device | M3, M15 | Content review |

**Residual risk: Medium.** HID injection finishes in seconds; devices without Kernel DMA
protection stay exposed to DMA; firmware implants are out of reach.

### T10. Browser data theft

**Goal.** Steal cookies, passwords, autofill, cards and `Local State` keys from Chromium and
Firefox profiles, abusing DPAPI and bypassing App-Bound Encryption through injection, a
remote-debugging or headless relaunch, or memory reads.

**ATT&CK.** `T1555.003` Credentials from Password Stores: Credentials from Web Browsers; `T1539` Steal Web Session Cookie; `T1185` Browser Session Hijacking; `T1217` Browser Information Discovery; `T1005` Data from Local System; `T1055` Process Injection; `T1055.001` Process Injection: Dynamic-link Library Injection; `T1559.001` Inter-Process Communication: Component Object Model.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Remote debugging disabled by policy (`RemoteDebuggingAllowed=0`, Chrome 93+); unexpected policies flagged | M3 PC-59, PC-42 | UT-PC59, UT-PC42 |
| Prevent | Separate browser profile for crypto and high-value accounts; sign out of sessions not in use | M4 | UT-ACC-checklist |
| Detect | Browser started with remote-debugging, inspect or headless flags (with a non-default `--user-data-dir`) by an unexpected parent | R01 | FX-R01, ST-R01 |
| Detect | Non-browser process reads cookie, login, `Local State` or key files | R02, M6 | FX-R02, ST-R02, IT-SACL-reapply |
| Detect | Honeyfiles shaped like browser exports touched | R04, M6 | FX-R04, ST-R04 |
| Detect | Remote thread or memory access into browser processes (Mode S) | R16 | FX-R16, ST-R16 |
| Detect | Read followed by archive creation or a network connection from the same process tree within 60 s (Critical); contact with exfiltration endpoints | R14, R13 | FX-R14, ST-R14, FX-R13, ST-R13 |
| Respond | Suspend the tree, isolate the network, start M15: sign out everywhere and revoke tokens from a clean device | M14, M15 | IT-RSP-isolate, UT-PANIC-resume |
| Educate | Stolen cookies bypass passwords and MFA until the session is revoked | M4, M15 | Content review |

**Residual risk: High.** A stealer running as the user reads and decrypts the stores within
seconds; detection often arrives after the copy. Prevention lives mostly upstream (T01 to T06).

### T11. Session token replay

**Goal.** Replay stolen session cookies, access tokens and refresh tokens to bypass the
password and MFA; keep access after the victim cleans the PC, because sessions stay valid until
revoked.

**ATT&CK.** `T1550.004` Use Alternate Authentication Material: Web Session Cookie; `T1550.001` Use Alternate Authentication Material: Application Access Token; `T1528` Steal Application Access Token; `T1606.001` Forge Web Credentials: Web Cookies; `T1078.004` Valid Accounts: Cloud Accounts; `T1539` Steal Web Session Cookie.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Per-service checklists: passkeys or hardware keys, device-bound sessions where the service offers them, short session lifetimes, sign out of unused sessions, review of active sessions and OAuth grants | M4 | DT-urls, UT-ACC-checklist |
| Prevent | Vault metadata flags long-lived, over-scoped and never-rotated tokens | M1 | UT-VLT-metadata |
| Detect | Theft precursors on this PC: reads of browser and app session stores, honeyfiles, read-then-exfiltrate chains | R02, R03, R04, R14, M6 | FX-R02 to FX-R04, FX-R14 |
| Respond | M15 step 3: sign out of all sessions and revoke tokens on every service, from a clean device; links per service from M4 | M15, M4 | UT-PANIC-resume, DT-urls |
| Educate | "Changing your password does not always end stolen sessions; use the service's sign-out-everywhere control" | M4, M15 | Content review |

**Residual risk: High.** Replay happens off the device where Warden cannot see it; only
revocation helps, and some services offer no global sign-out.

### T12. Desktop-app session theft

**Goal.** Steal Telegram `tdata`, Discord tokens (LevelDB) or inject into the Discord client
(`discord_desktop_core` `index.js`), and take Slack, WhatsApp, Signal, Steam, mail, FTP, VPN
and game-launcher sessions.

**ATT&CK.** `T1528` Steal Application Access Token; `T1552.001` Unsecured Credentials: Credentials In Files; `T1005` Data from Local System; `T1555` Credentials from Password Stores; `T1554` Compromise Host Software Binary; `T1218.015` System Binary Proxy Execution: Electron Applications; `T1539` Steal Web Session Cookie.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Telegram local passcode and two-step password, WhatsApp two-step PIN, Steam Guard, Discord and Slack session review | M4 | DT-urls, UT-ACC-checklist |
| Prevent | Scanner finds Discord tokens and Telegram bot tokens kept in the user's own files (`.env`, bot code, notes), never in the apps' data directories, which D1 excludes; remediation: revoke and replace the token | M2 | UT-DET-tokens, PT-DET-tokens |
| Detect | Process other than the signed owner app (D16) reads messenger session data | R03, M6 | FX-R03, ST-R03 |
| Detect | Electron apps (Slack, Discord, wallets) started with `--inspect` or remote-debugging flags by an unexpected parent | R01 | FX-R01, ST-R01 |
| Detect | Changes to `app.asar`, `discord_desktop_core` and other core modules without the signed updater; baseline diff | R21, M9 | FX-R21, ST-R21, UT-INT-asar |
| Detect | Memory access into messenger processes (Mode S); honeyfiles; read-then-exfiltrate | R16, R04, R14 | FX-R16, FX-R04, FX-R14 |
| Respond | Suspend, isolate; M15 terminates other sessions per app (Telegram "Terminate all other sessions", Discord password change) | M14, M15 | IT-RSP-suspend, UT-PANIC-resume |
| Educate | What `tdata` is and why a Telegram passcode matters | M4 | Content review |

**Residual risk: High.** Code injected into the signed app reads tokens as the owner app; only
the file change (R21) reveals it, and only if it happens after the baseline was taken.

### T13. Developer and cloud credentials in files

**Goal.** Harvest `.env` files, passphrase-less SSH keys, `.git-credentials`, CLI tokens,
`.npmrc`, `.pypirc`, Docker, AWS, Azure, GCP and kube configs, Terraform state, Postman data,
notebooks, IDE, AI-tool and MCP configs, and shell and PSReadLine history.

**ATT&CK.** `T1552.001` Unsecured Credentials: Credentials In Files; `T1552.004` Unsecured Credentials: Private Keys; `T1552.003` Unsecured Credentials: Shell History; `T1083` File and Directory Discovery; `T1005` Data from Local System; `T1078.004` Valid Accounts: Cloud Accounts.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Scanner finds provider token formats, high-entropy strings with context, PEM, OpenSSH and PuTTY private keys (each finding says whether a passphrase encrypts the key), webhook URLs; redacted table, JSON and SARIF output; remediation "move to vault, then rotate" | M2 | UT-DET-tokens, PT-DET-tokens, UT-DET-entropy, UT-DET-pem, UT-DET-ssh, PT-DET-pem, UT-DET-ppk, PT-DET-ppk, UT-DET-webhook, PT-DET-webhook, UT-SCAN-redact |
| Prevent | Vault with per-secret metadata (service, scope, expiry, IP restriction, rotation URL, last rotated, present on this PC) and `warden run --env KEY=vault:name -- <cmd>` | M1 | UT-VLT-metadata, IT-VLT-run |
| Detect | Non-owner reads of `.ssh`, cloud CLI and developer credential stores (R03 scope, §7.2) | R03, M6 | FX-R03, ST-R03 |
| Detect | Honeyfiles (`.env`, decoy key files); exfiltration endpoints; read-then-exfiltrate chain | R04, R13, R14 | FX-R04, FX-R13, FX-R14, ST-R04, ST-R13, ST-R14 |
| Respond | Suspend, isolate; M15 step 5 rotates every secret marked "present on this PC" | M14, M15 | UT-PANIC-rotate |
| Educate | Plaintext tokens, rotation, least scope, expiry, `ssh-agent` instead of passphrase-less keys | M2 | Content review |

**Residual risk: Medium.** Some tools need credentials on disk (kubeconfig, gcloud's
credential store); `warden run` helps only for tools that read environment variables.

**PEM and OpenSSH key detector (M2).** `warden-scan` finds the private keys that OpenSSL, OpenSSH
and most libraries write as PEM blocks: PKCS #8 (`PRIVATE KEY` and `ENCRYPTED PRIVATE KEY`),
OpenSSL's traditional RSA, EC and DSA formats, and OpenSSH's own format, in which `ssh-keygen`
writes keys by default. It reads them in key files and in the strings of configuration and
credential files that escape their line breaks: the `private_key` of a Google Cloud service account
key, `.env` values, YAML and Terraform state. Each finding says whether a passphrase encrypts the
key, as the label, the traditional format's `Proc-Type: 4,ENCRYPTED` header or the cipher named in
OpenSSH's format tells: a key that is not encrypted, such as a passphrase-less SSH key, serves
anyone who copies it. A block is reported only when its bytes have the layout of its format, one DER
sequence that fills them and opens with a version or an algorithm, or OpenSSH's magic and parts
filling them, which truncated examples and placeholders do not have; an encrypted key of the
traditional format is ciphertext and must be a multiple of 8 bytes long. The detector decodes only
the groups of bytes that hold the fields it checks, passes over the others without decoding them,
the private part above all, and wipes what it decodes. A finding holds the format, the encryption
and the location, never a character of the key. During development, 99 key files that `openssl`,
`ssh-keygen` and Python's `cryptography` wrote in each of these formats, plain and encrypted with
several ciphers, were all found with the right encryption. The forms it does not read are G25
(§15.1).

**PuTTY key detector (M2).** PuTTY, PuTTYgen, WinSCP and FileZilla keep SSH keys on Windows in
PuTTY's key files (`.ppk`), and `warden-scan` finds the private keys they hold, in versions 2 and 3
of the format, in key files and in strings that escape their line breaks. Each finding says the
version and whether a passphrase encrypts the key. A key that is not encrypted serves anyone who
copies it, and an encrypted key of version 2, which PuTTY 0.52 to 0.74 wrote, resists guessing
poorly: its cipher key is two SHA-1 hashes of the passphrase, without salt or iterations, so a
copier can try passphrases about as fast as SHA-1 runs. Saving the key again with PuTTYgen 0.75 or
later moves it to version 3, whose cipher key comes from Argon2. The lines are read as PuTTY 0.81
reads them, with some leniency (indented lines, blanks at the end of a line or after a header's
colon), and the public key must name the algorithm of the first line, which templates, prose and
truncated examples do not do. A file whose first line ends with an escaped line break is read with
the escapes of strings resolved, and any other as it is, so that the backslashes of a comment that
names a Windows path are its own. The detector decodes only the name of the algorithm at the start
of the public key, and wipes it; it counts the characters of the private part without decoding any
of them. A finding holds the version, the encryption and the location, never a character of the
key. During development, 14 key files that PuTTYgen 0.81 wrote (Ed25519, Ed448, RSA, DSA, and ECDSA
on three curves; plain and encrypted; in both versions) were all found with the right version and
encryption, as files with each kind of line break, in JSON strings as PHP and .NET write them, in a
JSON text within a JSON string and in YAML blocks, as were the four test keys of PuTTY's own test
suite. The forms it does not read are G26 (§15.1).

**Provider token detector (M2).** Developers keep tokens and API keys in `.env` files,
configuration, scripts, notebooks and shell history, and paste them into notes and chats.
`warden-scan` finds 36 kinds of them, from GitHub, GitLab, npm, PyPI, Slack, Stripe, AWS (access key
IDs), Google, OpenAI, Anthropic, Hugging Face, SendGrid, DigitalOcean, Discord and Telegram. A token
is reported where its provider's prefix starts characters of the form the provider gives its tokens,
their alphabet, length and parts, as the provider documents them or as gitleaks and TruffleHog, two
open-source secret scanners, read them where they agree. Discord and Telegram tokens have no prefix
and are read by their parts; the first part of a Discord token is the account's ID in base64, which
the detector decodes to check that it is digits, then wipes. GitLab's routable tokens end with the
CRC-32 of the characters before it, and one is reported only when the checksum matches. A token must
stand apart from the characters around it, and its random part must look random: at least 6 distinct
characters, fewer than half of its neighbouring characters counting up, and a digit or letters of
both cases, which keeps out placeholders such as `xxxx…`, `abcdef…` and `your_token_here`; a random
part fails these tests by chance less than once in a million. The example key IDs of AWS's
documentation, which end in `EXAMPLE`, are not reported. The kind tells how long a token lives and
where to revoke it: a classic GitHub token lives until it is revoked, an installation token for an
hour. A finding holds the kind and the location, never a character of the token. During development,
tokens made at test time in every form and with every prefix were found with their kind and place,
and the detector found 125 of the sample tokens in the rules and tests of gitleaks and TruffleHog,
of 15 kinds; the samples it passed over are placeholders and typed templates, samples that those
scanners' own tests expect them to pass over, samples outside the provider's form (TruffleHog's AWS
key IDs with a `9`, its SendGrid keys, its Telegram tokens and its GitHub installation token, which
holds neither an app ID nor a JSON Web Token, and a routable GitLab token whose checksum does not
match), and kinds the detector does not list. The forms it does not read are G27 (§15.1).

**Webhook URL detector (M2).** A Discord or Slack webhook URL carries its secret: whoever holds the
URL posts to its channel as the webhook, with no other credential, and stealers send what they take
to Discord webhooks (T24). People keep these URLs in bot code, scripts, CI configuration and `.env`
files, and `warden-scan` finds three kinds of them: Discord's webhooks, on `discord.com` or its
former domain `discordapp.com`, also under the subdomains of Discord's test builds and with a
version of the API in the path; Slack's incoming webhooks; and the webhooks of Slack's Workflow
Builder. A URL is reported where `https://` or `http://` starts the address and path its provider
documents, followed by IDs and a secret of the lengths that the parsers of the libraries discord.py
and discord.js read for Discord; for Slack, the IDs are at least as long as in Slack's own example
and the other parts have the lengths TruffleHog reads. A Discord token is read as base64url, as
discord.js reads it, because the example of Discord's own documentation holds a `_`, which
TruffleHog's pattern leaves out. The secret must stand apart from what follows it and pass the
placeholder tests of the token detector, which keep out the `XXXX…` of Slack's documentation. A
finding holds the kind and the location, never a character of the URL. During development, URLs made
at test time in every form were found with their kind and place. The detector found 7 of the 9 whole
sample URLs in the tests of gitleaks and TruffleHog, passing over two whose Slack hook ID is shorter
than those of Slack's own example. In the sources and documentation of discord.py, discord.js,
Discord's API documentation, Slack's SDKs for Python and Node.js, Slack's GitHub Action and Apprise
(58 MB), it reported the 2 example URLs of Discord's OAuth2 documentation and Slack's GitHub Action
documentation, and none of the 129 other places that name an address it reads: API routes and their
templates, format strings, placeholders, and redacted or shortened examples. The forms it does not
read are G28 (§15.1).

### T14. Crypto wallet theft

**Goal.** Steal extension vaults (MetaMask, Phantom, Rabby), desktop wallets (Exodus, Electrum,
Atomic, Bitcoin Core), seeds and keys in text files, notes, screenshots, photos,
password-manager notes and cloud-synced folders; brute-force stolen vaults offline.

**ATT&CK.** `T1005` Data from Local System; `T1552.001` Unsecured Credentials: Credentials In Files; `T1552.004` Unsecured Credentials: Private Keys; `T1555.005` Credentials from Password Stores: Password Managers; `T1110.002` Brute Force: Password Cracking; `T1217` Browser Information Discovery; `T1657` Financial Theft.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Seed and key detectors: BIP-39 in every official wordlist with checksum validation, Electrum and Monero seeds, WIF, BIP-32 extended and BIP-38 encrypted private keys with Base58Check, hex keys with context; opt-in Ethereum keystore, Solana keypair and OCR sources (D1); remediation "move funds, do not just delete" | M2 | UT-DET-bip39, PT-DET-bip39, UT-DET-electrum, PT-DET-electrum, UT-DET-monero, UT-DET-wif, PT-DET-wif, UT-DET-hex, PT-DET-hex, UT-DET-keystore, UT-DET-solana, IT-OCR, DT-wordlists |
| Prevent | Vault accepts seeds with a warning that a hardware wallet and an offline backup are safer | M1 | UT-VLT-seedwarn |
| Prevent | Hardware wallet, separate browser profile for crypto, wallet passcodes | M4 | UT-ACC-checklist |
| Detect | Non-owner reads of wallet extension storage and desktop wallet files; memory access into wallet processes (Mode S) | R03, R16, M6 | FX-R03, FX-R16, ST-R03, ST-R16 |
| Detect | Wallet honeyfiles (invalid-checksum seeds); read-then-exfiltrate; exfiltration endpoints | R04, R14, R13 | FX-R04, FX-R14, FX-R13 |
| Detect | Wallet app tampering; clipboard address swap | R21, M9, R07, M8 | FX-R21, FX-R07, ST-R21, ST-R07 |
| Respond | Isolate; M15 step 2: move funds to a new wallet whose seed was created on a hardware wallet or a clean device, revoke token approvals | M14, M15 | UT-PANIC-resume |
| Educate | No website, support agent or airdrop ever needs a seed | M4, M15 | Content review |

**Residual risk: Medium.** A stolen extension vault with a weak password falls to offline
brute force after exfiltration; only moving funds helps.

**BIP-39 detector (M2).** `warden-scan` finds phrases of 12, 15, 18, 21 and 24 words from all
ten official wordlists, in any letter case, in NFC or NFKD. It reads four layouts at once: words
on one line, a block over several lines, one word per line, and numbered words in the order of
their numbers, so tables, grids, JSON arrays and `Word 1:` lists are covered. A candidate is
reported when its checksum holds, unless its words are in list order (a copied wordlist) or
repetitive (booleans, a label before every word, the public test phrases made from patterned
entropy); a random phrase takes either form with a probability below 1 in 200 million. A finding
holds the location, the word count and the lists, never a word, and the detector wipes the word
indices, checksum buffer and hash state it derives. The forms it does not read are G22 (§15.1).

**Electrum seed detector (M2).** Electrum makes seeds of its own rather than BIP-39 phrases: since
version 2.0, words of the BIP-39 lists whose HMAC-SHA512, keyed with `Seed version`, starts with a
version (`01` standard, `100` segwit, `101` two-factor, `102` two-factor segwit), and no other
checksum. `warden-scan` finds seeds of 12 and 13 words from the English, Spanish, Japanese and
Chinese (simplified) lists, which are the BIP-39 lists Electrum uses, in the four layouts of the
BIP-39 detector and with up to two list words next to them. A candidate is reported when the hash of
Electrum's normal form of its words starts with a version, a two-factor one only for 12 words,
unless its words are in list order or repetitive; words that are not a seed start with a version by
chance about one time in 216 for 12 words and one in 228 for 13. The hash is computed from the list
words one by one, so no buffer holds the seed. A finding holds the version, the list, the word count
and the location, never a word, and the detector wipes the word indices, the HMAC state and the
hash. The forms it does not read are G29 (§15.1).

**Base58Check key detector (M2).** `warden-scan` finds the private keys that Bitcoin and the
coins built on its formats write in Base58Check: WIF keys with a version of `0x80` or more
(Bitcoin's rule of 128 above the address version, which those coins keep), BIP-32 extended
private keys of any version (`xprv`, `yprv`, `zprv`, `tprv` and the SLIP-132 versions of other
coins), and BIP-38 encrypted keys, which fall to offline guessing when their passphrase is weak.
A candidate is a run of 51 to 112 Base58 characters with no other ASCII letter or digit next to
it. It is reported when the Base58Check checksum holds, the bytes have the layout of one of the
formats, and the key is from 1 to n − 1 of secp256k1; text that is not a key passes the checksum
one time in about 4 billion. A finding holds the format and the location, never a character of
the key, and the detector wipes the bytes it decodes and the digests of the checksum. The forms
it does not read are G23 (§15.1).

**Hex key detector (M2).** `warden-scan` finds private keys written as 64 hexadecimal digits, the
form in which Ethereum wallets export a key and developers keep one in `.env` files, scripts and
configuration. Sixty-four hexadecimal digits are as often a hash or a transaction ID, so a run is
reported only under a label that names a private key: on its line (`PRIVATE_KEY=0x…`), on the last
line above it that holds a letter (`Private key:` over the key), along a list of keys with no
letter between them, or in a table column whose header names one, as in a CSV export of wallets. A
label names a private key when its last `key` or `seed` follows `private`, `priv`, `secret` or
`signing`, or `private` or `secret` then `spend` or `view` as Monero names its keys, with at most
12 letters after it. Placeholders (fewer than 10 of the 16 digit values, or a pattern of 32 digits
or fewer repeated) and values outside 1 to n − 1 of secp256k1 are not reported. A finding holds
the location only, and the detector wipes the 32 bytes it decodes for the range check. The forms
it does not read are G24 (§15.1).

### T15. App tampering

**Goal.** Modify Electron code (`app.asar`, core modules) of wallets and messengers to steal or
redirect funds and sessions, or ship fake wallet apps and extensions.

**ATT&CK.** `T1554` Compromise Host Software Binary; `T1218.015` System Binary Proxy Execution: Electron Applications; `T1036.005` Masquerading: Match Legitimate Resource Name or Location; `T1176.001` Software Extensions: Browser Extensions; `T1195.002` Supply Chain Compromise: Compromise Software Supply Chain.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Inspector shows publisher and origin of wallet installers and warns on non-official origins | M12 | UT-INS-motw |
| Detect | Wallet and messenger app files changed without the signed updater | R21 | FX-R21, ST-R21 |
| Detect | Signed baselines of wallets, messengers, browser binaries, shortcuts and extension sets; diff after updates | M9 | UT-INT-baseline, IT-INT-baseline |
| Detect | Fake wallet apps (masquerading), fake wallet extensions (new extension, risky permissions), sideloaded DLLs in app folders | R09, R12, R26 | FX-R09, FX-R12, FX-R26 |
| Respond | Block the app's network, quarantine the modified file, Guide to reinstall from the official source | M14, M15 | IT-RSP-fwblock, IT-RSP-quarantine |
| Educate | How to verify a wallet publisher and download page | M12 | Content review |

**Residual risk: Medium.** Tampering before the first baseline, or a malicious update signed
through the vendor's own compromised pipeline, looks legitimate.

### T16. Clipboard attacks

**Goal.** Swap copied crypto addresses (clippers), sniff the clipboard, or harvest secrets that
clipboard history and cloud clipboard keep.

**ATT&CK.** `T1115` Clipboard Data; `T1565.003` Data Manipulation: Runtime Data Manipulation; `T1657` Financial Theft.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Vault copies set `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory=0` and `CanUploadToCloudClipboard=0`, then clear after 20 s if the sequence number is unchanged | M1 | UT-VLT-clipformats, IT-VLT-clipboard |
| Prevent | Clipboard history and cloud clipboard off (Strict) | M3 PC-39 | UT-PC39 |
| Prevent | Address fingerprint toast (first and last 6 characters), verified address book, poisoning lookalike warning (same prefix and suffix, different middle) | M8 | UT-CLIP-address, UT-CLIP-lookalike |
| Detect | Copied address silently replaced by another process | R07 | FX-R07, ST-R07 |
| Respond | Suspend the replacing process; M14 network block | M14 | IT-RSP-suspend |
| Educate | Always compare the full address on the hardware wallet screen | M8 | Alert text review |

**Residual risk: Medium.** Any process can read the clipboard without leaving a trace in user
mode; the exclusion formats help only against cooperating software.

### T17. Spying

**Goal.** Capture keystrokes, form data, the screen, the webcam or the microphone.

**ATT&CK.** `T1056.001` Input Capture: Keylogging; `T1056.004` Input Capture: Credential API Hooking; `T1113` Screen Capture; `T1125` Video Capture; `T1123` Audio Capture.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Vault windows excluded from capture (`WDA_EXCLUDEFROMCAPTURE`, Windows 10 2004+); copy from the vault instead of typing; Hello unlock instead of typing the master password | M1 | IT-VLT-wda, MT-hello |
| Prevent | Camera and microphone permissions reviewed per app | M3 PC-57 | UT-PC57 |
| Detect | First camera or microphone use by a new app (CapabilityAccessManager) | R24, M13 | FX-R24, ST-R24 (opt-in) |
| Detect | Spyware delivery and persistence; global-hook DLLs seen as the same unsigned DLL loaded into many processes | R08, R11, R26 | FX-R08, FX-R11, FX-R26 |
| Respond | Suspend or kill, block network | M14 | IT-RSP-suspend |
| Educate | Camera indicator, physical cover, why typing seeds anywhere is risky | M3 | Content review |

**Residual risk: High.** User-mode keylogging through polling APIs and most screen capture
leave no event that Warden can observe (CLAUDE.md §10 limitation).

### T18. Windows credential stores

**Goal.** Dump Credential Manager, DPAPI master keys, Wi-Fi keys, saved RDP credentials, LSASS
memory and SAM/SYSTEM hives.

**ATT&CK.** `T1555.004` Credentials from Password Stores: Windows Credential Manager; `T1003.001` OS Credential Dumping: LSASS Memory; `T1003.002` OS Credential Dumping: Security Account Manager; `T1003.004` OS Credential Dumping: LSA Secrets; `T1016.002` System Network Configuration Discovery: Wi-Fi Discovery; `T1552.002` Unsecured Credentials: Credentials in Registry.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | LSA protection (value 2 on Windows 11 22H2+, W5), Credential Guard where licensed, auto-logon off with stored `DefaultPassword` flagged (existence only), standard daily account, no complete memory dumps, ASR rule against LSASS credential theft | M3 PC-17, PC-18, PC-26, PC-27, PC-55, PC-12 | UT-PC17, UT-PC18, UT-PC26, UT-PC27, UT-PC55, UT-PC12 |
| Detect | `reg save` of SAM, SYSTEM or SECURITY, `comsvcs.dll` MiniDump, Credential Manager listing, `netsh wlan ... key=clear`, shadow-copy hive copies | R17 | FX-R17, ST-R17 |
| Detect | Process access to LSASS (Mode S; LSASS handle audit in Mode N, re-verify) | R16 | FX-R16, ST-R16 |
| Detect | Non-owner reads of DPAPI master keys and the `Credentials` folders (R03 scope) | R03, M6 | FX-R03 |
| Respond | Suspend, isolate; M15 changes the Windows password, rotates Wi-Fi and RDP credentials | M14, M15 | IT-RSP-suspend |
| Educate | Why a daily admin account hands every credential store to malware | M3 | Content review |

**Residual risk: Medium.** Same-user malware can call `CryptUnprotectData` on the user's own
DPAPI blobs without touching any watched file; administrator-level attackers have many dumping
paths (ADV7).

### T19. Password-manager targeting

**Goal.** Steal a KeePass database together with its key file, abuse its configuration (export
triggers), raid password-manager extension vaults, or keylog the master password.

**ATT&CK.** `T1555.005` Credentials from Password Stores: Password Managers; `T1056.001` Input Capture: Keylogging; `T1110.002` Brute Force: Password Cracking; `T1005` Data from Local System.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Scanner flags KeePass databases stored next to their key files and databases in cloud-synced folders, by path, extension and KDBX signature only | M2 | UT-DET-kdbx |
| Prevent | Master password strength guidance, key file kept elsewhere or a hardware key, KeePass "enter master key on secure desktop", auto-lock | M4 | UT-ACC-checklist |
| Detect | Non-owner reads of `.kdbx` files and password-manager extension storage (R03 scope); honeyfiles; read-then-exfiltrate | R03, R04, R14, M6 | FX-R03, FX-R04, FX-R14 |
| Detect | Memory access into the password manager (Mode S) | R16 | FX-R16 |
| Detect | New export triggers in `KeePass.config.xml` (trigger count and hash only) and new plugin DLLs | M9 (R21 scope, §7.2) | UT-INT-keepass, FX-R21 |
| Respond | Suspend, isolate; M15 rotates the master password and every high-value entry | M14, M15 | UT-PANIC-resume |
| Educate | A stolen database plus a keylogged master password is a total loss | M4 | Content review |

**Residual risk: Medium.** Once the database and the master password are both taken, only
rotating every entry helps.

### T20. Plaintext leftovers

**Goal.** Find secrets left in Notepad unsaved tabs, Sticky Notes, Snipping Tool screenshots,
Recall snapshots, crash dumps, temp files, Office AutoRecover and key files exported to
Downloads.

**ATT&CK.** `T1005` Data from Local System; `T1552.001` Unsecured Credentials: Credentials In Files; `T1083` File and Directory Discovery.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Scanner over user folders, Downloads and Screenshots (OCR opt-in), Notepad TabState and Sticky Notes (opt-in, D1), exported key files by name in `%TEMP%` and Downloads | M2 | UT-DET-tabstate, UT-DET-stickynotes, UT-SCAN-boundary, IT-OCR |
| Prevent | Recall state and filters, clipboard history, `LocalDumps` and complete memory dumps, PowerShell transcription to disk | M3 PC-38, PC-39, PC-55, PC-56 | UT-PC38, UT-PC39, UT-PC55, UT-PC56 |
| Respond | Move the finding into the vault, then rotate or move funds; the report explains that deleting is not enough because SSDs, backups and sync keep copies | M2, M1 | UT-SCAN-remediation |
| Educate | Where leftovers hide and how sync spreads them | M2 | Content review |

By design T20 has no real-time Detect control: leftovers are files at rest, and the next scan
reports new ones (G19).

**Residual risk: Medium.** Copies in backups, cloud history, SSD remnants and the hibernation
file survive any cleanup.

### T21. Autostart persistence

**Goal.** Survive reboots through Run/RunOnce, the Startup folder, scheduled tasks (including
hidden ones), services, WMI subscriptions, Winlogon, IFEO, AppInit/AppCert DLLs, COM hijacking,
LNK tampering, browser policies, PowerShell profiles, Office add-ins, BITS jobs and DLL
hijacking in user-writable app folders.

**ATT&CK.** `T1547.001` Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder; `T1547.004` Boot or Logon Autostart Execution: Winlogon Helper DLL; `T1547.009` Boot or Logon Autostart Execution: Shortcut Modification; `T1053.005` Scheduled Task/Job: Scheduled Task; `T1543.003` Create or Modify System Process: Windows Service; `T1546.003` Event Triggered Execution: Windows Management Instrumentation Event Subscription; `T1546.009` Event Triggered Execution: AppCert DLLs; `T1546.010` Event Triggered Execution: AppInit DLLs; `T1546.012` Event Triggered Execution: Image File Execution Options Injection; `T1546.013` Event Triggered Execution: PowerShell Profile; `T1546.015` Event Triggered Execution: Component Object Model Hijacking; `T1137.006` Office Application Startup: Add-ins; `T1197` BITS Jobs; `T1574.001` Hijack Execution Flow: DLL; `T1176.001` Software Extensions: Browser Extensions; `T1112` Modify Registry.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Standard daily account (machine-wide persistence needs elevation); ASR rule against WMI-subscription persistence; Windows Script Host off | M3 PC-27, PC-12, PC-35 | UT-PC27, UT-PC12, UT-PC35 |
| Detect | Baseline and diff of every T21 location, including tasks whose security descriptor was removed to hide them | M10 | UT-PER-run, UT-PER-startup, UT-PER-tasks, UT-PER-services, UT-PER-wmi, UT-PER-winlogon, UT-PER-ifeo, UT-PER-appinit, UT-PER-com, UT-PER-lnk, UT-PER-psprofile, UT-PER-office, UT-PER-bits, UT-PER-ide |
| Detect | New autorun of any kind, higher severity when unsigned, user-writable, LOLBin or encoded PowerShell | R11 | FX-R11, ST-R11 |
| Detect | Browser policy and shortcut changes; UAC-bypass hijack keys; unsigned DLLs in user-writable app folders | R12, R19, R26 | FX-R12, FX-R19, FX-R26 |
| Detect | Shortcut and app-folder baselines | M9 | UT-INT-baseline |
| Respond | One-click disable with backup and undo for each location type (SC-R04) | M10, M14 | IT-RSP-autorun |
| Educate | Each alert says in plain words what will run, when and from where | M10 | Alert text review |

**Residual risk: Medium.** Obscure or application-specific autostart points outside the M10
list, and persistence set up by an administrator-level attacker who blinds Warden first.

### T22. Security tampering

**Goal.** Blind or weaken defences: Defender exclusions or disablement, UAC bypasses, BYOVD
drivers, event-log clearing, AMSI and ETW patching, LOLBin proxy execution, masquerading,
process injection and hollowing, timestomping, ADS hiding.

**ATT&CK.** `T1685` Disable or Modify Tools; `T1685.001` Disable or Modify Tools: Disable or Modify Windows Event Log; `T1685.005` Disable or Modify Tools: Clear Windows Event Logs; `T1564.012` Hide Artifacts: File/Path Exclusions; `T1548.002` Abuse Elevation Control Mechanism: Bypass User Account Control; `T1068` Exploitation for Privilege Escalation; `T1687` Exploitation for Defense Impairment; `T1218` System Binary Proxy Execution; `T1036.003` Masquerading: Rename Legitimate Utilities; `T1036.005` Masquerading: Match Legitimate Resource Name or Location; `T1055.012` Process Injection: Process Hollowing; `T1070.006` Indicator Removal: Timestomp; `T1564.004` Hide Artifacts: NTFS File Attributes; `T1686.003` Disable or Modify System Firewall: Windows Host Firewall; `T1688` Safe Mode Boot; `T1689` Downgrade Attack; `T1690` Prevent Command History Logging; `T1222.001` File and Directory Permissions Modification: Windows Permissions; `T1014` Rootkit.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Tamper Protection on (Guide only), active AV and real-time protection, exclusions listed and flagged, Memory Integrity, vulnerable driver blocklist, standard daily account, UAC on the secure desktop | M3 PC-06, PC-04, PC-11, PC-16, PC-19, PC-27, PC-28 | UT-PC06, UT-PC04, UT-PC11, UT-PC16, UT-PC19, UT-PC27, UT-PC28 |
| Detect | Defender exclusion added, protection disabled, Tamper Protection block (5007, 5001, 5010, 5012, 5013) | R10 | FX-R10, ST-R10 (replay) |
| Detect | Vulnerable or unknown driver loaded | R18 | FX-R18, ST-R18 (replay) |
| Detect | UAC-bypass registry hijacks, `cmstp` and auto-elevate abuse | R19 | FX-R19, ST-R19 (replay) |
| Detect | Security log cleared (1102), other logs cleared (104) | R20 | FX-R20, ST-R20 |
| Detect | Masquerading; remote threads and memory writes; unsigned DLLs in user-writable processes; Sysmon unloaded or reconfigured | R09, R16, R26, R27 | FX-R09, FX-R16, FX-R26, FX-R27 |
| Detect | Timestomping (Sysmon 2) and executable content in alternate data streams (Sysmon 15) raise the score of R08 for the same file | R08, M10 | FX-R08 (modifier cases) |
| Respond | Suspend, isolate; restoring a weakened Defender setting is an elevated Fix, and its undo is a Guide (D13) | M14 | IT-RSP-suspend, UT-JRN-defender |
| Educate | Warden never asks the user to turn protection off; any prompt that does is an attack | M3 | Alert text review |

**Residual risk: Medium (High against ADV7).** AMSI and ETW patching inside the attacker's own
process leaves no cross-process event; an administrator or kernel attacker can disable Warden
and Defender together.

### T23. Attacks on Warden

**Goal.** Kill Warden, tamper with its config, rules or allowlist, hijack its DLL loading,
escalate privileges through its IPC, steal its vault, spoof or poison its updates, or spread
fake "Warden" downloads.

**ATT&CK.** `T1685` Disable or Modify Tools; `T1685.003` Disable or Modify Tools: Modify or Spoof Tool UI; `T1489` Service Stop; `T1574.001` Hijack Execution Flow: DLL; `T1068` Exploitation for Privilege Escalation; `T1555.005` Credentials from Password Stores: Password Managers; `T1195.002` Supply Chain Compromise: Compromise Software Supply Chain; `T1036.005` Masquerading: Match Legitimate Resource Name or Location; `T1608.006` Stage Capabilities: SEO Poisoning; `T1687` Exploitation for Defense Impairment.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Service DACLs, required privileges, DLL search order, install path check, process mitigations, pipe hardening, HMAC on config, rules and allowlist (§4.7) | Self-protection | IT-SP-svcdacl, IT-SP-privs, IT-SP-dlldirs, IT-SP-mitigations, UT-CORE-hmac, PT-CORE-hmac, UT-CORE-sealed, PT-CORE-sealed, IT-SP-hmac, IT-IPC-acl, IT-IPC-squat, FZ-ipc |
| Prevent | Vault: Argon2id at 0.5 s or more, XChaCha20-Poly1305, header bound as AAD, owner-only ACL, anti-rollback generation counter | M1 | UT-VLT-roundtrip, UT-VLT-tamper, UT-VLT-wrongpw, UT-VLT-rollback, PT-VLT-format, FZ-vault |
| Prevent | Standard daily account (a non-admin attacker cannot stop the services) | M3 PC-27 | UT-PC27 |
| Detect | Service or agent stopped; binaries, config or rules modified; Sysmon unloaded or reconfigured; heartbeat missing | R27 | FX-R27, ST-R27, IT-SP-heartbeat |
| Detect | Any process other than the agent or CLI reads the vault file (`warden_vault` class, R03 scope) | R03, M6 | FX-R03 |
| Respond | Alert in the user's session even without the agent; M14 actions on the offending process | M14 | IT-SP-heartbeat |
| Educate | Download Warden only from the official release page and check the publisher | README, M12 | Content review |

**Residual risk: Medium.** An administrator can stop and remove Warden; detection lasts only
until it is blinded. A stolen vault file is protected only by the master password's strength.

### T24. Exfiltration and command and control

**Goal.** Send stolen data out through the Telegram Bot API, Discord webhooks, paste and
file-sharing sites, raw-IP HTTP, dead-drop resolvers, cloud storage or DNS tunnelling, often
after staging archives in Temp or AppData.

**ATT&CK.** `T1567` Exfiltration Over Web Service; `T1567.002` Exfiltration Over Web Service: Exfiltration to Cloud Storage; `T1567.004` Exfiltration Over Web Service: Exfiltration Over Webhook; `T1102` Web Service; `T1102.001` Web Service: Dead Drop Resolver; `T1102.002` Web Service: Bidirectional Communication; `T1102.003` Web Service: One-Way Communication; `T1041` Exfiltration Over C2 Channel; `T1071.001` Application Layer Protocol: Web Protocols; `T1071.004` Application Layer Protocol: DNS; `T1048.003` Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol; `T1572` Protocol Tunneling; `T1560` Archive Collected Data; `T1560.001` Archive Collected Data: Archive via Utility; `T1074.001` Data Staged: Local Data Staging; `T1095` Non-Application Layer Protocol; `T1700` AI-Enabled Exfiltration.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Per-executable network block and emergency isolation (D11) | M14 | IT-RSP-fwblock, IT-RSP-isolate |
| Detect | Non-allowlisted process contacts Telegram Bot API, Discord webhooks, paste and file-sharing hosts, dead-drop profiles or raw IPs (DT-domains); DNS-tunnelling heuristics (long high-entropy labels, query bursts to one domain) | R13, M11 | FX-R13, ST-R13, UT-NET-dnsentropy |
| Detect | Sensitive-path read, then archive creation or network connection from the same process tree within 60 s (Critical) | R14 | FX-R14, ST-R14, UT-RULE-correlation |
| Respond | Isolate, suspend the tree, M15 | M14, M15 | IT-RSP-isolate |
| Educate | Alerts name the destination service and explain why stealers use it; the M15 playbook assumes that whatever the process could read has already left | M11, M15 | Alert text review (§14.6) |

**Residual risk: High.** Exfiltration through services the user also uses (Google Drive,
GitHub, Slack) by processes that look legitimate, DNS over HTTPS built into the malware, and
transfers that finish before the alert.

### T25. Network interception

**Goal.** Redirect or read traffic through hosts-file edits, DNS changes, proxy, PAC or WPAD
hijack, rogue root certificates, evil-twin Wi-Fi, router DNS hijack, or lookalike, homoglyph
and punycode domains.

**ATT&CK.** `T1557` Adversary-in-the-Middle; `T1557.001` Adversary-in-the-Middle: Name Resolution Poisoning and SMB Relay; `T1557.002` Adversary-in-the-Middle: ARP Cache Poisoning; `T1557.004` Adversary-in-the-Middle: Evil Twin; `T1553.004` Subvert Trust Controls: Install Root Certificate; `T1584.002` Compromise Infrastructure: DNS Server; `T1583.001` Acquire Infrastructure: Domains; `T1669` Wi-Fi Networks; `T1659` Content Injection.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Root certificates outside the Microsoft root program flagged, hosts entries reviewed, DNS, proxy, PAC and WPAD settings reviewed, open-network auto-connect off | M3 PC-46, PC-47, PC-48, PC-52 | UT-PC46, UT-PC47, UT-PC48, UT-PC52 |
| Detect | Hosts file, DNS, proxy/PAC or root certificate store changed | R15, M11 | FX-R15, ST-R15, UT-NET-hosts, UT-NET-proxy, UT-NET-rootca |
| Detect | Lookalike, punycode or homoglyph versions of protected domains in DNS queries or download origins | R28 | FX-R28, ST-R28, UT-NET-confusables |
| Detect | New Wi-Fi profiles; a known SSID seen with a weaker security type | M11 | UT-NET-wifi |
| Respond | Restore hosts, proxy and DNS from the journal backup; move a rogue root to the Disallowed store (undo moves it back) | M14 | IT-RSP-hosts, IT-RSP-rootca |
| Educate | Evil twins, punycode, router admin password and DNS check (Guide) | M3 | Content review |

**Residual risk: Low.** HTTPS with certificate validation defeats most interception;
router-level DNS hijacks look like ordinary network changes from the PC.

### T26. Account-level attacks

**Goal.** Take over accounts off the device: phishing and AiTM kits, OAuth consent phishing,
malicious OAuth or GitHub apps, QR-login and device-linking phishing, MFA fatigue, SIM swap,
voicemail-code takeover, credential stuffing, and attacker persistence (forwarding rules, app
passwords, new SSH keys and PATs, recovery changes, linked devices, new 2FA methods).

**ATT&CK.** `T1566.002` Phishing: Spearphishing Link; `T1598.003` Phishing for Information: Spearphishing Link; `T1557` Adversary-in-the-Middle; `T1528` Steal Application Access Token; `T1671` Cloud Application Integration; `T1621` Multi-Factor Authentication Request Generation; `T1111` Multi-Factor Authentication Interception; `T1451` SIM Card Swap (Mobile); `T1110.004` Brute Force: Credential Stuffing; `T1078.004` Valid Accounts: Cloud Accounts; `T1098` Account Manipulation; `T1098.001` Account Manipulation: Additional Cloud Credentials; `T1098.004` Account Manipulation: SSH Authorized Keys; `T1098.005` Account Manipulation: Device Registration; `T1114.003` Email Collection: Email Forwarding Rule; `T1556.006` Modify Authentication Process: Multi-Factor Authentication; `T1697` Steal Application Specific Passwords; `T1539` Steal Web Session Cookie.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Per-service checklists: passkeys and hardware keys, drop SMS 2FA, review sessions, linked devices, OAuth apps, PATs, SSH keys, forwarding rules, app passwords and recovery info; carrier port-out PIN; official links only from a verified data file | M4 | DT-urls, UT-ACC-checklist, UT-ACC-reminders |
| Prevent | Vault metadata for rotation and expiry | M1 | UT-VLT-metadata |
| Detect | Lookalike domains of protected services in DNS | R28 | FX-R28, ST-R28 |
| Respond | M15 steps 3 and 4 from a clean device: sign out, change passwords, verify 2FA and recovery info, remove unknown OAuth apps, SSH keys, PATs, forwarding rules, app passwords and linked devices | M15, M4 | UT-PANIC-resume, DT-urls |
| Educate | AiTM, QR-login phishing, consent phishing, MFA fatigue, SIM swap | M4 | Content review |

**Residual risk: High.** These attacks happen where Warden cannot see; it can only harden,
remind and guide.

### T27. Public leakage

**Goal.** Harvest keys committed to GitHub or pasted into chats, issues, AI tools, screenshots
or logs.

**ATT&CK.** `T1593.003` Search Open Websites/Domains: Code Repositories; `T1213.003` Data from Information Repositories: Code Repositories; `T1552.008` Unsecured Credentials: Chat Messages; `T1552.001` Unsecured Credentials: Credentials In Files; `T1078.004` Valid Accounts: Cloud Accounts.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Scanner over repositories, optionally including git history; `warden scan --staged` for a user-installed pre-commit hook; screenshots with OCR (opt-in) | M2 | UT-DET-tokens, UT-DET-webhook, UT-SCAN-githistory, IT-OCR |
| Prevent | Secrets kept in the vault and injected with `warden run`; Warden's own output redacted, and its panic reports carry no payload | M1 | IT-VLT-run, UT-CORE-redact, UT-CORE-log, PT-CORE-log, UT-CORE-panic |
| Prevent | GitHub secret scanning and push protection (Guide) | M4 | UT-ACC-checklist |
| Detect | A secret found in a commit that a remote-tracking branch contains is marked "assume public" and raised to Critical; GitHub secret scanning alerts on the user's own repositories (Guide) | M2, M4 | UT-SCAN-githistory, UT-ACC-checklist |
| Respond | Treat a leaked key as compromised: rotate first, then clean up history | M2, M15 | UT-SCAN-remediation |
| Educate | Bots scrape public repositories within seconds; deleting the commit is not enough | M2, M4 | Content review |

**Residual risk: Medium.** Pastes into chats, AI tools and issue trackers happen off the PC.

### T28. Crypto-specific attacks

**Goal.** Steal funds through address poisoning, malicious approvals and permits, blind
signing, drainer sites, fake airdrops, fake support asking for seeds, exchange API keys with
withdrawal rights, and SIM swaps on exchange accounts.

**ATT&CK.** `T1657` Financial Theft; `T1566.002` Phishing: Spearphishing Link; `T1566.003` Phishing: Spearphishing via Service; `T1598.003` Phishing for Information: Spearphishing Link; `T1684.001` Social Engineering: Impersonation; `T1583.001` Acquire Infrastructure: Domains; `T1451` SIM Card Swap (Mobile).

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Address fingerprint toast, verified address book, poisoning lookalike warning | M8 | UT-CLIP-address, UT-CLIP-lookalike |
| Prevent | Exchange withdrawal allowlists, API keys without withdrawal rights (vault metadata flag), approval revocation through official pages, hardware wallet with clear signing, separate browser profile | M4, M1 | DT-urls, UT-VLT-metadata |
| Detect | Clipboard address replaced; lookalike drainer domains of protected services | R07, M8, R28 | FX-R07, FX-R28, ST-R07, ST-R28 |
| Respond | M15 step 2: new wallet, move funds, revoke approvals | M15 | UT-PANIC-resume |
| Educate | Blind signing, permits, fake airdrops and "support" asking for seeds | M4, M8 | Content review |

**Residual risk: High.** The decisive step, signing in the wallet, happens where Warden has no
view.

### T29. Ransomware, wipers and missing backups

**Goal.** Encrypt or destroy data and recovery options for ransom or sabotage.

**ATT&CK.** `T1486` Data Encrypted for Impact; `T1490` Inhibit System Recovery; `T1485` Data Destruction; `T1561.001` Disk Wipe: Disk Content Wipe; `T1489` Service Stop; `T1531` Account Access Removal; `T1680` Local Storage Discovery.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | Backups present, including an offline copy (self-attested where it cannot be verified); Controlled Folder Access (audit first); ASR "advanced protection against ransomware"; standard daily account | M3 PC-49, PC-10, PC-12, PC-27 | UT-PC49, UT-PC10, UT-PC12, UT-PC27 |
| Detect | Precursors: first-seen unsigned executables, new persistence, read-then-exfiltrate | R08, R11, R14 | FX-R08, FX-R11, FX-R14 |
| Respond | Isolate to stop spread and exfiltration; M15 restore guidance | M14, M15 | IT-RSP-isolate |
| Educate | 3-2-1 backups with one offline copy | M3 | Content review |

**Residual risk: Medium (High without an offline backup).** Warden does not stop encryption
itself. A rule for recovery inhibition (shadow-copy deletion, `bcdedit` recovery changes) is
proposed as an addition outside R01 to R28 (§15.3).

### T30. Unpatched or unsupported software

**Goal.** Exploit outdated OS feature versions, browsers, wallets, messengers or vulnerable
drivers.

**ATT&CK.** `T1203` Exploitation for Client Execution; `T1068` Exploitation for Privilege Escalation; `T1189` Drive-by Compromise; `T1211` Exploitation for Stealth.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Prevent | OS servicing and ESU status, pending updates, last patch date, app versions against minimum safe versions, vulnerable driver blocklist | M3 PC-01, PC-02, PC-03, PC-40, PC-19 | UT-PC01, UT-PC02, UT-PC03, UT-PC40, UT-PC19, DT-servicing |
| Detect | Vulnerable or unknown driver loaded | R18 | FX-R18 |
| Detect | App version recorded in M9 baselines; versions below the data-file minimum flagged | M9 | UT-INT-version |
| Respond | Guide to update; block the network of a vulnerable app until updated (M14) | M14 | IT-RSP-fwblock |
| Educate | Windows 10 end of support and the upgrade options | M3 | Content review |

**Residual risk: Medium.** Zero-days, and a minimum-version data file that lags because Warden
is offline by default.

### T31. Social engineering and deepfakes

**Goal.** Convince the user to act through voice or video "support", recruiters, investment or
romance scams, using deepfaked audio and video.

**ATT&CK.** `T1684` Social Engineering; `T1684.001` Social Engineering: Impersonation; `T1683.002` Generate Content: Audio-Visual Content; `T1598.004` Phishing for Information: Spearphishing Voice; `T1657` Financial Theft.

| | Control | Implemented by | Tests |
|---|---|---|---|
| Educate | Scenario cards and verification habits: call back on a known number, a family code word, never share codes or seeds, never install software at a caller's request | M4 | Content review |
| Educate | Panic playbook text for "I was scammed" | M15 | Content review |

Technical controls for the follow-on steps live in T02, T06, T07 and T28. By design T31 has no
Prevent, Detect or Respond control.

**Residual risk: High.** Education only.

---

## 7. Detection rule pack

### 7.1 Rules R01 to R28

"Mode N" is the native telemetry mode of §4.4; "Partial" means the rule runs with reduced
coverage there. Base severity can rise or fall through scoring (§8.8). Selftest types are
defined in §7.4.

| Rule | Detects | Threats | Mode S sources | Mode N sources | Mode N | Base severity | Selftest |
|---|---|---|---|---|---|---|---|
| R01 | Browser or Electron app started with remote-debugging, inspect or headless flags by an unexpected parent; higher with a non-default `--user-data-dir` | T10 T12 | Sysmon 1 | 4688, Kernel-Process | Full | High | E2E: an installed Chromium browser (Edge where present) launched with `--headless --remote-debugging-port=0` on an empty temporary profile, then ended; reported as not run when no Chromium browser is installed |
| R02 | Non-browser process reads browser cookie, login, `Local State` or key files | T10 | 4663 or Kernel-File (D3) | Same | Full | High | E2E: helper opens a decoy file registered as a selftest browser store |
| R03 | Non-owner process reads messenger session or wallet data (scope extended in §7.2) | T12 T14 | 4663 or Kernel-File | Same | Full | High; Critical for wallet and vault classes | E2E: helper opens a decoy messenger store |
| R04 | Honeyfile touched | T10 T11 T12 T13 T14 | 4663 or Kernel-File | Same | Full | Critical | E2E: helper reads a selftest honeyfile |
| R05 | `explorer.exe` spawns shells or LOLBins with download cradles, encoded commands or URLs; suspicious `RunMRU` or `TypedPaths` entry | T02 | Sysmon 1, agent HKCU watcher | 4688, Kernel-Process, agent | Full | High | E2E: the shell launches `cmd.exe /d /c rem` with a marker URL through Shell automation, so `explorer.exe` is the parent |
| R06 | Command-like text placed on the clipboard while a browser is in front | T02 | Agent | Agent | Full | Medium | E2E: a helper window registered as a selftest browser places a benign command on the clipboard (the user is told the clipboard will be overwritten) |
| R07 | Copied crypto address silently replaced | T16 | Agent | Agent | Full | Critical | E2E: helper A copies a test address generated at run time, helper B replaces it with a lookalike |
| R08 | First-seen unsigned executable from Temp, AppData, Downloads, archive extraction folders, `C:\Users\Public`, WebDAV or UNC paths | T01 T03 | Sysmon 1 and 29, signature cache, first-seen database | 4688, Kernel-Process, same enrichment | Full | Medium; High with Mark of the Web or archive origin | E2E: a copy of the helper with its certificate table removed runs from a temporary folder |
| R09 | Masquerading: `OriginalFileName` differs from the image name, or system binary names outside System32 | T22 | Sysmon 1 | 4688 plus the PE version resource read by Warden | Full | High | E2E: helper copied as `svchost.exe` into a temporary folder |
| R10 | Defender exclusion added, protection disabled, or Tamper Protection block | T22 | Defender 5001, 5007, 5010, 5012, 5013 | Same | Full | High; Critical for an exclusion of a user-writable path | Replay |
| R11 | New autorun of any kind; higher if unsigned, user-writable, LOLBin or encoded PowerShell | T21 | Sysmon 11, 12, 13, 19 to 21; 4697, 4698, 7045, 106, 5861; M10 diff | Kernel-Registry, agent, M10 diff, same events | Full | Medium | E2E: HKCU Run value pointing at the helper with `--selftest-noop`, removed through the journal |
| R12 | Browser shortcut arguments changed, forced-install extension policy added, new extension with risky permissions | T08 | Sysmon 11 and 13, M9 diff | Kernel-Registry, agent, M9 diff | Full | High | E2E: a decoy shortcut registered as a selftest browser shortcut gains `--load-extension` |
| R13 | Non-allowlisted process contacts Telegram Bot API, Discord webhooks, paste or file-sharing hosts, dead-drop profiles or raw IPs; DNS-tunnelling heuristics | T24 | Sysmon 3 and 22 | DNS-Client and Kernel-Network ETW | Full | High | E2E: helper resolves `selftest.warden.invalid`, matched by a selftest-only entry; no connection is made |
| R14 | Correlation: sensitive-path read, then archive creation or network connection from the same process tree within 60 s | T24 | R02 to R04 plus Sysmon 3 and 11 | Same plus ETW | Full | Critical | E2E: helper reads a decoy store, then writes a `.zip` in its temporary folder |
| R15 | Hosts file, DNS, proxy/PAC or root certificate store changed | T25 | Sysmon 11 and 13, M11 polling | Kernel-Registry, agent, M11 polling | Full | High | E2E: the broker adds and removes a marked comment line in the hosts file through the journal |
| R16 | Remote thread or memory read/write into browsers, messengers, wallets or LSASS by a non-allowlisted process | T10 T18 T22 | Sysmon 8 and 10 | LSASS handle audit only (re-verify) | Partial | High; Critical for LSASS | E2E: helper opens a selftest target process (its own child, registered as a protected class) with `PROCESS_VM_READ` |
| R17 | Credential-store dumping: `reg save` of SAM/SYSTEM/SECURITY, `comsvcs.dll` MiniDump, Credential Manager or Wi-Fi key dumping, hive copies from shadow copies | T18 | Sysmon 1 and 9 | 4688, Kernel-Process | Full except raw disk reads | Critical | E2E: `cmd.exe /d /c rem` followed by a marked dumping command line; nothing executes |
| R18 | Vulnerable or unknown driver loaded | T22 | Sysmon 6, CodeIntegrity | 7045, CodeIntegrity | Partial | High | Replay |
| R19 | UAC-bypass registry hijacks, `cmstp` or auto-elevate abuse | T22 | Sysmon 1, 12, 13 | 4688, Kernel-Registry, agent | Full | High | Replay |
| R20 | Event log cleared | T22 | Security 1102, System 104 | Same | Full | High | E2E: Warden's own `WardenSelftest` log (SC-I05) is cleared, producing System 104 |
| R21 | Wallet or messenger app files (`app.asar`, Discord core module) changed without a signed updater | T15 | Sysmon 11, M9 | Kernel-File, M9 | Full | High | E2E: a decoy app folder registered with a baseline has one file changed |
| R22 | Scripts, LNK or ISO content run from Downloads or mounted images; Office, PDF readers or browsers spawning interpreters | T03 T04 | Sysmon 1 | 4688, Kernel-Process | Full | High | E2E: a marked `.cmd` file in a temporary subfolder of Downloads runs, then the folder is removed |
| R23 | New keyboard HID device connected | T09 | Kernel-PnP, device notifications | Same | Full | High | Replay |
| R24 | First camera or microphone use by a new app (CapabilityAccessManager) | T17 | Consent-store watchers (agent for HKCU, broker for HKLM) | Same | Full | Medium | Opt-in E2E with `--include-devices` (helper opens the microphone briefly and reads nothing); replay otherwise |
| R25 | Remote-access tool installed or started; inbound RDP or remote session | T07 | Sysmon 1, 7045, 4697, 4624 type 10, TerminalServices | 4688 and the same events | Full | High | E2E: helper copied under a DT-rmm image name runs and exits |
| R26 | Unsigned DLL loaded by a process running from a user-writable folder | T01 | Sysmon 7 | Kernel-Process image load plus signature cache | Full (higher CPU) | Medium | E2E: a copy of the helper in a temporary folder loads a copy of the selftest DLL with its certificate table removed |
| R27 | Warden service or agent stopped; its binaries, config or rules modified; Sysmon unloaded or reconfigured | T23 | System 7036 and 7040, heartbeat, HMAC checks, Sysmon 4 and 16 | Same without Sysmon | Full | Critical | E2E: agent heartbeat paused with a shortened selftest threshold |
| R28 | Lookalike, punycode or homoglyph domains of a protected-domain list in DNS queries or download origins | T25 T26 T28 | Sysmon 22, `Zone.Identifier` `HostUrl` | DNS-Client ETW, agent Mark-of-the-Web read | Full | High | E2E: helper resolves a lookalike of a selftest-only protected domain under `.invalid` |

### 7.2 Scope notes for approval

The rule table in CLAUDE.md §6 is kept as written. These extensions give every M6 path class a
rule ID; they need the owner's approval together with this package:

- **R03** covers every non-browser sensitive class in the M6 path list: messenger sessions,
  wallets, developer and cloud credentials (T13), Windows credential folders (T18),
  password-manager stores (T19) and Warden's own vault (T23). Severity follows the class.
- **R06** also fires when a messenger (Discord, Telegram, Slack, WhatsApp) is in front, since
  lures arrive there too (T06).
- **R08** gains scoring modifiers for timestomped executables (Sysmon 2) and executable content
  in alternate data streams (Sysmon 15), which T22 needs.
- **R13** includes DNS-tunnelling heuristics (M11).
- **R21** treats password managers (KeePass triggers and plugins) as protected apps (T19).

### 7.3 Allowlisting and learning mode

**Allowlist entry** (`allowlist.toml`, HMAC protected):

```toml
[[entry]]
id = "AL-0042"
publisher = "Example Software Ltd"        # normalised Authenticode leaf subject
path = 'C:\Program Files\Example\tool.exe' # exact path, or a prefix under a protected directory
parent = 'C:\Windows\explorer.exe'        # optional, same matching rules
rules = ["R02", "R13"]                    # scope; "*" is not allowed
source = "user"                           # builtin | owner-app | user | learning
created = 2026-12-14T10:00:00Z
```

- A match requires a valid Authenticode chain to a trusted root and the publisher named in the
  entry. Revocation is checked from the local cache only, so signature checks never make
  Warden contact the network.
- **Learning mode:** for 7 days after install, alerts are recorded but not shown, except R04,
  R07, R14, R17 and R27, which always notify. At the end, the review screen proposes entries
  only for signed binaries outside user-writable paths, one by one for the user to accept.
  Unsigned binaries and anything in a user-writable path are never proposed (CLAUDE.md §5.4).
- **Owner-app entries** (D16) come from the sensitive-path data file, are reviewed per release
  and require signature, publisher, image name, install-path pattern and an intact M9 baseline.
  The same mechanism covers per-user installs of OneDrive and other sync clients that must read
  honeyfile folders.
- Built-in readers: Microsoft Defender, Windows Search, and backup and sync clients the user
  confirms.

### 7.4 Selftest

`warden selftest [--rule Rnn] [--include-devices] [--json]` runs benign simulations and reports
coverage per rule and per threat ID.

- **E2E** simulations exercise the real pipeline: telemetry, normalisation, enrichment, rule,
  alert. Decoy stores, honeyfiles, shortcuts and app folders are created in a temporary
  directory, registered as selftest-only path classes for the run, and removed through the
  journal at the end. No simulation reads, copies or opens real user data; the only user-visible
  side effects are the overwritten clipboard (R06, R07, announced first) and a short-lived
  headless browser process that opens no window (R01).
- **Replay** simulations (R10, R18, R19, R23, and R24 without `--include-devices`) inject the
  rule's recorded fixture events at the normalisation stage. Injection is an E-class IPC
  operation (§10.5), and selftest events never trigger automatic responses or user toasts.
- Each simulation carries a nonce in its command line, file name or registry value; the
  selftest waits up to 30 s for the alert with that nonce, then records pass, fail and latency.
- R13 and R28 resolve names under `.invalid`; those DNS queries leave the PC like any lookup
  but carry no user data.

---

## 8. Rule format specification

### 8.1 Files and packs

- Rules are YAML 1.2, UTF-8, one rule per document; a file may hold several documents separated
  by `---`. Extension `.yml`.
- A pack is a directory with `pack.toml` (name, version, minimum Warden version, list of files
  with SHA-256), the rule files and `fixtures/`. On disk the pack is HMAC protected (§4.7); from
  Phase 4 it is also minisign-signed.
- The loader rejects a whole pack if any rule fails to parse or validate; it never runs a
  partial pack silently. The last valid pack stays active and R27 reports the failure.

### 8.2 Rule document

Supported Sigma keys: `title` (required), `id` (UUID, required), `name` (required when a
correlation refers to the rule), `status`, `description`, `references`, `author`, `date`,
`modified`, `tags`, `logsource` (required), `detection` (required), `falsepositives`, `level`
(required). `fields` is accepted and ignored. Any other top-level key except `warden` is a load
error.

ATT&CK tags use Sigma's form (`attack.t1204.002`) and are checked against the pinned ATT&CK
release at build time. Threat IDs use `warden.t01` to `warden.t31`.

The `warden` block:

| Key | Type | Required | Meaning |
|---|---|---|---|
| `rule` | string `R` + two or more digits | Yes, unless correlation-only | Stable Warden rule ID |
| `threats` | list of `T01` to `T31` | Yes | Catalog threats the rule covers |
| `explanation` | string | Yes | Plain-language "what happened and why it matters"; may use `{Field}` placeholders, filled with redacted values |
| `action` | string | Yes | What the user should do |
| `score` | list of `{if: {Field: value}, add: int}` | No | Scoring modifiers, −50 to +50 each |
| `response` | list from `suspend_tree`, `kill_tree`, `block_network`, `quarantine_file`, `disable_autorun`, `defender_scan`, `isolate_network`, `disable_device`, `end_remote_session`, `lock_vault` | No | Actions offered in the alert |
| `auto_response` | bool | No, default false | Whether the user may enable automatic response; only allowed with `level: critical` |
| `modes` | list of `S`, `N` | Yes | Telemetry modes where the rule is valid |
| `sysmon` | map: `events` (list of IDs) and `include` filters | Mode S rules | Feeds the Sysmon config generator (§8.7) |
| `fixtures` | path | Yes | Directory with `tp_*.json` and `fp_*.json` |
| `selftest` | `e2e`, `replay`, `e2e_optin` | Yes | Selftest type (§7.4) |
| `correlation_only` | bool | No | Rule feeds correlations and never alerts by itself |

### 8.3 Field taxonomy

Field names follow Sysmon so that Sigma rules port with few changes; Warden adds enrichment
fields. Native-mode sources are mapped onto the same names.

| Field | Type | Meaning |
|---|---|---|
| `Image`, `ParentImage` | path | Process image paths |
| `CommandLine`, `ParentCommandLine` | string | Redacted command lines (D14) |
| `OriginalFileName`, `Company`, `Product` | string | PE version resource |
| `User`, `IntegrityLevel` | string | Token user and integrity level |
| `ProcessGuid`, `ParentProcessGuid` | GUID | Sysmon GUIDs, or Warden-synthesised in Mode N |
| `ProcessTreeId` | string | Stable ID of the tree rooted at the first non-shell ancestor |
| `TargetFilename` | path | File created or read |
| `TargetObject`, `Details` | string | Registry key and value data (redacted) |
| `ImageLoaded` | path | DLL or driver loaded |
| `SourceImage`, `TargetImage`, `GrantedAccess`, `CallTrace` | mixed | Process access (Sysmon 10) |
| `DestinationIp`, `DestinationPort`, `DestinationHostname` | mixed | Network connection |
| `QueryName`, `QueryStatus` | string | DNS query |
| `Signed`, `SignatureValid`, `Signer` | bool, bool, string | Authenticode result for the image or loaded file |
| `FirstSeen` | bool | Image hash not seen on this PC in the last 90 days |
| `Motw`, `MotwZoneId`, `MotwHostUrl` | bool, int, string | Mark of the Web; `HostUrl` without query or fragment |
| `UserWritablePath` | bool | Image path is writable by a non-administrator |
| `SensitiveClass` | enum | `browser_cookies`, `browser_logins`, `browser_keys`, `messenger_session`, `wallet_extension`, `wallet_desktop`, `dev_credentials`, `windows_credentials`, `password_manager`, `warden_vault`, `honeyfile`, or a selftest class |
| `OwnerApp` | bool | Reader matches the owner app of the store (D16) |
| `Allowlisted` | bool | Matches an allowlist entry in scope for this rule |
| `ForegroundClass`, `ClipboardKind`, `ClipboardChain` | enum | Clipboard guard context (M8) |
| `DeviceClass`, `DeviceInstanceId` | string | Device arrival (M13) |
| `Capability`, `CapabilityApp` | string | Camera or microphone use (R24) |
| `HoneyfileId` | string | Which honeyfile was touched |
| `Selftest`, `Nonce` | bool, string | Selftest tagging |

### 8.4 Detection semantics

- A search identifier is a map (all field conditions must match) or a list of maps (any map
  matches).
- A field condition is `Field|modifier|modifier: value` or a list of values (any value
  matches; with `all`, every value must match).
- Strings compare case-insensitively by default, with Sigma wildcards `*` and `?` and backslash
  escaping. `null` matches a missing or empty field.
- Supported modifiers: `contains`, `startswith`, `endswith`, `all`, `re`, `cased`, `windash`,
  `base64offset` (with `contains`), `exists`, `cidr`, `lt`, `lte`, `gt`, `gte`.
- `re` uses the Rust `regex` crate, which matches in linear time; look-around and
  back-references do not compile, so a rule cannot introduce catastrophic backtracking.
- Unsupported Sigma features are load errors, never ignored: keyword lists, `near`, aggregation
  pipes in `condition`, `expand` and placeholders, unknown modifiers.
- Limits enforced by the parser: 64 search identifiers per rule, 256 values per field
  condition, condition depth 16, rule document 256 KiB, compiled regex 1 MiB.

Condition grammar (precedence `not` > `and` > `or`):

```text
condition  = or_expr ;
or_expr    = and_expr , { "or" , and_expr } ;
and_expr   = unary , { "and" , unary } ;
unary      = [ "not" ] , atom ;
atom       = identifier | quantifier | "(" , or_expr , ")" ;
quantifier = ( "1" | "all" ) , "of" , ( pattern | "them" ) ;
pattern    = identifier prefix followed by "*" ;
```

### 8.5 Log source categories

| `logsource.category` | Mode S | Mode N |
|---|---|---|
| `process_creation` | Sysmon 1 | 4688, Kernel-Process |
| `network_connection` | Sysmon 3 | Kernel-Network |
| `dns_query` | Sysmon 22 | DNS-Client |
| `image_load` | Sysmon 7 | Kernel-Process image load |
| `driver_load` | Sysmon 6 | 7045, CodeIntegrity |
| `create_remote_thread`, `process_access` | Sysmon 8, 10 | Not available |
| `file_event` | Sysmon 11, 29 | Kernel-File create, agent watchers |
| `file_access` | 4663 or Kernel-File | Same |
| `registry_event` | Sysmon 12 to 14 | Kernel-Registry, agent HKCU watcher |
| `create_stream_hash` | Sysmon 15 | Agent MOTW read |
| `sysmon_status` | Sysmon 4, 16 | Not applicable |
| `wmi_event` | Sysmon 19 to 21, WMI-Activity 5861 | WMI-Activity 5861 |
| `windows` with `service: security`, `system`, `defender`, `taskscheduler`, `powershell`, `codeintegrity`, `firewall`, `terminalservices` | Event Log | Event Log |
| `clipboard`, `device`, `capability_access`, `honeyfile_access`, `autorun_diff`, `app_integrity_diff`, `network_settings`, `warden_health` | Warden collectors | Same |

### 8.6 Correlation rules

Correlations follow the Sigma correlation format with these types: `temporal_ordered`,
`temporal`, `event_count` (with `condition: {gte: N}`) and `value_count`. Group-by fields come
from the taxonomy; `timespan` is at most 24 h.

```yaml
title: Sensitive store read, then archive or network activity
id: 3d071697-3ae0-4d4c-829a-4af748ce5109
correlation:
  type: temporal_ordered
  rules:
    - warden_sensitive_read
    - warden_archive_or_network
  group-by:
    - ProcessTreeId
  timespan: 60s
level: critical
tags:
  - attack.t1560.001
  - attack.t1041
  - warden.t24
warden:
  rule: R14
  threats: [T24]
  explanation: >-
    {Image} read {SensitiveClass} data and then created an archive or opened a network
    connection within a minute. This is how stealers package and send stolen data.
  action: >-
    Isolate the network now, then follow the panic playbook.
  response: [isolate_network, suspend_tree]
  auto_response: true
  modes: [S, N]
  fixtures: fixtures/R14
  selftest: e2e
```

Open correlation windows are bounded (10,000, least recently used evicted). Eviction under
pressure raises a `warden_health` event, because an attacker could try to flood the engine.

### 8.7 Sysmon requirements

A rule's `warden.sysmon` block names the events it needs and include filters in Sysmon's own
vocabulary (`is`, `contains`, `begin with`, `end with`, `image`). The generator merges all
blocks into one config with `RuleGroup` sections per event and keeps a map from each filter to
the rules that asked for it. Event IDs 23 and 24 are rejected when the rule is parsed, and the
generated XML is checked again before the broker applies it.

### 8.8 Scoring, deduplication and rate limiting

- Base score from `level`: informational 10, low 25, medium 50, high 75, critical 90.
- Rule modifiers (`warden.score`) and global modifiers: unsigned image +10, first-seen +10,
  Mark of the Web +10, user-writable path +10. The score is clamped to 0 to 100.
- Bands: below 40 low, 40 to 69 medium, 70 to 89 high, 90 and above critical.
- Deduplication key: rule, image hash (or path), target object and user, within 10 minutes; a
  repeat increments a counter on the open alert.
- Rate limit: 20 notifications per rule per hour, then one summary per hour; at most 6 toasts
  per minute overall. Critical alerts are never dropped, only grouped.

### 8.9 Fixtures

- `fixtures/Rnn/tp_<case>.json` and `fp_<case>.json` each hold a JSON array of normalised events
  (taxonomy fields), captured from real event shapes on the VM matrix and scrubbed: no real user
  names, host names, tokens or keys. Token-shaped values are generated at test time.
- A TP fixture asserts an alert from the rule with at least the stated band; an FP fixture
  asserts no alert. A rule without at least one TP and one FP fixture fails the build.

### 8.10 Complete example

```yaml
title: First-seen unsigned executable from a download or extraction location
id: 0d996dac-e7a5-407a-805a-24b8b7a41381
name: warden_r08_first_seen_unsigned
status: experimental
description: >-
  An unsigned executable that has never run on this PC started from a folder where
  downloads and extracted archives land.
author: Warden
date: 2026-12-14
tags:
  - attack.t1204.002
  - warden.t01
  - warden.t03
logsource:
  category: process_creation
  product: windows
detection:
  loc_user:
    Image|contains:
      - '\Downloads\'
      - '\AppData\Local\Temp\'
      - '\AppData\Roaming\'
      - '\Users\Public\'
  loc_unc:
    Image|startswith: '\\'
  unknown:
    Signed: false
    FirstSeen: true
  condition: 1 of loc_* and unknown
falsepositives:
  - Portable tools the user runs from Downloads for the first time
level: medium
warden:
  rule: R08
  threats: [T01, T03]
  explanation: >-
    A program that is not digitally signed and has never run on this PC started
    from {Image}. Stealers usually arrive like this, disguised as cracks, cheats
    or installers.
  action: >-
    If you did not mean to run it, suspend it now and quarantine the file.
  score:
    - if: {Motw: true}
      add: 15
  response: [suspend_tree, quarantine_file, block_network, defender_scan]
  modes: [S, N]
  sysmon:
    events: [1, 29]
  fixtures: fixtures/R08
  selftest: e2e
```

---

## 9. Vault format specification

### 9.1 Goals

- **Confidentiality at rest:** a stolen vault file costs the attacker one Argon2id evaluation
  (at least 0.5 s and 64 MiB on the owner's PC) per password guess.
- **Integrity:** any change to any byte of the file is detected before a single entry is used.
- **Rollback detection:** an older copy put back in place is noticed.
- **No plaintext on disk** and the shortest practical plaintext lifetime in memory.
- **Versioned and documented**, so a future Warden or an independent tool can read it.
- **Never DPAPI alone** (CLAUDE.md §6 M1): every keyslot needs the master password or a Windows
  Hello gesture; nothing is unwrapped by the user's logon alone.

### 9.2 Key hierarchy

```mermaid
flowchart TD
  PW["Master password"] --> A2["Argon2id<br/>salt 32 bytes, m, t, p from the keyslot"]
  A2 --> K1["KEK password, 32 bytes"]
  HG["Windows Hello user gesture"] --> HO["Hello key operation<br/>method chosen in D7"]
  HO --> HK["HKDF-SHA256"]
  HK --> K2["KEK Hello, 32 bytes"]
  K1 -->|"XChaCha20-Poly1305 unwrap"| VMK["Vault master key<br/>32 random bytes"]
  K2 -->|"XChaCha20-Poly1305 unwrap"| VMK
  VMK -->|"XChaCha20-Poly1305<br/>AAD is the whole header"| PL["Payload<br/>entries, metadata, address book"]
```

### 9.3 File layout

All integers are little-endian. The file is the header followed by the payload ciphertext;
its length MUST equal `header_len + payload_len` exactly.

**Header**

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 8 | `magic` | `57 52 44 4E 56 4C 54 00` (`WRDNVLT\0`) |
| 8 | 2 | `format_version` | 1; readers reject any other value |
| 10 | 2 | `flags` | Bit 0: backup copy. Other bits MUST be 0 |
| 12 | 4 | `header_len` | Header size including keyslots, 212 (one password slot) to 4,096 |
| 16 | 16 | `vault_id` | Random, fixed for the vault's life |
| 32 | 8 | `generation` | Incremented on every write (§9.5) |
| 40 | 8 | `created_at` | Unix seconds |
| 48 | 1 | `kdf_id` | 1 = Argon2id, version 0x13 |
| 49 | 1 | `aead_id` | 1 = XChaCha20-Poly1305 |
| 50 | 1 | `keyslot_count` | 1 to 8, at least one password keyslot |
| 51 | 1 | reserved | 0 |
| 52 | 24 | `payload_nonce` | Random per write |
| 76 | 8 | `payload_len` | Ciphertext length including the 16-byte tag, at most 16 MiB + 16 |
| 84 | variable | keyslots | `keyslot_count` slots, back to back |

Every keyslot starts with `type` (u8), a reserved byte (0) and `slot_len` (u16, the slot's
total size). Password keyslots come before Windows Hello keyslots, so a backup can drop the
Hello keyslots without moving a password keyslot (each wrap is bound to its index).

**Password keyslot (type 1, 128 bytes)**

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 1 | `type` | 1 |
| 1 | 1 | reserved | 0 |
| 2 | 2 | `slot_len` | 128 |
| 4 | 4 | `m_cost_kib` | 65,536 to 2,097,152 (64 MiB to 2 GiB) |
| 8 | 4 | `t_cost` | 3 to 64 |
| 12 | 4 | `p_cost` | 1 to 16 |
| 16 | 32 | `salt` | Random |
| 48 | 24 | `wrap_nonce` | Random per wrap |
| 72 | 48 | `wrapped_vmk` | 32-byte VMK plus 16-byte tag |
| 120 | 8 | reserved | 0 |

The parameter bounds are checked **before** Argon2id runs, so a tampered slot cannot make
unlock consume unbounded memory or time.

**Windows Hello keyslot (type 2, at most 512 bytes)**

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 1 | `type` | 2 |
| 1 | 1 | reserved | 0 |
| 2 | 2 | `slot_len` | 128 + `blob_len` |
| 4 | 1 | `method` | 1 = KeyCredential signature over a challenge; 2 = Passport KSP decryption (D7) |
| 5 | 1 | `slot_flags` | Bit 0: key was TPM-backed at enrolment |
| 6 | 2 | `blob_len` | At most 384 |
| 8 | 16 | `credential_id` | Random; the Hello key name is `Warden.Vault.<vault_id hex>.<credential_id hex>` |
| 24 | 32 | `hkdf_salt` | Random |
| 56 | 24 | `wrap_nonce` | Random per wrap |
| 80 | 48 | `wrapped_vmk` | 32-byte VMK plus 16-byte tag |
| 128 | `blob_len` | `method_blob` | Method 1: the 32-byte challenge. Method 2: the RSA-OAEP ciphertext of a 32-byte secret |

**Key derivation and wrapping**

- Password: `KEK = Argon2id(password, salt, m_cost_kib, t_cost, p_cost, 32)`. The password is
  the UTF-8 encoding of what the user typed, without Unicode normalisation in version 1 (adding
  NFC would need another crate; noted as a known edge case in §15).
- Hello method 1: `KEK = HKDF-SHA256(ikm = signature over challenge, salt = hkdf_salt,
  info = "WRDN-HELLO-1" || vault_id || credential_id)`. Only valid if the Phase 1 prototype
  proves the signature deterministic for the same key and challenge.
- Hello method 2: `KEK = HKDF-SHA256(ikm = decrypted secret, salt = hkdf_salt,
  info = "WRDN-HELLO-2" || vault_id || credential_id)`.
- Wrapping: `wrapped_vmk = XChaCha20-Poly1305(KEK, wrap_nonce, VMK, aad)` where
  `aad = "WRDN-KS" || format_version (u16) || vault_id || slot_index (u8) || slot bytes 0 to 47`
  for a password slot (type through salt) or `0 to 55` for a Hello slot (type through
  `hkdf_salt`). This binds each slot to its vault, its position and its parameters.
- Payload: `ciphertext = XChaCha20-Poly1305(VMK, payload_nonce, plaintext, aad = header bytes
  0 to header_len - 1)`. Because the whole header is authenticated, changing any parameter,
  slot or counter breaks decryption.

### 9.4 Payload

The plaintext is a sequence of TLV records after an 8-byte preamble, padded with zero bytes to
a multiple of 4,096 bytes so the file size reveals little about the number and size of entries.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `WPL1` |
| 4 | 4 | Record count |
| 8 | variable | Records: `tag` (u16), `len` (u32), `value` |

Top-level records: `0x0001` entry, `0x0002` address-book item, `0x0003` vault settings. Each
holds nested TLVs:

| Entry tag | Field | Type and limit |
|---|---|---|
| 0x01 | `entry_id` | 16 bytes |
| 0x02 | `name` | UTF-8, at most 256 bytes |
| 0x03 | `kind` | u8: API key, token, password, SSH key, seed phrase, private key, note, other |
| 0x04 | `secret` | Bytes, at most 1 MiB; held in zeroizing buffers only |
| 0x05 | `service` | UTF-8 |
| 0x06 | `scope` | UTF-8 |
| 0x07 | `expires_at` | u64 Unix seconds |
| 0x08 | `ip_restricted` | Bool |
| 0x09 | `rotation_url` | UTF-8, `https` only |
| 0x0A | `last_rotated` | u64 |
| 0x0B | `present_on_pc` | Bool |
| 0x0C | `found_path` | UTF-8 path where the scanner found the plaintext; repeatable, at most 32 |
| 0x0D | `created_at` | u64 |
| 0x0E | `updated_at` | u64 |
| 0x0F | `withdrawal_rights` | u8: unknown, none, yes (exchange API keys) |

Nested fields use the same `tag` (u16), `len` (u32), `value` encoding. Integers are
little-endian `u64`, booleans one byte (0 or 1) and enumerations one byte: `kind` 1 API key,
2 token, 3 password, 4 SSH key, 5 seed phrase, 6 private key, 7 note, 8 other;
`withdrawal_rights` 0 unknown, 1 none, 2 yes. An entry needs `entry_id` (unique in the vault),
`name`, `kind` and `secret`. Address-book items hold `chain` (0x01), `address` (0x02) and
`label` (0x03, optional); M8 uses them while the vault is unlocked. Vault settings hold
`idle_lock_minutes` (0x01, u8, 1 to 60). Unknown tags at any level are preserved byte for
byte when the vault is rewritten. Within a record a tag appears at most once (`found_path`
excepted); top-level records repeat. Limits: 16 MiB payload, 10,000 records, 65,536 bytes for
UTF-8 fields other than `name`.

The parser is hand-written rather than derived with serde so that secret values go straight
into zeroizing buffers without intermediate copies. It is fuzzed (FZ-vault) and
property-tested (PT-VLT-format).

### 9.5 Operations

- **Create.** Generate the VMK, salts and nonces from the OS CSPRNG (`OsRng` through the AEAD
  crate). Calibrate Argon2id: `p = 4` (lanes run in sequence on fewer cores), `m` the largest
  of 64, 128 or 256 MiB that is at most an eighth of physical RAM, then raise `t` from 3 until
  one derivation takes at least 0.5 s. The floor is RFC 9106's second recommendation (64 MiB,
  `t = 3`, `p = 4`).
- **Unlock.** Validate all header and slot bounds, try the password slots (or the Hello slot),
  unwrap the VMK, decrypt the payload with the header as AAD, parse. A wrong password and a
  damaged slot give the same error; a failure after a successful unwrap is reported as tampering.
- **Throttle.** Failed unlocks wait 1 s, then double up to 5 minutes; the counter lives in the
  agent and in the broker's per-user state so restarting the agent does not reset it.
- **Write.** Serialise and pad, take a new nonce, increment `generation`, encrypt, write to a
  temporary file in the vault directory created with the owner-only ACL, flush it, then
  `ReplaceFile` onto `vault.wdv` with `vault.wdv.bak` as the backup. Never a temporary file in
  `%TEMP%`.
- **Anti-rollback.** After each write the agent reports `(vault_id, generation)` to the broker,
  which keeps the highest value per user in SYSTEM-only state. An unlock that finds a lower
  generation warns the user ("this vault is older than the last version Warden saw") and asks
  before continuing, which allows a deliberate restore from backup.
- **Change password** re-wraps the VMK under a new salt in the slot that unlocked the vault.
- **Rotate key** (owner's decision, 2026-12-14) generates a new VMK and asks again for the
  secret of every unlock method. Each password slot whose password is given is first opened
  with it, which proves the password was typed correctly, then re-wrapped under the new VMK
  with a fresh salt and nonce. A slot whose secret is not given is removed, and the result
  lists what was kept and removed; nothing changes unless at least one password slot is kept.
  Hello slots are removed until Hello unlock exists (D7) and are then re-wrapped the same way
  after a fresh user-presence check. The next write re-encrypts the payload under the new VMK.
  Copies and backups written before the rotation still open with the old VMK, so the agent
  asks for a new backup and for the old copies to be deleted.
- **Backup** writes a copy with flag bit 0 set and the Hello slots removed (Hello keys are bound
  to this device), optionally with a separate backup password slot.
- **Hello enrolment** happens only after a password unlock. A Hello slot whose key no longer
  exists (after a PIN reset) is skipped and removed at the next password unlock.

### 9.6 Memory and output handling

- The VMK and the decrypted payload live in a locked region provided by `warden-sys`
  (`VirtualLock`, registered with `WerRegisterExcludedMemoryBlock`), zeroized on lock and drop.
- A secret leaves that region only as a `secrecy` copy for one use (clipboard, child
  environment, reveal on screen) and is zeroized when that use ends. These short copies are on
  the ordinary heap and can be paged out (§15).
- Secret-bearing types print `[REDACTED]` through `Debug` and `Display`; the UI shows first 4
  and last 2 characters until the user reveals a value.
- **Auto-lock** on session lock, suspend, idle (default 5 minutes, 1 to 60 configurable) and
  agent exit.
- **Clipboard** copies follow T16; the clear after 20 s happens only if the clipboard sequence
  number is unchanged, so Warden never erases something the user copied later.
- **`warden run --env KEY=vault:name -- <cmd>`** builds the child's environment block with the
  secret, starts the child, then zeroizes the block. Secrets never appear on a command line.
  The child, and any same-user process that can read the child's memory, can still read them.

### 9.7 Tests

UT-VLT-roundtrip, UT-VLT-wrongpw, UT-VLT-tamper (every single-byte change of header and
payload fails), UT-VLT-rollback, UT-VLT-rotate (new VMK; each given password keeps its slot,
a mistyped one changes nothing), UT-VLT-limits, UT-VLT-unknowntags (preserved on rewrite),
UT-VLT-calibration (with a mock clock), PT-VLT-format (random vaults round-trip; random
mutations never panic), FZ-vault, IT-VLT-lock, IT-VLT-wda, IT-VLT-clipboard, IT-VLT-run,
MT-hello (manual, VM matrix).

---

## 10. IPC specification

### 10.1 Endpoints

| Pipe | Server | Clients | DACL (besides SYSTEM full control) | Purpose |
|---|---|---|---|---|
| `\\.\pipe\Warden.Control.<SessionId>` | Broker | Agent and CLI in that session | Logon SID of the session and Administrators (for over-the-shoulder elevation, which runs under another logon session): read and write, no `FILE_CREATE_PIPE_INSTANCE`; `NETWORK` (S-1-5-2): deny all | R, P and E operations (§10.5) |
| `\\.\pipe\Warden.Events.<SessionId>` | Collector | Agent in that session | Collector service SID full; logon SID of the session: read and write; `NETWORK`: deny all | Agent events in, alerts out |
| `\\.\pipe\Warden.Internal` | Broker | Collector | `NT SERVICE\WardenCollector`: read and write; `NETWORK`: deny all | Automatic responses, health, verified config |
| `\\.\pipe\Warden.Vault.<SessionId>` | Agent | CLI of the same user | Logon SID of the session: read and write; `NETWORK`: deny all | Vault operations |

The broker creates and removes the per-session pipes on session logon and logoff
notifications. Every pipe is created with `PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE |
PIPE_REJECT_REMOTE_CLIENTS`, 64 KiB buffers and at most 4 instances; the first instance also
uses `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a squatted name makes startup fail closed and raise R27.

### 10.2 Connection

**Client side**

1. Open the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`: the server can
   identify the client but never act as it.
2. Switch to message read mode.
3. Verify the server: `GetNamedPipeServerProcessId`, then the image path (the expected Warden
   binary under `%ProgramFiles%\Warden`), the Authenticode signer (same publisher as the
   client) and, for broker and collector pipes, that the PID equals the service PID reported by
   the Service Control Manager.
4. Send `Hello` with the supported protocol versions.

**Server side**

1. `GetNamedPipeClientProcessId` and `GetNamedPipeClientSessionId`; open the client process
   at once with `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` and record its creation time,
   so a recycled PID cannot impersonate it later.
2. Check the client image path and signer as above, and that its session matches the pipe.
3. `ImpersonateNamedPipeClient`, open the thread token at identification level, read the user
   SID, logon SID, integrity level, elevation type and Administrators group state, then
   `RevertToSelf` immediately. Anonymous clients are rejected.
4. Bind the connection to that identity. Before each E-class operation the server checks that
   the same process (PID and creation time) is still connected.
5. Limits: one request in flight per connection, 5 s to receive a frame, idle close after
   5 minutes, 4 connections per session.

The image and signer checks keep casual clients out but are not a security boundary against
same-user malware, which can inject into a genuine Warden client (TB3). The boundary is the
operation classes of §10.5.

### 10.3 Frame

All integers are little-endian. The codec lives in `warden-core` (`ipc` module), so the broker,
the agent and the CLI share one implementation that is tested and fuzzed on any host.

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 4 | `magic` | `WDN1` |
| 4 | 2 | `version` | Negotiated in `Hello`; 1 for this specification. `Hello` and its reply always use 1 |
| 6 | 2 | `opcode` | From §10.5 |
| 8 | 4 | `request_id` | Chosen by the client, echoed in the response |
| 12 | 2 | `flags` | Exactly one of `0x0000` request, `0x0001` response, `0x0003` error reply (response and error), `0x0004` server push |
| 14 | 2 | reserved | 0 |
| 16 | 4 | `payload_len` | At most 65,516 so the frame fits 64 KiB |
| 20 | `payload_len` | payload | TLV |

Each frame is exactly one pipe message. The decoder checks, in this order: a message size of
20 to 65,536 bytes; that the size equals `20 + payload_len`, so a message of the wrong size is
rejected before any other field is interpreted; then magic, version, flags, the reserved field,
and that the opcode is in §10.5. A server that receives a frame failing these checks, or a
client frame that is not a request, closes the connection without a reply, because the reply
could not be matched to a request reliably. A push frame carries the `request_id` of the
`Subscribe` request that opened the stream.

**TLV payload:** records of `tag` (u16), `len` (u16), `value`. Value types are fixed per tag:
u8, u16, u32 and u64 in exactly 1, 2, 4 and 8 bytes, bool in one byte (0 or 1), UTF-8 string
(validated, no NUL, per-tag maximum), bytes (per-tag maximum), 16-byte ID. Tags MUST be strictly
ascending, which rejects duplicates and gives one canonical encoding. Requests with unknown tags
are rejected; responses with unknown tags are accepted so newer servers can add fields. The
decoder checks every record it passes, including the ones it skips.

**`Hello`:** the request carries `min_version` (tag 1, u16) and `max_version` (tag 2, u16),
with `min_version` at least 1 and not above `max_version`; the reply carries `version`
(tag 1, u16), the highest version both sides speak. A request other than `Hello` before a
successful `Hello`, and a second `Hello`, get `protocol.out_of_sequence`.

**Errors** carry a numeric code (tag 1, u16) and a fixed message key (tag 2, 1 to 64 bytes of
`a-z`, `0-9`, `.` and `_`), never free text or input echoes. A client keeps the number and key
of a code it does not know. The connection-level codes are below; operation-specific codes are
added with their operations.

| Code | Key | Meaning |
|---|---|---|
| 1 | `request.malformed` | The payload does not follow the operation's schema |
| 2 | `protocol.unsupported_version` | No protocol version in common |
| 3 | `protocol.out_of_sequence` | `Hello` must be the first request on a connection, and only the first |
| 4 | `operation.wrong_endpoint` | The operation is not served on this pipe |
| 5 | `operation.elevation_required` | An E-class operation from a client without an elevated token |
| 6 | `server.internal` | The server failed; the details are in its own log |

### 10.4 Paths and handles

IPC never carries a path that the broker then opens. Objects are named by Warden IDs (alert,
change, quarantine item, honeyfile). The two operations that concern a user-chosen file
(`ProtectPath`, `DefenderScanFile`) work by handle:

1. The client opens the file or directory with `FILE_READ_ATTRIBUTES | READ_CONTROL` and
   `FILE_FLAG_OPEN_REPARSE_POINT` (plus `FILE_FLAG_BACKUP_SEMANTICS` for directories) and sends
   the handle value.
2. The broker opens the verified client process (same PID and creation time) with
   `PROCESS_DUP_HANDLE`, duplicates the handle and rejects it unless `GetFileType` reports a
   disk file, so a handle to any other kind of object is refused.
3. On the duplicated handle it checks: not a reparse point (`FileAttributeTagInfo`), local
   fixed volume, final path (`GetFinalPathNameByHandleW`) inside the client user's profile and
   outside Warden's own directories.
4. It reopens the same object by file ID (`OpenFileById` on that volume) with the access it
   needs, compares the file ID once more, and acts only on that handle.

Quarantine works the same way from the collector's record: volume serial number, file ID, path
and SHA-256 captured at detection. The broker opens by file ID, confirms path and hash, and
only then moves the file.

### 10.5 Operation classes

- **R (read):** any verified client of the session.
- **P (protective):** any verified client of the session. Every P operation either acts on an
  object created by Warden (an alert), only adds protection, or changes a per-user privacy
  choice that does not weaken local protection.
- **E (elevated):** the client token MUST be elevated (`TokenElevationTypeFull` with
  Administrators enabled). Only the CLI started through UAC holds such a token; the agent never
  does. These operations weaken protection, change system configuration or undo changes, so the
  UAC prompt on the secure desktop is the consent step that same-user malware cannot click.

| Opcode | Name | Class | Notes |
|---|---|---|---|
| 0x0001 | `Hello` | All | Version negotiation |
| 0x0010 | `GetStatus` | R | Services, mode, protection state |
| 0x0011 | `ListAlerts` | R | Only the caller's own and machine-wide alerts |
| 0x0012 | `GetAlert` | R | Redacted evidence |
| 0x0013 | `Subscribe` | R | Turns the connection into a push stream |
| 0x0014 | `GetPostureReport` | R | Last report |
| 0x0015 | `ListChanges` | R | Journal entries |
| 0x0016 | `ListQuarantine` | R | Metadata only |
| 0x0017 | `GetSelftestReport` | R | Last report |
| 0x0100 | `AckAlert` | P | |
| 0x0101 | `RespondToAlert` | P | Action from the rule's `response` list, on the alert's own objects |
| 0x0102 | `IsolateNetworkOn` | P | D11 |
| 0x0103 | `ProtectPath` | P | Adds a SACL, by handle (§10.4) |
| 0x0104 | `DeployHoneyfiles` | P | D10 set for this user |
| 0x0105 | `RunPostureScan` | P | |
| 0x0106 | `RunSelftest` | P | E2E simulations only |
| 0x0107 | `DefenderScanFile` | P | By handle (§10.4) |
| 0x0108 | `SetUserNetworkFeature` | P | Per-user opt-in features (Pwned Passwords check), on or off; either way only what leaves the PC changes |
| 0x0200 | `ApplyFix` | E | Posture Fix with preview (§11) |
| 0x0201 | `Undo` | E | `warden undo <id>` |
| 0x0202 | `AllowlistChange` | E | Add or remove an entry |
| 0x0203 | `RuleStateChange` | E | Enable, disable, enable auto-response |
| 0x0204 | `QuarantineRestore` | E | |
| 0x0205 | `PauseProtection` | E | Time-limited, at most 60 minutes |
| 0x0206 | `IsolateNetworkOff` | E | |
| 0x0207 | `SetUserSetting` | E | Turning a per-user protection off |
| 0x0208 | `TelemetrySetup` | E | Sysmon, audit policy, SACL baseline |
| 0x0209 | `SelftestReplay` | E | Fixture injection (§7.4) |
| 0x020A | `RevertAll` | E | Uninstall: undo every journaled change |
| 0x020B | `SetMachineNetworkFeature` | E | Update check |
| 0x0300 | `AutoRespond` | Internal | Collector to broker. The broker re-checks that the user enabled auto-response for that rule and refuses system-critical targets (session 0 services, `csrss.exe`, `wininit.exe`, `lsass.exe`, Warden). |
| 0x0301 | `Health` | Internal | Heartbeat and counters |
| 0x0302 | `GetVerifiedConfig` | Internal | Config and rules after HMAC verification |
| 0x0400 | `VaultStatus` | Vault | |
| 0x0401 | `VaultListEntries` | Vault | Names and metadata only |
| 0x0402 | `VaultReleaseSecret` | Vault | For `warden run`; needs confirmation in the agent (Hello if configured) |
| 0x0403 | `VaultCopyToClipboard` | Vault | The agent copies; the CLI never receives the value |
| 0x0404 | `VaultAddEntry` | Vault | |
| 0x0405 | `VaultLock` | Vault | |

Anything not in this table does not exist: there is no operation that runs a command, opens an
arbitrary path, writes an arbitrary registry value or loads a file.

`Hello` is served on every pipe, R, P and E operations on the control pipe, internal operations
on the internal pipe and vault operations on the vault pipe; a request on any other pipe gets
`operation.wrong_endpoint`. The agent-events pipe (§10.1) carries agent submissions and alert
pushes; its operations are added to this table with the collector in Phase 2.

A compromised collector can at worst ask the broker to suspend or kill user processes that
appear in its own alerts, and only for rules where the user enabled auto-response. That is a
nuisance, not an escalation.

### 10.6 Sequences

```mermaid
sequenceDiagram
  autonumber
  participant C as Collector
  participant A as Agent
  participant B as Broker
  participant E as Elevated CLI
  C->>A: Alert R14 with alert id and redacted evidence
  A->>A: Toast, and the user chooses Isolate
  A->>B: RespondToAlert with alert id and isolate_network
  B->>B: Verify client image, signer, session and token
  B->>B: Write journal entry, then apply isolation
  B-->>A: Result with change id
  Note over E,B: Later the user ends isolation from an elevated CLI
  E->>B: IsolateNetworkOff
  B->>B: Verify elevated token and Administrators group
  B->>B: Revert through the journal
  B-->>E: Result
```

### 10.7 Tests

UT-IPC-frame (sizes, flags, canonical TLV; the test parses the opcode table of §10.5 and the
error-code table of §10.3 and compares them with the code), UT-IPC-policy (handshake order,
pipes, E-class elevation), PT-IPC-codec (random messages and payloads never panic; an accepted
frame re-encodes to the same bytes), FZ-ipc (frame and per-opcode TLV decoders),
IT-IPC-acl (remote, other-session and network clients rejected), IT-IPC-elevation (E opcodes
from a non-elevated client rejected), IT-IPC-squat (pre-created pipe name makes the broker fail
closed and alert), IT-IPC-pidreuse, IT-IPC-path (reparse points, junctions and paths outside
the profile rejected), IT-IPC-server (clients refuse a server that is not the service process).

---

## 11. System changes and undo

### 11.1 Change journal

Every change below goes through the change-journal API in `warden-broker`; there is no other
write path (CLAUDE.md §3).

- **Entry:** change ID, sequence number, time, actor (user SID, elevated or not), source
  (install, telemetry, posture Fix, response, selftest), SC ID, target (redacted), before-state
  reference, after-state, undo method (automatic, Guide, or none for a change that cannot or
  need not be undone), status (pending, applied, undone, failed, drifted). A state is recorded
  as a redacted description and a SHA-256 digest of the state as its mechanism writes it down;
  the before-state itself is the backup. Each entry is stored in a canonical TLV encoding
  (§10.3, format below) with an HMAC with the config key over a journal-specific prefix and the
  encoding, so a sealed configuration file cannot pass as an entry, and an entry is accepted
  only under its own change ID.
- **Write-ahead:** the entry is written as `pending` with its backup before the change, then
  marked `applied`. At start-up the broker reconciles `pending` entries against the real state:
  a target in the after-state is `applied`, one still in the before-state `failed`, and any
  other state `drifted`; an interrupted undo ends `undone`, back in `applied`, or `drifted`.
- **Backups** live in `%ProgramData%\Warden\journal\backups\<change id>`: typed registry values
  read with native APIs, file copies (hosts, shortcuts), security descriptors as SDDL, firewall
  rule properties, task XML, service configuration.
- **Undo** (`warden undo <id>`, E-class) restores the before-state only if the current state
  still equals the recorded after-state. If something else changed it since (drift), the user
  sees both states and chooses. Undo is written ahead like the change, and a backup is restored
  only if its digest is the entry's before-state, so a backup edited outside the broker is
  refused.
- **General undo rule:** undo never sets a protection weaker than the Windows default. When the
  before-state was weaker than the default (for example SmartScreen disabled by policy), undo
  becomes a Guide (D13).
- **Uninstall** runs `RevertAll`: every applied entry in reverse order, then lists the Guide
  items that need the user. Warden's own infrastructure (SC-I) is reverted only there, after
  every other change, and `warden undo` refuses it: undoing one item alone would break Warden,
  for example by deleting the HMAC key or the directory that holds the journal. The vault in
  `%LOCALAPPDATA%` is the user's data and is kept unless the user explicitly asks to delete it.
- **Tests:** UT-JRN checks the SC catalog and its undo rules against the tables below
  (UT-JRN-defender: SC-H01 to SC-H07 are only ever undone by a Guide), every status transition,
  drift, the backup check, the `RevertAll` order, strict decoding of stored entries, and that a
  sealed entry with any byte changed is refused. PT-JRN checks on generated entries that the
  encoding round-trips and is canonical, that decoding arbitrary bytes never panics, and that
  the `RevertAll` order does not depend on the order of the journal. AC1.11 tests the broker's
  database, backups and crash recovery on a Windows VM.

**Stored entry, format 1.** The records below, in this order and no others. The MAC is
HMAC-SHA256 with the config key over `warden.journal.entry.v1`, a NUL byte and the encoding. A
reader verifies the MAC before it parses anything, then refuses an unknown tag, a missing
record, a code outside its set, another format version, an entry that breaks its SC's undo rule
or records no change, and an entry read under another change ID.

| Tag | Field | Value |
|---|---|---|
| `0x0001` | Format version | u16, 1 |
| `0x0002` | Change ID | 16-byte ID |
| `0x0003` | Sequence number | u64; orders `RevertAll`, because clock time can go backwards |
| `0x0004` | Time | u64, milliseconds since the Unix epoch |
| `0x0005` | Actor SID | String, canonical `S-1-...` form, at most 179 bytes |
| `0x0006` | Actor elevated | bool |
| `0x0007` | Source | u8: 1 install, 2 telemetry, 3 posture Fix, 4 response, 5 selftest |
| `0x0008` | SC ID | u16: class in the high byte (I 1, T 2, H 3, R 4, S 5), number in the low byte; SC-H08 is `0x0308` |
| `0x0009` | Target | String, redacted (D14), at most 2,048 bytes |
| `0x000A` | Before-state description | String, redacted, at most 1,024 bytes |
| `0x000B` | Before-state digest | 32 bytes: SHA-256 of `warden.journal.state.v1`, a NUL byte and the state |
| `0x000C` | After-state description | String, redacted, at most 1,024 bytes |
| `0x000D` | After-state digest | 32 bytes, as for the before-state |
| `0x000E` | Undo method | u8: 1 automatic, 2 Guide, 3 none |
| `0x000F` | Status | u8: 1 pending, 2 pending undo, 3 applied, 4 undone, 5 failed, 6 drifted |

### 11.2 Install and infrastructure

| ID | Change | Mechanism | Undo |
|---|---|---|---|
| SC-I01 | Binaries in `%ProgramFiles%\Warden` | MSI (Phase 4) | Uninstall removes them |
| SC-I02 | Services `WardenBroker` and `WardenCollector`: automatic start, restart on failure, service SID, required privileges (D4), service DACL (§4.7) | `CreateServiceW`, `ChangeServiceConfig2W`, `SetServiceObjectSecurity` | Services deleted |
| SC-I03 | `%ProgramData%\Warden` tree with the ACLs of §4.6 | `CreateDirectoryW` with security descriptors | Tree removed at the end of uninstall; the journal can be exported first |
| SC-I04 | `NT SERVICE\WardenCollector` added to Event Log Readers | `NetLocalGroupAddMembers` | `NetLocalGroupDelMembers` |
| SC-I05 | Classic event logs `Warden` and `WardenSelftest` | Registry keys under `HKLM\SYSTEM\CurrentControlSet\Services\EventLog` | Keys removed |
| SC-I06 | Logon task "Warden Agent" for the Users group, limited rights, restart on failure | Task Scheduler COM (`ITaskService`) | Task deleted |
| SC-I07 | WER exclusion of Warden binaries | `WerAddExcludedApplication` (all users) | `WerRemoveExcludedApplication` |
| SC-I08 | HMAC key | File with a SYSTEM-only ACL | Deleted |
| SC-I09 | Per-user `%LOCALAPPDATA%\Warden` with owner-only, non-inherited ACL (created by the agent as the user) | `CreateDirectoryW` | Removed except the vault, which stays unless the user deletes it |

### 11.3 Telemetry

| ID | Change | Mechanism | Undo |
|---|---|---|---|
| SC-T01 | Advanced audit policy, success events: File System, Logon, Security System Extension, Other Object Access Events, User Account Management, Security Group Management, Audit Policy Change; in Mode N also Process Creation and Kernel Object | `AuditQuerySystemPolicy`, `AuditSetSystemPolicy` | Previous value restored per subcategory |
| SC-T02 | Subcategory settings take precedence over legacy categories (`SCENoApplyLegacyAuditPolicy=1`, re-verify) | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` | Previous value restored |
| SC-T03 | Command line included in 4688 (Mode N) | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled=1` | Previous value restored |
| SC-T04 | Security log maximum size 256 MiB | `EvtSetChannelConfigProperty`, `EvtSaveChannelConfig` | Previous size restored |
| SC-T05 | Inheritable SACLs on sensitive directories and files (M6) | `SetSecurityInfo` with `SACL_SECURITY_INFORMATION` on handles | Saved SACL restored per object |
| SC-T06 | `Microsoft-Windows-TaskScheduler/Operational` channel enabled | `EvtSetChannelConfigProperty` | Previous state restored |
| SC-T07 | Sysmon (Windows 11): enable the in-box feature or install the current standalone release after licence acceptance and Authenticode check; apply the generated config | DISM API for the feature (re-verify name); `Sysmon64.exe` with fixed arguments and a Warden-generated config path | Feature disabled or Sysmon uninstalled. A Sysmon that existed before Warden is never reconfigured (D5) |
| SC-T08 | PowerShell script block logging (opt-in, D9) | `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging=1` | Previous value restored |
| SC-T09 | ETW real-time sessions with consume rights for the collector SID | `StartTraceW`, `EnableTraceEx2`, `EventAccessControl` | Sessions stop with the service; the access entry is removed at uninstall |
| SC-T10 | Honeyfiles (D10) with not-content-indexed attribute and SACL | `CreateFileW`, `SetFileAttributesW`, `SetSecurityInfo` | Files deleted by file ID if their hash is unchanged |

### 11.4 Hardening (posture Fixes)

Each Fix is previewed (exact keys, values or API calls and the current state) before the
elevated `ApplyFix`. A Fix is offered only while no Group Policy or MDM policy controls its
setting; otherwise the check shows a Guide and Warden never writes over the policy (D23). "Guide
(D13)" means undo is shown as manual steps because an automatic undo would weaken Defender.

| ID | For | Change | Mechanism | Undo |
|---|---|---|---|---|
| SC-H01 | PC-07 | PUA protection on (audit first) | `MSFT_MpPreference` (`PUAProtection`) | Guide (D13) |
| SC-H02 | PC-09 | Network Protection on (audit first) | `MSFT_MpPreference` (`EnableNetworkProtection`) | Guide (D13) |
| SC-H03 | PC-10 | Controlled Folder Access, audit then on (Strict) | `MSFT_MpPreference` (`EnableControlledFolderAccess`) | Guide (D13) |
| SC-H04 | PC-12 | ASR rules in audit, then block after review | `MSFT_MpPreference` (`AttackSurfaceReductionRules_Ids`, `_Actions`), GUIDs from DT-asr | Guide (D13) |
| SC-H05 | PC-05 | Cloud-delivered protection and block at first sight; sample submission left to the user | `MSFT_MpPreference` (`MAPSReporting`, `DisableBlockAtFirstSeen`) | Guide (D13) |
| SC-H06 | PC-04 | Real-time protection on when Defender is the active AV | `MSFT_MpPreference` (`DisableRealtimeMonitoring=false`); Guide if Tamper Protection blocks it | Guide (D13) |
| SC-H07 | PC-11 | Remove a Defender exclusion the user marks unwanted | `MSFT_MpPreference` remove | Guide (D13) |
| SC-H08 | PC-14 | SmartScreen for apps and files on | `HKLM\SOFTWARE\Policies\Microsoft\Windows\System` (`EnableSmartScreen=1`, `ShellSmartScreenLevel=Warn`) | Previous values restored, subject to the general undo rule |
| SC-H09 | PC-16 | Memory Integrity on after a driver compatibility check; reboot | `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled=1` | Previous value restored |
| SC-H10 | PC-17 | LSA protection without UEFI lock (Windows 11 22H2+), after audit; reboot | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL=2` | Previous value restored; value 1 is never written |
| SC-H11 | PC-19 | Vulnerable driver blocklist on | `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\VulnerableDriverBlocklistEnable=1` | Previous value restored |
| SC-H12 | PC-24 | Machine inactivity limit | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\InactivityTimeoutSecs` | Previous value restored |
| SC-H13 | PC-26 | Auto-logon off (`DefaultPassword` is never read; removing it is a Guide) | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\AutoAdminLogon="0"` | Previous value restored |
| SC-H14 | PC-28 | UAC on, prompt on the secure desktop, credentials prompt in Strict | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` (`EnableLUA=1`, `PromptOnSecureDesktop=1`, `ConsentPromptBehaviorAdmin`) | Previous values restored |
| SC-H15 | PC-30 | Firewall on for all profiles | `INetFwPolicy2` | Previous state restored with a warning |
| SC-H16 | PC-31 | RDP off, NLA on, Remote Assistance off | Under `HKLM\SYSTEM\CurrentControlSet\Control`: `Terminal Server\fDenyTSConnections=1`, `Terminal Server\WinStations\RDP-Tcp\UserAuthentication=1`, `Remote Assistance\fAllowToGetHelp=0` | Previous values restored |
| SC-H17 | PC-32 | SMBv1 removed; reboot | DISM API (`SMB1Protocol`) | Feature re-enabled |
| SC-H18 | PC-33 | PowerShell 2.0 removed where present | DISM API (`MicrosoftWindowsPowerShellV2Root`) | Feature re-enabled if the package still exists |
| SC-H19 | PC-35 | Windows Script Host off (re-verify value), or script types open in Notepad (Strict) | `HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings\Enabled=0`; `HKLM\SOFTWARE\Classes` verbs for `.js`, `.jse`, `.vbs`, `.vbe`, `.wsf`, `.wsh`, `.hta` | Previous values restored |
| SC-H20 | PC-36 | File extensions shown | `HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\HideFileExt=0` | Previous value restored |
| SC-H21 | PC-37 | AutoPlay and AutoRun off | `DisableAutoplay=1` (per user), `NoDriveTypeAutoRun=0xFF` (machine policy) | Previous values restored |
| SC-H22 | PC-39 | Clipboard history and cloud clipboard off (Strict) | `HKLM\SOFTWARE\Policies\Microsoft\Windows\System` (`AllowClipboardHistory=0`, `AllowCrossDeviceClipboard=0`, re-verify) | Previous values restored |
| SC-H23 | PC-41, PC-43, PC-59 | Browser policies: remote debugging off, developer mode off, enhanced safe browsing | `HKLM\SOFTWARE\Policies\Google\Chrome` (`RemoteDebuggingAllowed=0`, `ExtensionDeveloperModeSettings=1`, `SafeBrowsingProtectionLevel`, re-verify); Edge equivalents (re-verify) | Values removed or restored. The browser shows "managed by your organization" while a policy exists; the preview says so |
| SC-H24 | PC-42 | Remove an unexpected forced-install, proxy or debugging policy value | Registry under the browser policy key | Value restored (the preview warns that this re-installs the extension) |
| SC-H25 | PC-44 | Repair browser shortcut arguments | `IShellLinkW`; original `.lnk` bytes backed up | Original bytes restored |
| SC-H26 | PC-46 | Move a root certificate outside the Microsoft root program to the Disallowed store | CryptoAPI store functions; DER backup | Certificate moved back |
| SC-H27 | PC-47 | Remove non-default hosts entries | File backup and atomic replace keeping the ACL | Previous file restored |
| SC-H28 | PC-48 | Restore proxy, PAC, WPAD and DNS settings | WinINet per-user settings, `WinHttpSetDefaultProxyConfiguration`, per-adapter DNS (re-verify API) | Previous values restored |
| SC-H29 | PC-51 | Office macros from the internet blocked | `HKU\<SID>\Software\Policies\Microsoft\Office\16.0\<app>\Security\blockcontentexecutionfrominternet=1` | Previous values restored |
| SC-H30 | PC-52 | Open Wi-Fi profiles set to manual connection | `WlanGetProfile` (never with the plaintext-key flag), `WlanSetProfile` | Previous profile XML restored |
| SC-H31 | PC-53 | Windows Sandbox feature enabled (Strict, where the feature exists) | DISM API (re-verify feature name) | Feature disabled |
| SC-H32 | PC-54 | Run dialog off (Strict) | `HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoRun=1` | Previous value restored |
| SC-H33 | PC-55 | Remove `LocalDumps` entries targeting Warden, browsers, messengers or wallets; complete memory dump set to automatic | `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps`, `HKLM\SYSTEM\CurrentControlSet\Control\CrashControl\CrashDumpEnabled` | Previous values restored |
| SC-H34 | PC-38 | Recall disabled or filtered by policy | Policy values (re-verify names) | Previous values restored |

### 11.5 Response actions

| ID | Change | Mechanism | Undo |
|---|---|---|---|
| SC-R01 | Block an executable's network | Windows Firewall outbound block rule by program path, group "Warden", name with the change ID | Rule removed |
| SC-R02 | Emergency isolation (D11) | `INetFwPolicy2`: firewall on, default inbound and outbound block, block all inbound; enabled outbound allow rules disabled; allow rules for the Defender services, DHCP and DNS client | Every touched property and rule state restored (E-class) |
| SC-R03 | Quarantine a file | Move by file ID to `%ProgramData%\Warden\quarantine\<id>` with a SYSTEM-only ACL; keep path, `Zone.Identifier`, SHA-256 and original security descriptor. Refuses sensitive-path stores, system directories and Warden's own files | `QuarantineRestore` (E-class) to the original path and security descriptor; refuses if the path is taken |
| SC-R04 | Disable an autorun | Per type: Run/RunOnce value deleted after backup; Startup item moved to backup; task disabled; service set to disabled; WMI filter, consumer and binding exported then deleted; IFEO, AppInit and AppCert values cleared after backup; Winlogon values reset to defaults; HKCU COM override exported then deleted; PowerShell profile renamed `.warden-disabled`; Office add-in `LoadBehavior=0`; BITS job suspended | Exact restore per type (BITS job resumed) |
| SC-R05 | Suspend a process tree | `SuspendThread` on every thread, repeated until no new threads appear; handles opened first and creation times checked | Resume |
| SC-R06 | Kill a process tree (D12) | `TerminateProcess` on verified handles | **Not reversible**; journaled as an event |
| SC-R07 | Defender on-demand scan | Defender WMI scan method (re-verify) | Nothing to undo |
| SC-R08 | Lock the vault and wipe the clipboard | Agent-local | Vault: unlock again. Clipboard: **not reversible** |
| SC-R09 | Disable a device (new HID or USB storage) | `CM_Disable_DevNode` | `CM_Enable_DevNode` |
| SC-R10 | End a remote session | `WTSDisconnectSession` or `WTSLogoffSession` | **Not reversible**; journaled as an event |
| SC-R11 | Restore hosts, proxy, DNS or root stores after R15 | SC-H26 to SC-H28 mechanisms | As there |
| SC-R12 | Remove a browser policy or repair a shortcut after R12 | SC-H24 and SC-H25 mechanisms | As there |
| SC-S01 | Selftest artefacts: decoy stores, honeyfiles, SACLs, HKCU Run value, hosts comment line, Downloads subfolder, `WardenSelftest` log clear | As in §7.4 | Reverted automatically at the end of the run; anything left is reverted at the next service start |

### 11.6 What Warden never changes

- Never disables, weakens or excludes anything in Microsoft Defender or another AV, Tamper
  Protection or SmartScreen, and never adds an AV exclusion, not even for itself.
- Never modifies, moves, copies or deletes browser profiles, extension data, wallet files,
  messenger data or password-manager databases.
- Never deletes a user file; quarantine moves it and keeps it restorable.
- Never changes account passwords, Windows accounts or group memberships other than its own
  service account (SC-I04).
- Never installs a kernel driver of its own, never enables Sysmon events 23 or 24, and never
  reconfigures a Sysmon it did not install.
- Never writes `RunAsPPL=1` or any other setting with a firmware lock; never edits boot
  configuration.
- Never reads `DefaultPassword`, never requests Wi-Fi keys in plaintext.
- Never turns on a network feature without the user's toggle.
- Never changes another user's profile without that user's consent (D21).

---

## 12. Posture checks

Each check shows its status, why it matters (in plain language), its threat IDs and either a
**Fix** (previewed, journaled, undoable, §11.4) or a **Guide** (manual steps). Profiles: **S**
means the Fix is offered in the Standard profile, **X** only in Strict; every check runs in
both. Checks that do not apply (a feature this PC's Windows lacks, hardware, app not installed)
are excluded from the score. Whether a check applies, and whether it offers a Fix, is read from
the PC, never from the edition name (D23).

**Score:** weights by severity (Critical 10, High 6, Medium 3, Low 1); score = 100 × weight of
passed checks / weight of applicable checks, rounded down. The HTML and JSON reports are
redacted (D14).

| ID | Check | Threats | Profile | Fix or Guide | Read from | Editions |
|---|---|---|---|---|---|---|
| PC-01 | OS feature version in servicing | T04 T30 | S | Guide | Registry build values, DT-servicing | All |
| PC-02 | Windows 10 ESU coverage | T30 | S | Guide | ESU licence state, consumer or commercial, whatever the edition (D23; re-verify method) | Windows 10 |
| PC-03 | Pending updates and last patch date | T30 | S | Guide | Windows Update Agent COM | All |
| PC-04 | Active AV and Defender real-time protection | T22 | S | Fix SC-H06 or Guide | Security Center (`AntiVirusProduct`), `MSFT_MpComputerStatus` | All |
| PC-05 | Cloud protection, block at first sight | T01 T22 | S | Fix SC-H05 | `MSFT_MpPreference` | Defender active |
| PC-06 | Tamper Protection | T22 | S | Guide | `MSFT_MpComputerStatus` | All |
| PC-07 | PUA protection | T01 | S | Fix SC-H01 | `MSFT_MpPreference` | Defender active |
| PC-08 | Signature age | T22 | S | Guide | `MSFT_MpComputerStatus` | Defender active |
| PC-09 | Network Protection | T04 T24 | S | Fix SC-H02 | `MSFT_MpPreference` | Defender active, where Defender reports the setting (D23; re-verify Home) |
| PC-10 | Controlled Folder Access | T29 | X | Fix SC-H03 | `MSFT_MpPreference` | Defender active |
| PC-11 | Defender exclusions listed and flagged | T22 | S | Fix SC-H07 | `MSFT_MpPreference` through the broker | Defender active |
| PC-12 | ASR rules | T01 T02 T03 T18 T21 T29 | S audit, X block | Fix SC-H04 | `MSFT_MpPreference`, DT-asr | Defender active, where Defender reports ASR state (D23; re-verify editions) |
| PC-13 | Smart App Control | T01 | S | Guide | CI policy state (re-verify) | Windows 11 |
| PC-14 | SmartScreen for apps and files | T01 T03 T04 T06 | S | Fix SC-H08 | Policy and Explorer values | All |
| PC-15 | Enhanced Phishing Protection | T26 | S | Guide | Policy and state (re-verify) | Windows 11 22H2+ |
| PC-16 | Memory Integrity | T04 T22 | S | Fix SC-H09 | `Win32_DeviceGuard` | VBS-capable hardware |
| PC-17 | LSA protection | T18 | S | Fix SC-H10 (Windows 11 22H2+), Guide (Windows 10) | `RunAsPPL`, CodeIntegrity 3065 and 3066 | All |
| PC-18 | Credential Guard | T18 | S | Guide | `Win32_DeviceGuard` | All: status everywhere, Guide where Windows reports Credential Guard as available (W6, D23) |
| PC-19 | Vulnerable driver blocklist | T22 T30 | S | Fix SC-H11 | CI config value | All |
| PC-20 | Secure Boot | T09 | S | Guide | `SecureBoot\State` registry value | UEFI devices |
| PC-21 | TPM present and ready | T09 | S | Guide | `Win32_Tpm` | All |
| PC-22 | Kernel DMA protection | T09 | S | Guide | Device Guard and DMA policy state (re-verify) | Capable hardware |
| PC-23 | BitLocker or Device Encryption, recovery key stored off the device | T09 | S | Guide | `Win32_EncryptableVolume`; recovery key location self-attested | All: the Guide follows what Windows offers on the PC, BitLocker or Device Encryption (D23) |
| PC-24 | Screen-lock timeout | T09 | S | Fix SC-H12 | Policy and power settings | All |
| PC-25 | Windows Hello configured | T09 T17 | S | Guide | `KeyCredentialManager.IsSupportedAsync` | All |
| PC-26 | Auto-logon off, no stored `DefaultPassword` | T09 T18 | S | Fix SC-H13; Guide for the stored password | Winlogon values; `DefaultPassword` existence only (size query, no data read) | All |
| PC-27 | Daily account is a standard user | T18 T21 T22 T23 T29 | S | Guide | Token elevation type, Administrators membership | All |
| PC-28 | UAC level and secure desktop | T22 | S | Fix SC-H14 | Policy values | All |
| PC-29 | Local administrators inventory | T18 T22 | S | Guide | `NetLocalGroupGetMembers` | All |
| PC-30 | Firewall on for all profiles | T07 T24 | S | Fix SC-H15 | `INetFwPolicy2` | All (Guide when a third-party firewall is active) |
| PC-31 | RDP, NLA, Remote Assistance | T07 | S | Fix SC-H16 | Terminal Server values | Where the RDP host is present (D23; re-verify query) |
| PC-32 | SMBv1 removed | T04 T30 | S | Fix SC-H17 | DISM API | All |
| PC-33 | PowerShell 2.0 removed | T22 | S | Fix SC-H18 | DISM API | Where the feature exists |
| PC-34 | PowerShell script block logging | T02 T22 | X | Fix SC-T08 (opt-in, D9) | Policy value | All |
| PC-35 | Windows Script Host and script associations | T02 T03 T21 | X | Fix SC-H19 | WSH settings, file associations | All |
| PC-36 | File name extensions shown | T03 | S | Fix SC-H20 | Explorer value | All |
| PC-37 | AutoPlay and AutoRun off | T03 T09 | S | Fix SC-H21 | AutoPlay values | All |
| PC-38 | Recall state and filters | T20 | S | Fix SC-H34 or Guide | Feature state and policy (re-verify) | Copilot+ PCs |
| PC-39 | Clipboard history and cloud clipboard | T16 T20 | X | Fix SC-H22 | Policy and user setting | All |
| PC-40 | Browser, wallet and messenger versions | T04 T30 | S | Guide | File versions against DT-versions minimums | All |
| PC-41 | Browser safe-browsing level | T04 T26 | S | Fix SC-H23 or Guide | Policy; allowlisted `Preferences` key (D8) | All |
| PC-42 | Browser enterprise policies | T08 T10 | S | Fix SC-H24 | Browser policy keys in HKLM and HKCU | All |
| PC-43 | Extension developer mode and unpacked extensions | T08 | S | Fix SC-H23 | Policy; allowlisted `Preferences` keys (D8) | Chrome 128+ for the policy |
| PC-44 | Browser shortcut arguments | T08 T10 | S | Fix SC-H25 | LNK parser on Start menu, taskbar and desktop shortcuts | All |
| PC-45 | Remote-access tools installed | T07 | S | Guide | Uninstall entries, services, signers against DT-rmm | All |
| PC-46 | Root certificates outside the Microsoft root program | T25 | S | Fix SC-H26 | Root stores against the local AuthRoot list | All |
| PC-47 | Hosts file entries | T25 | S | Fix SC-H27 | Hosts file | All |
| PC-48 | DNS, proxy, PAC and WPAD | T25 | S | Fix SC-H28 | WinINet, WinHTTP, adapter settings | All |
| PC-49 | Backups present, including an offline copy | T29 | S | Guide | File History and Windows Backup state; offline copy self-attested | All |
| PC-50 | Telemetry health (mode, audit policy, log sizes, Sysmon) | T22 T23 | S | Fix SC-T01 to SC-T07 | Audit policy, channel config, Sysmon state | All |
| PC-51 | Office macros from the internet blocked | T03 | S | Fix SC-H29 | Office policy values | Office installed |
| PC-52 | Open Wi-Fi auto-connect | T25 | S | Fix SC-H30 | `WlanGetProfile` without plaintext keys | Wi-Fi devices |
| PC-53 | Windows Sandbox available | T05 | X | Fix SC-H31 | DISM API | Where the Windows Sandbox feature exists (D23) |
| PC-54 | Run dialog disabled | T02 | X | Fix SC-H32 | Policy value | All |
| PC-55 | Crash dump settings | T18 T20 T23 | S | Fix SC-H33 | WER and CrashControl values | All |
| PC-56 | PowerShell transcription to disk | T20 | S | Guide | Policy values | All |
| PC-57 | Camera and microphone app permissions | T17 | S | Guide | CapabilityAccessManager consent store | All |
| PC-58 | Developer tool safety: Workspace Trust, npm lifecycle scripts, MCP servers | T05 | S | Guide | Allowlisted keys from VS Code `settings.json`, `.npmrc` and MCP config files (D8 method) | Where installed |
| PC-59 | Browser remote debugging disabled by policy | T10 T12 | S | Fix SC-H23 | `RemoteDebuggingAllowed` policy | Chrome 93+ (Edge re-verify) |

---

## 13. Phased plan and acceptance criteria

Each phase ends with all tests passing, documentation updated, `warden selftest` coverage for
every new rule, and a list of known gaps and false-positive risks (CLAUDE.md §2). The next
phase starts only after the owner approves.

### Phase 0: Design (this document)

- **Exit:** the owner approves or amends §2 and §3 (including the D17 dependency requests and
  the rule scope notes in §7.2). CLAUDE.md's status line is updated when the gate passes.
- **Result:** met on 2026-12-14. D1 to D21 were approved as recommended, which includes the D17
  dependencies; D22 was added at the owner's request. The §7.2 rule scope notes take effect
  with Phase 2 and can still be amended before it starts.

### Phase 1: Foundation

**Scope.** Workspace with the eight crates, pinned toolchain, `Cargo.lock`, `deny.toml` and CI;
`warden-core` (config, redaction and its `tracing` layer, typed errors, event model, journal
model, platform traits); `warden-sys` for what Phase 1 needs; the broker service with the change
journal and the Phase 1 IPC operations; M1 vault with a minimal agent (tray, unlock dialog,
clipboard copy, auto-lock, Hello per D7) and `warden vault` and `warden run`; M2 scanner; M3
posture checks with Fix and Guide; M4 checklists and reminders; `README.md`, `PRIVACY.md`,
`SECURITY.md`, `HARDENING_GUIDE.md` and the LIMITATIONS section.

| ID | Acceptance criterion |
|---|---|
| AC1.1 | The local gate of CLAUDE.md §9 and CI on `windows-latest` pass: fmt, clippy with `-D warnings`, tests, `cargo audit`, `cargo deny`. |
| AC1.2 | Vault: UT-VLT, PT-VLT-format and FZ-vault pass; FZ-vault runs at least 1 hour without a finding; every single-byte change of a sample vault is rejected. |
| AC1.3 | Argon2id calibration reaches at least 0.5 s with at least 64 MiB on every VM of the matrix (D19). |
| AC1.4 | Vault clipboard copies carry the three exclusion formats, do not appear in Windows clipboard history (MT on Windows 10 and 11) and are cleared after 20 s only when unchanged. |
| AC1.5 | Every vault window reports `WDA_EXCLUDEFROMCAPTURE` through `GetWindowDisplayAffinity`, and a screen capture shows it blank (MT). |
| AC1.6 | D7 prototype result recorded; Hello unlock works on a TPM machine; after a PIN reset the vault still opens with the password and the stale Hello slot is removed (MT). |
| AC1.7 | Each scanner detector passes its TP corpus completely and reports nothing on its FP corpus; BIP-39 validation covers all ten official wordlists (hash-pinned, DT-wordlists). |
| AC1.8 | UT-SCAN-boundary: with a mock file system that fails on any open of an excluded class, a full scan of a synthetic profile completes; KDBX files are read no further than the signature bytes. |
| AC1.9 | Scans run at background priority, pause on battery and in full-screen mode, and resume without rescanning finished directories (IT with simulated power and foreground state). |
| AC1.10 | All 59 posture checks have mock tests for pass, fail and not applicable; each Fix is applied and undone on the VM matrix with an empty state diff afterwards (IT-PC-roundtrip). |
| AC1.11 | Journal: killing the broker in the middle of a change leaves a `pending` entry that is reconciled at restart; `RevertAll` returns a VM to its pre-install state apart from documented items. |
| AC1.12 | IPC: FZ-ipc runs at least 1 hour without a finding; IT-IPC tests pass; E-class operations from a non-elevated client are rejected. |
| AC1.13 | Self-protection: IT-SP tests pass (service DACL, privileges, DLL directories, mitigations, WER exclusion, install-path check). |
| AC1.14 | Broker and agent together use less than 1 % CPU averaged over 1 idle hour and less than 50 MB RAM in steady state (leaving room for the collector). |
| AC1.15 | Secret hygiene: marker secrets pushed through every vault, scanner and IPC path never appear in log files, event logs, error messages, panic output or temporary files (automated search for the markers). |

### Phase 2: Real-time protection

**Scope.** Collector service; telemetry setup (SC-T); Mode S and Mode N; normaliser, enrichment,
rule engine and correlation; R01 to R28 with fixtures; M6 sensitive paths and honeyfiles; M8;
M9; M10; M11; M12 with the parser sandbox; M13; `warden selftest`; `RULES.md`.

| ID | Acceptance criterion |
|---|---|
| AC2.1 | IT-sacl-home result recorded on a Home VM; the start-up canary read picks the D3 path on every PC, whatever the edition (IT-sacl-canary, D23). |
| AC2.2 | Every rule passes its FX fixtures, and its selftest passes on every VM of the matrix in each mode it supports; the selftest report shows coverage per threat ID. |
| AC2.3 | The generated Sysmon config never contains events 23 or 24 (unit test plus read-back on the VMs). Sysmon volume stays at or below 1,000 events per hour idle and 10,000 per hour under the scripted workload. |
| AC2.4 | Collector, broker and agent together: less than 1 % CPU averaged over 1 idle hour, less than 80 MB RAM in steady state, 95th-percentile latency from event to toast under 5 s. |
| AC2.5 | After learning mode, a 24-hour scripted benign workload (browsing, Office, updates, development tools, a game) on clean VMs yields no Critical alert and at most 3 other alerts per VM. |
| AC2.6 | FZ-rule, FZ-lnk, FZ-zip, FZ-iso, FZ-pe and FZ-repo each run at least 1 hour without a finding. |
| AC2.7 | Honeyfiles: deployed with the not-indexed attribute, invisible to Windows Search queries, silent for allowlisted readers, removable in one step. |
| AC2.8 | The parser sandbox runs at low integrity inside its job object (IT reads the token and job limits back). |
| AC2.9 | The Mode N column of §7.1 is confirmed on Windows 10 22H2. |

### Phase 3: Response and recovery

**Scope.** M14 response actions, M15 panic playbook, M16 `warden repo inspect` and
`warden sandbox`, `INCIDENT_RESPONSE.md`.

| ID | Acceptance criterion |
|---|---|
| AC3.1 | Every SC-R action is applied and undone on the VM matrix (IT-RSP); isolation survives a reboot and ends only through the E-class operation. |
| AC3.2 | Quarantine restore keeps content hash and security descriptor; quarantine refuses sensitive-path stores and system directories. |
| AC3.3 | Suspend reaches every process of a 20-process tree within 1 s; the PID-reuse test passes. |
| AC3.4 | The panic playbook resumes after a reboot at the step where it stopped; every link comes from DT-urls, uses HTTPS and points to a domain on the verified official list. |
| AC3.5 | `warden repo inspect` passes its TP and FP corpora (inert reproductions of known malicious repository patterns) and runs inside a job object that forbids child processes, so any attempt to execute fails the test. |
| AC3.6 | `warden sandbox` writes a `.wsb` with mapped folder read-only, networking, clipboard redirection, vGPU, audio and video input off (UT-SBX-wsb); where the Windows Sandbox feature is missing it shows the alternatives (MT on Home). |

### Phase 4: UI, packaging and updates

**Scope.** Tray and dashboard (status, alerts, posture score, vault, panic button); MSI (WiX);
Authenticode signing; SBOM; reproducible builds; opt-in signed updates and rule packs; the
uninstaller.

| ID | Acceptance criterion |
|---|---|
| AC4.1 | The dashboard is fully usable by keyboard and exposes accessible names to screen readers. |
| AC4.2 | The MSI is under 25 MB, installs per machine under `%ProgramFiles%` only, and every binary and the MSI are Authenticode-signed. |
| AC4.3 | An SBOM ships with each release; two clean builds of the same commit produce identical binaries apart from signatures, or the differences are documented. |
| AC4.4 | Updates are off by default; a tampered manifest, a tampered binary and a version downgrade are each rejected; nothing installs without the user's approval. |
| AC4.5 | Uninstall reverts every journaled change: a VM diff between before install and after uninstall is empty apart from documented items (the kept vault, an exported journal). |

---

## 14. Test strategy

### 14.1 Test identifiers

| Prefix | Kind | Where it runs |
|---|---|---|
| `UT-` | Unit test (`UT-PCnn` for posture check nn, `UT-DET-` detectors, `UT-INS-` inspector, `UT-REPO-` repository inspector) | CI |
| `PT-` | Property test (`proptest`, D17) | CI |
| `FZ-` | Fuzz target (`cargo fuzz`) | Linux fuzz job (D19) |
| `FX-Rnn` | Rule fixtures, TP and FP | CI |
| `ST-Rnn` | `warden selftest` simulation | VM matrix |
| `IT-` | Integration test on Windows | CI where the Server image allows, otherwise VM matrix |
| `MT-` | Manual test with a written procedure and recorded result | VM matrix |
| `DT-` | Data-file test: `DT-paths`, `DT-asr`, `DT-rmm`, `DT-domains`, `DT-servicing`, `DT-versions`, `DT-urls`, `DT-wordlists`, `DT-fixtures` | CI |
| `PERF-` | Performance measurement: idle CPU, RAM, Sysmon volume, scan throughput, alert latency | VM matrix |

### 14.2 VM matrix

Windows 10 22H2 Home and Pro; Windows 11 current Home and Pro; Windows 11 ARM64 when available;
the owner's Windows 10 Enterprise PC through Windows Sandbox, a disposable copy of the host
system (D23); at least one machine without a TPM; Defender as the active AV, plus one run with a
third-party AV. Policy-controlled settings are exercised with local policy values; company
management (domain, Entra ID, MDM) is covered by mocks. Results are recorded per phase in
`docs/test-matrix.md`.

### 14.3 Mocks

Registry, WMI, Event Log, file system, service control, firewall, Defender and clock sit behind
the `warden-core` platform traits. Posture checks are tested against mock states for pass,
fail and not applicable; collectors are tested by replaying fixtures.

### 14.4 Fixture hygiene

Fixtures hold only fake or public material: the official BIP-39 test vectors, the key test vectors
of Bitcoin Core and BIP-38, provider-documented example tokens, and token-shaped strings and key
files generated at test time. Honeyfile content uses invalid checksums. `DT-fixtures` runs Warden's
own detectors over the repository and fails the build on any realistic secret outside generated test
data.

### 14.5 Principle-1 guard

A recording mock file system backs the tests of M2, M3, M6, M9 and M12: any open of a browser
store, wallet store, messenger store or password-manager body (beyond the KDBX signature) fails
the test. Code review checks every new file read against the D1 and D8 boundaries.

### 14.6 Alert text review

Every rule's `explanation` and `action`, and every posture check's "why it matters", are
reviewed for plain language: what happened, why it matters, what to do, without unexplained
jargon. The review is part of the rule's pull-request checklist.

---

## 15. Known gaps and false-positive risks

### 15.1 Known gaps

| ID | Gap | Where it is accepted |
|---|---|---|
| G1 | In-process theft and self-patching (AMSI, ETW) leave no cross-process event | T10, T22 |
| G2 | Mode N has no process-access, remote-thread, raw-disk-read or process-tampering telemetry | §4.4, R16 |
| G3 | Cookie theft through browser extension APIs leaves no file read | T08, T10 |
| G4 | Clipboard reads are invisible in user mode | T16 |
| G5 | Polling keyloggers and most screen capture are invisible | T17 |
| G6 | A SACL dropped by a replacing write is missing until re-applied (change notification, at most 15 minutes) | W3, D3 |
| G7 | RAR, 7z and UDF-only images are identified but not listed | T03 |
| G8 | Off-device attacks are guided, not detected | T11, T26, T28 |
| G9 | Administrator and kernel attackers can blind Warden | ADV7 |
| G10 | Master passwords are not Unicode-normalised in vault version 1 | §9.3 |
| G11 | Short-lived heap copies of secrets can be paged out | §9.6, W17 |
| G12 | Code running inside a signed owner app (D16) is trusted until M9 sees a file change; purely in-memory injection is caught only by R16 in Mode S | T12, T15 |
| G13 | Exfiltration through services the user also uses | T24 |
| G14 | During the 7-day learning mode only R04, R07, R14, R17 and R27 notify | §7.3 |
| G15 | Any SYSTEM-level attacker can read the HMAC key | §4.7 |
| G16 | Revocation checks use the local cache only, so a freshly revoked certificate can still validate | §7.3 |
| G17 | Minimum-version, servicing and domain data files lag between releases | PC-01, PC-40, R28 |
| G18 | The Microsoft-signed-only policy keeps third-party input methods out of Warden's own windows | §4.7 |
| G19 | Plaintext leftovers are found by the next scan, not in real time | T20 |
| G20 | D14 redaction is a heuristic: secrets without a recognised name, prefix or token shape are stored as typed | §4.5 |
| G21 | An administrator who puts back an older sealed file while the broker is stopped is not detected | §4.7 |
| G22 | BIP-39 phrases the detector does not read: words cut to their first four letters, Chinese written without separators, full-width letters, French and Spanish words without their accents, more than two list words directly next to the phrase, unnumbered phrases laid out column by column, and phrases split by a blank line unless numbered. Electrum seeds have their own detector (G29); Monero seeds need one of their own; SLIP-39 shares are not covered | T14 |
| G23 | Private keys the Base58Check detector does not read: keys broken over lines or into groups of characters, keys that touch another ASCII letter or digit, WIF keys of coins whose version is below `0x80`, and the mini private keys of physical coins. Keys written in Base58 without a checksum, such as Solana secret keys, which have the length of a Solana transaction signature, need their own detector | T14 |
| G24 | Private keys the hex detector does not read: keys under no label, or under a label in other words or another language (`pk`, `sk`, `PKEY`, a bare `key`, `accounts`, `from_key`, `ethers.Wallet(`, `clave privada`); labels with more than 12 letters after their noun, or two lines above the key with another line of letters between; keys broken over lines or into byte groups, as `openssl ec -text` prints them; keys that touch another ASCII letter or digit; table fields after a separator inside quotes; and 64-byte Ed25519 secret keys | T14 |
| G25 | Private keys the PEM detector does not read: blocks whose lines carry a prefix, such as a comment's `#`, `//` or `*` or a quote's `>`; blocks cut into the pieces of a string concatenation in code, or whose line breaks are written another way, such as `&#10;` in XML or a `\` at the end of a line; blocks base64-encoded as a whole, as the `client-key-data` of a kubeconfig file holds them; encrypted keys of the traditional format whose lines were joined, which loses the empty line that ends their headers; and keys in other formats: PGP private key blocks, the SSH2 format of ssh.com, and binary files such as PKCS #12 (`.pfx`, `.p12`). PuTTY's `.ppk` files have their own detector (G26) | T13 |
| G26 | Private keys the PuTTY detector does not read: key files whose lines were joined or carry a prefix, such as a comment's `#`; files of version 1, which no released PuTTY wrote; files kept in a string whose comment holds a backslash that reads as an escaped line break, as in `C:\new`; counts and Argon2 parameters written with a sign, which PuTTY reads and no writer writes; and SSH-1 keys, whose files are binary | T13 |
| G27 | Tokens the provider token detector does not read: tokens without a prefix of their own other than Discord's and Telegram's, such as AWS secret access keys, Azure keys and the API keys of most exchanges; prefixes an administrator chooses, as GitLab allows on its own servers; providers and forms the detector does not list, among them Slack's retired `xoxa-`, `xoxr-` and `xoxs-` tokens, whose forms the sources do not agree on, and GitLab's `gljsrt-` and `glwt-` tokens, whose forms GitLab does not document; GitHub's stateless installation tokens if their form differs from the `ghs_APPID_JWT` of GitHub's documentation, read as a numeric app ID and a JSON Web Token, which no published token was at hand to confirm; tokens broken over lines or into groups, or that touch an ASCII letter or digit, `_` or `-`, the end of an escape such as `\uXXXX` or `%3D` included; and a real token whose random part fails the placeholder tests, less than once in a million | T13, T27 |
| G28 | Webhook URLs the webhook detector does not read: those of other services, Microsoft Teams' and Google Chat's among them (the token detector finds the Google API key that a Google Chat webhook URL holds); the webhooks of Slack's workflow triggers (`hooks.slack.com/triggers/`), whose form Slack shows only in an example and gitleaks alone reads; Slack IDs shorter than the 8 characters after the letter of Slack's own example, as in two samples of gitleaks and TruffleHog; URLs without a scheme, with capitals in the scheme or the address, with their slashes escaped (`\/`) or percent-encoded, or broken over lines; URLs whose scheme touches an ASCII letter or digit, `_` or `-`, the end of an escape such as `\uXXXX` included; and a real secret that fails the placeholder tests, less than once in a million | T13, T27 |
| G29 | Electrum seeds the Electrum detector does not read: seeds from before Electrum 2.0, 12 or 24 words of Electrum's old list with neither version nor checksum, so that any 12 words of that list would read as one; two-factor seeds from before Electrum 2.7, of 20 words or more; seeds from Electrum's Portuguese list, which is not the BIP-39 one; seeds of other lengths, and seeds with three or more list words next to them; Spanish words without their accents and Japanese or Chinese seeds without separators, which Electrum accepts since its normal form drops both; and the layouts of G22 | T14 |

### 15.2 False-positive risks

| Rule | Likely false positives | Mitigation |
|---|---|---|
| R01 | Puppeteer, Playwright, Selenium; debugging Electron apps | Per-parent allowlist; developer setting; severity rises only with a non-default `--user-data-dir` |
| R02 | Browser import (Edge importing Chrome data), backup tools, other AVs | Signed browsers allowed for cross-browser import at reduced severity; owner and allowlist entries |
| R03 | Sync, backup and AV scans of app folders; app updaters | Owner-app entries include the vendor's signed updater (D16) |
| R04 | Windows Search, Defender, sync clients, the user opening a decoy | Built-in readers allowlisted; not-indexed attribute; decoys clearly named in the UI |
| R05 | Power users starting `cmd` or `powershell` from Win+R | Requires a cradle, encoded command or URL |
| R06 | Developers copying commands from documentation | Non-blocking warning, rate-limited; a setting downgrades it to a silent record |
| R07 | Wallets that reformat the address they just copied | Same-process rewrites and formatting-only changes ignored |
| R08 | Portable tools, mods, the user's own build output | Folder-scoped suppression for R08 only, added explicitly by the user with a warning |
| R09 | Vendors shipping renamed tools | Exemption for valid publisher signatures |
| R10 | The user changing Defender deliberately; MDM policy | Actor shown; acknowledgement |
| R11 | Installers and updaters creating tasks and services | Signed publisher in Program Files lowers severity; learning mode |
| R12 | Legitimate extension installs and updates | Severity by permission risk; acknowledgement |
| R13 | Bot developers' scripts; games and P2P apps using raw IPs | Raw-IP selection limited to non-allowlisted processes in user-writable paths |
| R14 | Backup or sync tools reading and uploading | Owner and allowlist entries |
| R15 | VPN clients changing DNS or proxy; corporate PAC files | Signer-based allowlist |
| R16 | Accessibility tools, other security tools | Allowlist of signed accessibility and security tools |
| R17 | Deliberate admin backups of hives | Rare on a personal PC; acknowledgement |
| R18 | RGB, fan and overclocking utilities that load known vulnerable drivers | Alert stays (the driver is vulnerable) with an explanation; user allowlist with a warning |
| R19 | Very rare | None needed |
| R20 | The user clearing logs | Actor shown |
| R21 | Client mods the user installed on purpose | Flagged by design; acknowledgement |
| R22 | Deliberate scripts; software installed from a vendor ISO | Lower severity for signed installers from mounted images |
| R23 | New keyboards, KVM switches, security keys that present as keyboards | Known security-key vendors recognised; first connection asks the user |
| R24 | First video call in a new app | Medium severity, one alert per app |
| R25 | Users who rely on a remote-access tool | Acknowledge and allowlist |
| R26 | Electron apps shipping unsigned native modules in their own folder | Lower severity when the host is signed and the DLL sits in the app's own folder; learning mode |
| R27 | Warden updates; an administrator stopping the service | Expected stops recorded by the E-class pause |
| R28 | Legitimate internationalised domains | Only lookalikes of the protected-domain list, computed with Unicode confusable skeletons |
| M2 BIP-39 | Exactly 12 to 26 words of one wordlist, on a line, one per line or numbered, that are not a phrase: the checksum passes by chance one time in 16 (12 words) to 256 (24 words) | Words in list order, repetitive sequences and runs of 27 or more list words are not reported. Over 524 MB of text files (package sources, documentation, Python libraries and this repository) the only findings are the real phrases of the BIP-39 test vectors |
| M2 Base58Check | Tezos hashes whose prefix starts at `0x80` or above (`Lo`, `Lr` and `bm`) read as compressed WIF keys when their last byte is `0x01`: one in 256 of them | WIF versions below `0x80` are not read, which keeps out the other Tezos hashes and most Base58Check formats of the same length; any other text passes the checksum one time in about 4 billion. Over 525 MB of text files (package sources, documentation, Python libraries and this repository) the only findings are the keys of the official test vectors |
| M2 hex keys | A 64-digit value under a label that names a private key but holds something else: a hash labeled as a private key's (`privateKeyHash`), or a hash under a line that ends with `private key`. The development keys of Hardhat, Anvil and Ganache are reported: they are real keys, which anyone can use | The label must end with the noun, at most 12 letters before the key; placeholders and values out of range are not reported. Over 525 MB of text files (package sources, documentation, Python libraries and this repository) the detector reports none of 25,273 runs of 64 hexadecimal digits; in three public Ethereum tooling repositories (77 MB) it reports 42 of 3,960 runs, every one a development or test private key |
| M2 PEM and OpenSSH keys | The test keys that projects publish in their sources and documentation are reported: they are real keys, which anyone can use. An encrypted key of the traditional format is ciphertext, checked by its length alone, so a truncated one is still reported when its bytes are a multiple of 8, one time in 8 | Every other block must have the layout of its format, which truncated examples and placeholders do not have. Over 525 MB of text files (package sources, documentation, Python libraries and this repository) the detector reports 15 blocks, every one a test key in the test sources of a cryptography library; of the 54 begin boundaries of a private key it does not report, 24 are in this repository's own tests and documentation and the others an empty block, regular expressions, a constant, and test keys in the forms of G25 |
| M2 PuTTY keys | The test keys that projects publish in their sources are reported: they are real keys, which anyone can use | The public key must name the algorithm of the first line, and every line must be as PuTTY reads it, which templates, prose and truncated examples are not. Over 524 MB of text files (package sources, documentation, Python libraries and this repository) the detector reports no key, and the 30 first lines of a key file there are all in this repository's own detector sources and tests; in PuTTY 0.81's source (9.7 MB) it reports the four test keys of PuTTY's test suite and none of the 17 other first lines, which are in the documentation of the format and in code |
| M2 provider tokens | The sample tokens that projects publish in their documentation and tests are reported, and so are the test keys that providers publish, such as Stripe's: a test key is a real key of a test account. Expired and revoked tokens are reported like live ones, because the detector works offline and asks no provider about a token | A token must have its provider's prefix, alphabet, length and parts, and a routable GitLab token its checksum; placeholders (`xxxx…`, `abcdef…`, `your_token_here`) and the `EXAMPLE` key IDs of AWS's documentation are not reported. Over 524 MB of text files (package sources, documentation, Python libraries and this repository) the detector reports no token, but outside this repository the corpus holds only 104 places where a known prefix starts a word (`sk-` 92, `pypi-` 10, `ASIA` 2); the samples of gitleaks and TruffleHog (T13) measure the other kinds |
| M2 webhook URLs | The example URLs that projects publish in their documentation and tests are reported, and so are the URLs of webhooks since deleted, because the detector works offline and asks no provider about a URL | The scheme, address, path, IDs and secret must have their provider's form; placeholders (`XXXX…`, `{webhook.token}`, `your-webhook-token`) are not reported. Over 524 MB of text files (package sources, documentation, Python libraries and this repository) the detector reports no URL, but outside this repository the corpus names no address of a Discord or Slack webhook at all; in 58 MB of libraries and documentation for Discord's and Slack's webhooks (T13) it reports 2 of the 131 places that name one, both examples in documentation |
| M2 Electrum seeds | Exactly 12 to 15 list words of the English, Spanish, Japanese or Chinese list, on a line, one per line or numbered, that are not a seed: a window of 12 or 13 of them starts with a version by chance about one time in 216 or 228, and a run has one to five windows, so between about one run in 228 and one in 44 is reported. A 12-word BIP-39 phrase starts with one as often, so both detectors may report the same words | Words in list order, repetitive sequences and runs of 16 or more list words are not reported. Over 524 MB of text files (package sources, documentation, Python libraries and this repository) the only findings are the 18 seeds of Electrum's test vectors and one Spanish BIP-39 test vector that starts with a version by chance; outside this repository the corpus holds only about 114 runs of 12 to 15 list words of those lists |

### 15.3 Proposed rule additions (not part of this package unless approved)

- **R29** recovery inhibition (shadow-copy deletion, `bcdedit` recovery changes, backup catalog
  deletion) for T29.
- **R30** timestomping and executable alternate data streams as a standalone rule instead of
  R08 modifiers (T22).
- **R31** new MCP server or IDE auto-run task as a standalone rule instead of R11 and M10 (T05).

---

## 16. Limitations

- Warden cannot stop malware that already has administrator, SYSTEM or kernel access; such
  malware can disable Warden.
- Warden is not a replacement for antivirus or EDR; it complements Microsoft Defender.
- Visibility into in-memory-only theft, keyloggers and screen capture from user mode is limited.
- Detection is not prevention: stolen sessions stay valid until they are revoked.
- Warden cannot stop phishing on other devices or SIM swaps; it can only harden and guide.
- Some features need a particular edition or Windows 11: Windows Sandbox (Pro, Enterprise and
  Education), Credential Guard (Enterprise and Education), Sysmon (Windows 11 only, W1). Warden
  detects them on the PC (D23).
- Any process running as the user can read what the user can read. Warden detects reads of
  watched paths; it cannot block them without a kernel driver, which it does not ship.
- Windows 10 without ESU receives no security updates; Warden cannot make up for that (D2).
- Offline by default means reputation, version and domain data can be out of date.

---

## Appendix A. Verification log

### A.1 Verified while drafting

| Source | Version or date | Used for |
|---|---|---|
| MITRE ATT&CK STIX bundles, `mitre-attack/attack-stix-data` | Enterprise 20.1 and Mobile 20.1, modified 2026-11-05 | Every technique ID (Appendix B); the v20 changes: tactic TA0005 renamed Stealth, new Defense Impairment tactic, T1562 family revoked into T1685 to T1690, T1656 into T1684.001, T1574.002 into T1574.001 |
| Sysmon page, `MicrosoftDocs/sysinternals` | v15.3, 2026-12-09 | Supported systems (Windows 11 and later, Server 2019 and later); event IDs 1 to 29 and 255; volume guidance for events 7 and 10; event 15 and `Zone.Identifier`; protected process |
| Sysinternals Software License Terms | 2009-09-28 | No publishing for others to copy, no transfer to third parties |
| "Configure added LSA protection", `MicrosoftDocs/windowsserverdocs` | 2025-03-25 | `RunAsPPL` 1 and 2, UEFI lock, enforcement of 2 from Windows 11 22H2, audit with `AuditLevel=8` and events 3065 and 3066, default on new 22H2 installs, Smart App Control note |
| "Clipboard Formats", `MicrosoftDocs/win32` | 2018-05-31 | The three clipboard exclusion formats |
| `SetWindowDisplayAffinity`, `MicrosoftDocs/sdk-api` | 2018-12-05 | `WDA_EXCLUDEFROMCAPTURE` from Windows 10 2004 |
| `WerAddExcludedApplication`, `WerRegisterExcludedMemoryBlock` | 2023-07-21, 2023-07-25 | WER exclusions; memory blocks from Windows 10 1703 |
| `ReplaceFileW` | 2018-12-05 | Preserved attributes, which do not include SACLs |
| `CreateNamedPipeA`, `GetNamedPipeClientProcessId` | 2022-08-03, 2018-12-05 | `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, client PID |
| `SetDefaultDllDirectories` | 2018-12-05 | `LOAD_LIBRARY_SEARCH_SYSTEM32` |
| `SERVICE_REQUIRED_PRIVILEGES_INFOW` | 2018-12-05 | Privilege removal at service start; `SeChangeNotifyPrivilege` always kept |
| `PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY` | 2018-12-05 | Microsoft-signed-only image loading |
| Windows Hello developer documentation, `MicrosoftDocs/windows-dev-docs` | 2024-07-08 | TPM and software-protected keys, user gesture per operation, PIN reset removes keys, `KeyCredentialManager` flow |
| Chromium source: policy templates and `remote_debugging_server.cc` | `main`, fetched 2026-12-14 | `RemoteDebuggingAllowed` (Chrome 93+), `ExtensionDeveloperModeSettings` (Chrome 128+), `ExtensionInstallForcelist`, refusal of remote debugging on the default user-data directory and by policy |

### A.2 To re-verify at implementation

These sources could not be fetched while drafting; the design marks each use "re-verify".

- Windows 10 end-of-support and ESU dates (consumer coverage to 2026-10-13, commercial years 2
  and 3) and how to detect ESU coverage.
- Windows 11 feature versions in servicing (DT-servicing).
- In-box Sysmon on Windows 11: availability, feature name, coexistence with the standalone
  release.
- Event 4663 on Home edition (IT-sacl-home); Security and Sysmon channel access for Event Log
  Readers.
- Field sets and required privileges of the ETW providers Kernel-File, Kernel-Process,
  Kernel-Network, Kernel-Registry and DNS-Client; LSASS handle auditing in Mode N.
- Event IDs for Windows Firewall rule changes, Kernel-PnP device arrival and TerminalServices
  sessions per Windows version.
- ASR rule names, GUIDs and edition support (DT-asr); the Defender WMI scan method.
- The Group Policy and MDM locations of each Fix setting; detection of domain, Entra ID and MDM
  join; how Windows reports Credential Guard licensing and the RDP host on a PC (D23).
- Credential Guard licensing; Windows Sandbox editions and feature name; Smart App Control state
  value; Enhanced Phishing Protection policy; Kernel DMA protection query.
- Edge equivalents of the Chrome policies; Chrome `SafeBrowsingProtectionLevel`.
- Clipboard history and cross-device clipboard policies; Recall policies; Windows Script Host
  `Enabled` value; `SCENoApplyLegacyAuditPolicy`.
- `WTSSendMessage` from a session 0 service.
- KeyCredential signature determinism and the Passport KSP decryption flow (D7).
- Per-adapter DNS configuration API on Windows 10 22H2.

---

## Appendix B. ATT&CK technique index

Generated from the Enterprise and Mobile ATT&CK v20.1 bundles. "Threats" lists where each
technique is used in §6.

| ID | Technique | Tactics | Domain | Threats |
|---|---|---|---|---|
| `T1003.001` | OS Credential Dumping: LSASS Memory | Credential Access | Enterprise | T18 |
| `T1003.002` | OS Credential Dumping: Security Account Manager | Credential Access | Enterprise | T18 |
| `T1003.004` | OS Credential Dumping: LSA Secrets | Credential Access | Enterprise | T18 |
| `T1005` | Data from Local System | Collection | Enterprise | T10 T12 T13 T14 T19 T20 |
| `T1011.001` | Exfiltration Over Other Network Medium: Exfiltration Over Bluetooth | Exfiltration | Enterprise | T09 |
| `T1014` | Rootkit | Stealth | Enterprise | T22 |
| `T1016.002` | System Network Configuration Discovery: Wi-Fi Discovery | Discovery | Enterprise | T18 |
| `T1021.001` | Remote Services: Remote Desktop Protocol | Lateral Movement | Enterprise | T07 |
| `T1027` | Obfuscated Files or Information | Stealth | Enterprise | T05 |
| `T1027.006` | Obfuscated Files or Information: HTML Smuggling | Stealth | Enterprise | T03 |
| `T1027.010` | Obfuscated Files or Information: Command Obfuscation | Stealth | Enterprise | T02 |
| `T1027.012` | Obfuscated Files or Information: LNK Icon Smuggling | Stealth | Enterprise | T03 |
| `T1027.013` | Obfuscated Files or Information: Encrypted/Encoded File | Stealth | Enterprise | T03 |
| `T1027.017` | Obfuscated Files or Information: SVG Smuggling | Stealth | Enterprise | T03 |
| `T1036.002` | Masquerading: Right-to-Left Override | Stealth | Enterprise | T03 |
| `T1036.003` | Masquerading: Rename Legitimate Utilities | Stealth | Enterprise | T22 |
| `T1036.005` | Masquerading: Match Legitimate Resource Name or Location | Stealth | Enterprise | T01 T04 T15 T22 T23 |
| `T1036.007` | Masquerading: Double File Extension | Stealth | Enterprise | T03 |
| `T1041` | Exfiltration Over C2 Channel | Exfiltration | Enterprise | T24 |
| `T1048.003` | Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol | Exfiltration | Enterprise | T24 |
| `T1052.001` | Exfiltration Over Physical Medium: Exfiltration over USB | Exfiltration | Enterprise | T09 |
| `T1053.005` | Scheduled Task/Job: Scheduled Task | Execution, Persistence, Privilege Escalation | Enterprise | T21 |
| `T1055` | Process Injection | Stealth, Privilege Escalation | Enterprise | T10 |
| `T1055.001` | Process Injection: Dynamic-link Library Injection | Stealth, Privilege Escalation | Enterprise | T10 |
| `T1055.012` | Process Injection: Process Hollowing | Stealth, Privilege Escalation | Enterprise | T22 |
| `T1056.001` | Input Capture: Keylogging | Collection, Credential Access | Enterprise | T17 T19 |
| `T1056.004` | Input Capture: Credential API Hooking | Collection, Credential Access | Enterprise | T17 |
| `T1059.001` | Command and Scripting Interpreter: PowerShell | Execution | Enterprise | T02 |
| `T1059.003` | Command and Scripting Interpreter: Windows Command Shell | Execution | Enterprise | T02 |
| `T1059.005` | Command and Scripting Interpreter: Visual Basic | Execution | Enterprise | T03 |
| `T1059.006` | Command and Scripting Interpreter: Python | Execution | Enterprise | T05 |
| `T1059.007` | Command and Scripting Interpreter: JavaScript | Execution | Enterprise | T03 T05 |
| `T1068` | Exploitation for Privilege Escalation | Privilege Escalation | Enterprise | T04 T22 T23 T30 |
| `T1070.006` | Indicator Removal: Timestomp | Stealth | Enterprise | T22 |
| `T1071.001` | Application Layer Protocol: Web Protocols | Command and Control | Enterprise | T24 |
| `T1071.004` | Application Layer Protocol: DNS | Command and Control | Enterprise | T24 |
| `T1074.001` | Data Staged: Local Data Staging | Collection | Enterprise | T24 |
| `T1078` | Valid Accounts | Stealth, Persistence, Privilege Escalation, Initial Access | Enterprise | T07 |
| `T1078.004` | Valid Accounts: Cloud Accounts | Stealth, Persistence, Privilege Escalation, Initial Access | Enterprise | T11 T13 T26 T27 |
| `T1083` | File and Directory Discovery | Discovery | Enterprise | T13 T20 |
| `T1091` | Replication Through Removable Media | Lateral Movement, Initial Access | Enterprise | T09 |
| `T1095` | Non-Application Layer Protocol | Command and Control | Enterprise | T24 |
| `T1098` | Account Manipulation | Persistence, Privilege Escalation | Enterprise | T26 |
| `T1098.001` | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | Enterprise | T26 |
| `T1098.004` | Account Manipulation: SSH Authorized Keys | Persistence, Privilege Escalation | Enterprise | T26 |
| `T1098.005` | Account Manipulation: Device Registration | Persistence, Privilege Escalation | Enterprise | T26 |
| `T1102` | Web Service | Command and Control | Enterprise | T24 |
| `T1102.001` | Web Service: Dead Drop Resolver | Command and Control | Enterprise | T24 |
| `T1102.002` | Web Service: Bidirectional Communication | Command and Control | Enterprise | T24 |
| `T1102.003` | Web Service: One-Way Communication | Command and Control | Enterprise | T24 |
| `T1105` | Ingress Tool Transfer | Command and Control | Enterprise | T01 T02 |
| `T1110.001` | Brute Force: Password Guessing | Credential Access | Enterprise | T07 |
| `T1110.002` | Brute Force: Password Cracking | Credential Access | Enterprise | T14 T19 |
| `T1110.004` | Brute Force: Credential Stuffing | Credential Access | Enterprise | T26 |
| `T1111` | Multi-Factor Authentication Interception | Credential Access | Enterprise | T26 |
| `T1112` | Modify Registry | Defense Impairment, Persistence | Enterprise | T08 T21 |
| `T1113` | Screen Capture | Collection | Enterprise | T17 |
| `T1114.003` | Email Collection: Email Forwarding Rule | Collection | Enterprise | T26 |
| `T1115` | Clipboard Data | Collection | Enterprise | T16 |
| `T1123` | Audio Capture | Collection | Enterprise | T17 |
| `T1125` | Video Capture | Collection | Enterprise | T17 |
| `T1127` | Trusted Developer Utilities Proxy Execution | Stealth, Execution | Enterprise | T05 |
| `T1133` | External Remote Services | Persistence, Initial Access | Enterprise | T07 |
| `T1137.006` | Office Application Startup: Add-ins | Persistence | Enterprise | T21 |
| `T1176.001` | Software Extensions: Browser Extensions | Persistence | Enterprise | T08 T15 T21 |
| `T1176.002` | Software Extensions: IDE Extensions | Persistence | Enterprise | T05 |
| `T1185` | Browser Session Hijacking | Collection | Enterprise | T08 T10 |
| `T1187` | Forced Authentication | Credential Access | Enterprise | T03 |
| `T1189` | Drive-by Compromise | Initial Access | Enterprise | T04 T30 |
| `T1195.001` | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | Initial Access | Enterprise | T05 |
| `T1195.002` | Supply Chain Compromise: Compromise Software Supply Chain | Initial Access | Enterprise | T01 T05 T08 T15 T23 |
| `T1197` | BITS Jobs | Stealth, Persistence, Execution | Enterprise | T21 |
| `T1200` | Hardware Additions | Initial Access | Enterprise | T09 |
| `T1203` | Exploitation for Client Execution | Execution | Enterprise | T04 T30 |
| `T1204.001` | User Execution: Malicious Link | Execution | Enterprise | T01 T06 |
| `T1204.002` | User Execution: Malicious File | Execution | Enterprise | T01 T03 T04 T06 |
| `T1204.004` | User Execution: Malicious Copy and Paste | Execution | Enterprise | T02 |
| `T1204.005` | User Execution: Malicious Library | Execution | Enterprise | T05 |
| `T1211` | Exploitation for Stealth | Stealth | Enterprise | T30 |
| `T1213.003` | Data from Information Repositories: Code Repositories | Collection | Enterprise | T27 |
| `T1217` | Browser Information Discovery | Discovery | Enterprise | T10 T14 |
| `T1218` | System Binary Proxy Execution | Stealth | Enterprise | T22 |
| `T1218.001` | System Binary Proxy Execution: Compiled HTML File | Stealth | Enterprise | T03 |
| `T1218.005` | System Binary Proxy Execution: Mshta | Stealth | Enterprise | T02 T03 |
| `T1218.007` | System Binary Proxy Execution: Msiexec | Stealth | Enterprise | T02 T03 |
| `T1218.011` | System Binary Proxy Execution: Rundll32 | Stealth | Enterprise | T02 |
| `T1218.015` | System Binary Proxy Execution: Electron Applications | Stealth | Enterprise | T12 T15 |
| `T1219` | Remote Access Tools | Command and Control | Enterprise | T07 |
| `T1219.001` | Remote Access Tools: IDE Tunneling | Command and Control | Enterprise | T07 |
| `T1219.002` | Remote Access Tools: Remote Desktop Software | Command and Control | Enterprise | T07 |
| `T1222.001` | File and Directory Permissions Modification: Windows Permissions | Defense Impairment | Enterprise | T22 |
| `T1485` | Data Destruction | Impact | Enterprise | T29 |
| `T1486` | Data Encrypted for Impact | Impact | Enterprise | T29 |
| `T1489` | Service Stop | Impact | Enterprise | T23 T29 |
| `T1490` | Inhibit System Recovery | Impact | Enterprise | T29 |
| `T1528` | Steal Application Access Token | Credential Access | Enterprise | T11 T12 T26 |
| `T1531` | Account Access Removal | Impact | Enterprise | T29 |
| `T1539` | Steal Web Session Cookie | Credential Access | Enterprise | T08 T10 T11 T12 T26 |
| `T1542` | Pre-OS Boot | Stealth, Persistence | Enterprise | T09 |
| `T1543.003` | Create or Modify System Process: Windows Service | Persistence, Privilege Escalation | Enterprise | T21 |
| `T1546.003` | Event Triggered Execution: Windows Management Instrumentation Event Subscription | Privilege Escalation, Persistence | Enterprise | T21 |
| `T1546.009` | Event Triggered Execution: AppCert DLLs | Privilege Escalation, Persistence | Enterprise | T21 |
| `T1546.010` | Event Triggered Execution: AppInit DLLs | Privilege Escalation, Persistence | Enterprise | T21 |
| `T1546.012` | Event Triggered Execution: Image File Execution Options Injection | Privilege Escalation, Persistence | Enterprise | T21 |
| `T1546.013` | Event Triggered Execution: PowerShell Profile | Privilege Escalation, Persistence | Enterprise | T21 |
| `T1546.015` | Event Triggered Execution: Component Object Model Hijacking | Privilege Escalation, Persistence | Enterprise | T21 |
| `T1546.018` | Event Triggered Execution: Python Startup Hooks | Persistence, Privilege Escalation | Enterprise | T05 |
| `T1547.001` | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence, Privilege Escalation | Enterprise | T21 |
| `T1547.004` | Boot or Logon Autostart Execution: Winlogon Helper DLL | Persistence, Privilege Escalation | Enterprise | T21 |
| `T1547.009` | Boot or Logon Autostart Execution: Shortcut Modification | Persistence, Privilege Escalation | Enterprise | T21 |
| `T1548.002` | Abuse Elevation Control Mechanism: Bypass User Account Control | Privilege Escalation | Enterprise | T22 |
| `T1550.001` | Use Alternate Authentication Material: Application Access Token | Lateral Movement | Enterprise | T11 |
| `T1550.004` | Use Alternate Authentication Material: Web Session Cookie | Lateral Movement | Enterprise | T11 |
| `T1552.001` | Unsecured Credentials: Credentials In Files | Credential Access | Enterprise | T12 T13 T14 T20 T27 |
| `T1552.002` | Unsecured Credentials: Credentials in Registry | Credential Access | Enterprise | T18 |
| `T1552.003` | Unsecured Credentials: Shell History | Credential Access | Enterprise | T13 |
| `T1552.004` | Unsecured Credentials: Private Keys | Credential Access | Enterprise | T13 T14 |
| `T1552.008` | Unsecured Credentials: Chat Messages | Credential Access | Enterprise | T27 |
| `T1553.004` | Subvert Trust Controls: Install Root Certificate | Defense Impairment | Enterprise | T25 |
| `T1553.005` | Subvert Trust Controls: Mark-of-the-Web Bypass | Defense Impairment | Enterprise | T03 |
| `T1554` | Compromise Host Software Binary | Persistence | Enterprise | T12 T15 |
| `T1555` | Credentials from Password Stores | Credential Access | Enterprise | T12 |
| `T1555.003` | Credentials from Password Stores: Credentials from Web Browsers | Credential Access | Enterprise | T10 |
| `T1555.004` | Credentials from Password Stores: Windows Credential Manager | Credential Access | Enterprise | T18 |
| `T1555.005` | Credentials from Password Stores: Password Managers | Credential Access | Enterprise | T14 T19 T23 |
| `T1556.006` | Modify Authentication Process: Multi-Factor Authentication | Defense Impairment, Persistence, Credential Access | Enterprise | T26 |
| `T1557` | Adversary-in-the-Middle | Credential Access, Collection | Enterprise | T25 T26 |
| `T1557.001` | Adversary-in-the-Middle: Name Resolution Poisoning and SMB Relay | Credential Access, Collection | Enterprise | T25 |
| `T1557.002` | Adversary-in-the-Middle: ARP Cache Poisoning | Credential Access, Collection | Enterprise | T25 |
| `T1557.004` | Adversary-in-the-Middle: Evil Twin | Credential Access, Collection | Enterprise | T25 |
| `T1559.001` | Inter-Process Communication: Component Object Model | Execution | Enterprise | T10 |
| `T1560` | Archive Collected Data | Collection | Enterprise | T24 |
| `T1560.001` | Archive Collected Data: Archive via Utility | Collection | Enterprise | T24 |
| `T1561.001` | Disk Wipe: Disk Content Wipe | Impact | Enterprise | T29 |
| `T1564.004` | Hide Artifacts: NTFS File Attributes | Stealth | Enterprise | T22 |
| `T1564.012` | Hide Artifacts: File/Path Exclusions | Stealth | Enterprise | T22 |
| `T1565.003` | Data Manipulation: Runtime Data Manipulation | Impact | Enterprise | T16 |
| `T1566.001` | Phishing: Spearphishing Attachment | Initial Access | Enterprise | T03 |
| `T1566.002` | Phishing: Spearphishing Link | Initial Access | Enterprise | T03 T26 T28 |
| `T1566.003` | Phishing: Spearphishing via Service | Initial Access | Enterprise | T06 T28 |
| `T1567` | Exfiltration Over Web Service | Exfiltration | Enterprise | T24 |
| `T1567.002` | Exfiltration Over Web Service: Exfiltration to Cloud Storage | Exfiltration | Enterprise | T24 |
| `T1567.004` | Exfiltration Over Web Service: Exfiltration Over Webhook | Exfiltration | Enterprise | T24 |
| `T1572` | Protocol Tunneling | Command and Control | Enterprise | T24 |
| `T1574.001` | Hijack Execution Flow: DLL | Stealth, Execution | Enterprise | T01 T21 T23 |
| `T1583.001` | Acquire Infrastructure: Domains | Resource Development | Enterprise | T25 T28 |
| `T1583.008` | Acquire Infrastructure: Malvertising | Resource Development | Enterprise | T01 |
| `T1584.002` | Compromise Infrastructure: DNS Server | Resource Development | Enterprise | T25 |
| `T1593.003` | Search Open Websites/Domains: Code Repositories | Reconnaissance | Enterprise | T27 |
| `T1598.003` | Phishing for Information: Spearphishing Link | Reconnaissance | Enterprise | T26 T28 |
| `T1598.004` | Phishing for Information: Spearphishing Voice | Reconnaissance | Enterprise | T31 |
| `T1606.001` | Forge Web Credentials: Web Cookies | Credential Access | Enterprise | T11 |
| `T1608.004` | Stage Capabilities: Drive-by Target | Resource Development | Enterprise | T04 |
| `T1608.006` | Stage Capabilities: SEO Poisoning | Resource Development | Enterprise | T01 T23 |
| `T1621` | Multi-Factor Authentication Request Generation | Credential Access | Enterprise | T26 |
| `T1657` | Financial Theft | Impact | Enterprise | T14 T16 T28 T31 |
| `T1659` | Content Injection | Initial Access, Command and Control | Enterprise | T25 |
| `T1669` | Wi-Fi Networks | Initial Access | Enterprise | T25 |
| `T1671` | Cloud Application Integration | Persistence | Enterprise | T26 |
| `T1674` | Input Injection | Execution | Enterprise | T09 |
| `T1680` | Local Storage Discovery | Discovery | Enterprise | T29 |
| `T1683.002` | Generate Content: Audio-Visual Content | Resource Development | Enterprise | T31 |
| `T1684` | Social Engineering | Stealth | Enterprise | T31 |
| `T1684.001` | Social Engineering: Impersonation | Stealth | Enterprise | T02 T06 T07 T28 T31 |
| `T1685` | Disable or Modify Tools | Defense Impairment | Enterprise | T22 T23 |
| `T1685.001` | Disable or Modify Tools: Disable or Modify Windows Event Log | Defense Impairment | Enterprise | T22 |
| `T1685.003` | Disable or Modify Tools: Modify or Spoof Tool UI | Defense Impairment | Enterprise | T23 |
| `T1685.005` | Disable or Modify Tools: Clear Windows Event Logs | Defense Impairment | Enterprise | T22 |
| `T1686.003` | Disable or Modify System Firewall: Windows Host Firewall | Defense Impairment | Enterprise | T22 |
| `T1687` | Exploitation for Defense Impairment | Defense Impairment | Enterprise | T22 T23 |
| `T1688` | Safe Mode Boot | Defense Impairment | Enterprise | T22 |
| `T1689` | Downgrade Attack | Defense Impairment | Enterprise | T22 |
| `T1690` | Prevent Command History Logging | Defense Impairment | Enterprise | T22 |
| `T1697` | Steal Application Specific Passwords | Credential Access | Enterprise | T26 |
| `T1698` | Indirect Prompt Injection | Execution | Enterprise | T05 |
| `T1700` | AI-Enabled Exfiltration | Exfiltration | Enterprise | T05 T24 |
| `T1451` | SIM Card Swap | Initial Access | Mobile | T26 T28 |
