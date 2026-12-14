//! The closed set of operations (`THREAT_MODEL.md` §10.5).
//!
//! Anything not listed here does not exist: there is no operation that runs a command, opens an
//! arbitrary path, writes an arbitrary registry value or loads a file. The table is defined once,
//! by the macro below, so the wire code, class and name of an operation cannot drift apart; a
//! duplicated wire code fails the build as an unreachable pattern.

/// Who may call an operation (§10.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OperationClass {
    /// `Hello`: the first request on every pipe.
    Handshake,
    /// R: any verified client of the session.
    Read,
    /// P: any verified client of the session. The operation acts on an object Warden created,
    /// only adds protection, or changes a per-user privacy choice that does not weaken local
    /// protection.
    Protective,
    /// E: only a client whose token is elevated (`TokenElevationTypeFull` with Administrators
    /// enabled). These operations weaken protection, change system configuration or undo
    /// changes, so the UAC prompt on the secure desktop is the consent step.
    Elevated,
    /// Collector to broker, on the internal pipe only.
    Internal,
    /// CLI to agent, on the per-session vault pipe only.
    Vault,
}

macro_rules! opcodes {
    ($($(#[doc = $doc:literal])+ $name:ident = $code:literal, $class:ident;)+) => {
        /// An operation of the table in §10.5.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Opcode {
            $($(#[doc = $doc])+ $name,)+
        }

        impl Opcode {
            /// Every operation, in table order.
            pub const ALL: &'static [Self] = &[$(Self::$name),+];

            /// The wire value.
            #[must_use]
            pub const fn code(self) -> u16 {
                match self {
                    $(Self::$name => $code,)+
                }
            }

            /// The operation with this wire value, or `None` for a value outside the table.
            #[must_use]
            pub const fn from_code(code: u16) -> Option<Self> {
                match code {
                    $($code => Some(Self::$name),)+
                    _ => None,
                }
            }

            /// Who may call it.
            #[must_use]
            pub const fn class(self) -> OperationClass {
                match self {
                    $(Self::$name => OperationClass::$class,)+
                }
            }

            /// The name used in the specification and in logs.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$name => stringify!($name),)+
                }
            }
        }
    };
}

opcodes! {
    /// Version negotiation.
    Hello = 0x0001, Handshake;
    /// Services, mode and protection state.
    GetStatus = 0x0010, Read;
    /// Only the caller's own and machine-wide alerts.
    ListAlerts = 0x0011, Read;
    /// One alert with redacted evidence.
    GetAlert = 0x0012, Read;
    /// Turns the connection into a push stream.
    Subscribe = 0x0013, Read;
    /// The last posture report.
    GetPostureReport = 0x0014, Read;
    /// Change journal entries.
    ListChanges = 0x0015, Read;
    /// Quarantine metadata only.
    ListQuarantine = 0x0016, Read;
    /// The last selftest report.
    GetSelftestReport = 0x0017, Read;
    /// Acknowledges an alert.
    AckAlert = 0x0100, Protective;
    /// An action from the rule's `response` list, on the alert's own objects.
    RespondToAlert = 0x0101, Protective;
    /// Emergency network isolation (D11).
    IsolateNetworkOn = 0x0102, Protective;
    /// Adds a SACL to a file or directory, named by handle (§10.4).
    ProtectPath = 0x0103, Protective;
    /// Deploys the D10 honeyfile set for this user.
    DeployHoneyfiles = 0x0104, Protective;
    /// Runs the posture checks.
    RunPostureScan = 0x0105, Protective;
    /// Runs the end-to-end selftest simulations.
    RunSelftest = 0x0106, Protective;
    /// On-demand Defender scan of a file named by handle (§10.4).
    DefenderScanFile = 0x0107, Protective;
    /// A per-user opt-in network feature on or off; either way only what leaves the PC changes.
    SetUserNetworkFeature = 0x0108, Protective;
    /// A posture Fix, after its preview (§11).
    ApplyFix = 0x0200, Elevated;
    /// `warden undo <id>`.
    Undo = 0x0201, Elevated;
    /// Adds or removes an allowlist entry.
    AllowlistChange = 0x0202, Elevated;
    /// Enables or disables a rule or its auto-response.
    RuleStateChange = 0x0203, Elevated;
    /// Restores a quarantined file.
    QuarantineRestore = 0x0204, Elevated;
    /// Pauses protection for at most 60 minutes.
    PauseProtection = 0x0205, Elevated;
    /// Ends emergency network isolation.
    IsolateNetworkOff = 0x0206, Elevated;
    /// Turns a per-user protection off.
    SetUserSetting = 0x0207, Elevated;
    /// Sysmon, audit policy and the SACL baseline.
    TelemetrySetup = 0x0208, Elevated;
    /// Selftest fixture injection.
    SelftestReplay = 0x0209, Elevated;
    /// Uninstall: undoes every journaled change.
    RevertAll = 0x020A, Elevated;
    /// The machine-wide update check on or off.
    SetMachineNetworkFeature = 0x020B, Elevated;
    /// An automatic response the collector requests; the broker re-checks it.
    AutoRespond = 0x0300, Internal;
    /// Heartbeat and counters.
    Health = 0x0301, Internal;
    /// Config and rules after HMAC verification.
    GetVerifiedConfig = 0x0302, Internal;
    /// Whether the vault is locked.
    VaultStatus = 0x0400, Vault;
    /// Entry names and metadata only.
    VaultListEntries = 0x0401, Vault;
    /// A secret for `warden run`, after confirmation in the agent.
    VaultReleaseSecret = 0x0402, Vault;
    /// The agent copies the secret; the CLI never receives it.
    VaultCopyToClipboard = 0x0403, Vault;
    /// Adds an entry.
    VaultAddEntry = 0x0404, Vault;
    /// Locks the vault.
    VaultLock = 0x0405, Vault;
}
