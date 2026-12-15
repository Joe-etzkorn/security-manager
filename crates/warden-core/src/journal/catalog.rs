//! The catalog of system changes (`THREAT_MODEL.md` §11.2 to §11.5): every change Warden can
//! make has an SC ID, and its ID fixes how the change is undone.

use core::fmt;

/// How the changes with one SC ID are undone (the Undo column of `THREAT_MODEL.md` §11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UndoRule {
    /// The broker restores the before-state from the backup. The general undo rule (§11.1) still
    /// applies: when the before-state was weaker than the Windows default, the entry is recorded
    /// with a Guide instead.
    Restore,
    /// Warden's own infrastructure (SC-I): reverted only by uninstall, after every other change.
    /// Undoing one of these alone would break Warden, for example by deleting the HMAC key that
    /// seals the journal or the directory that holds it.
    Uninstall,
    /// Always a Guide (D13): an automatic undo would weaken Microsoft Defender.
    Guide,
    /// Cannot be undone; the entry records an event (a killed process, an ended session, a wiped
    /// clipboard).
    Irreversible,
    /// Leaves nothing to undo (an on-demand Defender scan).
    Nothing,
}

/// Declares [`ScId`] from one table, so the code, the stored number and the undo rule of an ID
/// cannot disagree, and a number used twice is an unreachable pattern that fails the build.
macro_rules! catalog {
    ($($variant:ident = $number:literal, $rule:ident, $doc:literal;)+) => {
        /// An SC ID: one kind of system change from the catalog in `THREAT_MODEL.md` §11.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum ScId {
            $(
                #[doc = concat!("`SC-", stringify!($variant), "`: ", $doc)]
                $variant,
            )+
        }

        impl ScId {
            /// Every SC ID, in catalog order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The ID as the documentation writes it, such as `SC-H08`.
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$variant => concat!("SC-", stringify!($variant)),)+
                }
            }

            /// The stable number that stores the ID: the class in the high byte (`I` 1, `T` 2,
            /// `H` 3, `R` 4, `S` 5) and the number within the class in the low byte, so `SC-H08`
            /// is `0x0308`.
            #[must_use]
            pub const fn number(self) -> u16 {
                match self {
                    $(Self::$variant => $number,)+
                }
            }

            /// The SC ID stored as `number`, or `None` for a number outside the catalog.
            #[must_use]
            pub const fn from_number(number: u16) -> Option<Self> {
                match number {
                    $($number => Some(Self::$variant),)+
                    _ => None,
                }
            }

            /// How changes with this ID are undone.
            #[must_use]
            pub const fn undo_rule(self) -> UndoRule {
                match self {
                    $(Self::$variant => UndoRule::$rule,)+
                }
            }
        }
    };
}

catalog! {
    I01 = 0x0101, Uninstall, "binaries in `%ProgramFiles%\\Warden`.";
    I02 = 0x0102, Uninstall, "the `WardenBroker` and `WardenCollector` services.";
    I03 = 0x0103, Uninstall, "the `%ProgramData%\\Warden` tree and its ACLs.";
    I04 = 0x0104, Uninstall, "`NT SERVICE\\WardenCollector` in Event Log Readers.";
    I05 = 0x0105, Uninstall, "the classic event logs `Warden` and `WardenSelftest`.";
    I06 = 0x0106, Uninstall, "the logon task that starts the agent.";
    I07 = 0x0107, Uninstall, "the WER exclusion of Warden's binaries.";
    I08 = 0x0108, Uninstall, "the HMAC key.";
    I09 = 0x0109, Uninstall, "a user's `%LOCALAPPDATA%\\Warden` directory.";
    T01 = 0x0201, Restore, "advanced audit policy subcategories.";
    T02 = 0x0202, Restore, "subcategory settings take precedence over legacy categories.";
    T03 = 0x0203, Restore, "command lines in event 4688.";
    T04 = 0x0204, Restore, "the maximum size of the Security log.";
    T05 = 0x0205, Restore, "SACLs on sensitive paths.";
    T06 = 0x0206, Restore, "the Task Scheduler operational channel.";
    T07 = 0x0207, Restore, "Sysmon and its configuration.";
    T08 = 0x0208, Restore, "PowerShell script block logging.";
    T09 = 0x0209, Restore, "ETW sessions and their access entries.";
    T10 = 0x020A, Restore, "honeyfiles.";
    H01 = 0x0301, Guide, "PUA protection.";
    H02 = 0x0302, Guide, "Network Protection.";
    H03 = 0x0303, Guide, "Controlled Folder Access.";
    H04 = 0x0304, Guide, "attack surface reduction rules.";
    H05 = 0x0305, Guide, "cloud-delivered protection and block at first sight.";
    H06 = 0x0306, Guide, "Defender real-time protection.";
    H07 = 0x0307, Guide, "a Defender exclusion removed.";
    H08 = 0x0308, Restore, "SmartScreen for apps and files.";
    H09 = 0x0309, Restore, "Memory Integrity.";
    H10 = 0x030A, Restore, "LSA protection.";
    H11 = 0x030B, Restore, "the vulnerable driver blocklist.";
    H12 = 0x030C, Restore, "the machine inactivity limit.";
    H13 = 0x030D, Restore, "auto-logon turned off.";
    H14 = 0x030E, Restore, "UAC settings.";
    H15 = 0x030F, Restore, "Windows Firewall for all profiles.";
    H16 = 0x0310, Restore, "RDP and Remote Assistance settings.";
    H17 = 0x0311, Restore, "SMBv1 removed.";
    H18 = 0x0312, Restore, "PowerShell 2.0 removed.";
    H19 = 0x0313, Restore, "Windows Script Host settings.";
    H20 = 0x0314, Restore, "file extensions shown.";
    H21 = 0x0315, Restore, "AutoPlay and AutoRun turned off.";
    H22 = 0x0316, Restore, "clipboard history and cloud clipboard turned off.";
    H23 = 0x0317, Restore, "browser policies.";
    H24 = 0x0318, Restore, "a browser policy value removed.";
    H25 = 0x0319, Restore, "browser shortcut arguments repaired.";
    H26 = 0x031A, Restore, "a root certificate moved to the Disallowed store.";
    H27 = 0x031B, Restore, "hosts-file entries removed.";
    H28 = 0x031C, Restore, "proxy, PAC, WPAD and DNS settings.";
    H29 = 0x031D, Restore, "Office macros from the internet blocked.";
    H30 = 0x031E, Restore, "open Wi-Fi profiles set to manual connection.";
    H31 = 0x031F, Restore, "the Windows Sandbox feature.";
    H32 = 0x0320, Restore, "the Run dialog turned off.";
    H33 = 0x0321, Restore, "crash dump settings.";
    H34 = 0x0322, Restore, "Recall turned off or filtered.";
    R01 = 0x0401, Restore, "a firewall rule that blocks an executable's network.";
    R02 = 0x0402, Restore, "emergency network isolation.";
    R03 = 0x0403, Restore, "a quarantined file.";
    R04 = 0x0404, Restore, "a disabled autorun.";
    R05 = 0x0405, Restore, "a suspended process tree.";
    R06 = 0x0406, Irreversible, "a killed process tree.";
    R07 = 0x0407, Nothing, "an on-demand Defender scan.";
    R08 = 0x0408, Irreversible, "a locked vault and a wiped clipboard.";
    R09 = 0x0409, Restore, "a disabled device.";
    R10 = 0x040A, Irreversible, "an ended remote session.";
    R11 = 0x040B, Restore, "hosts, proxy, DNS or root stores restored after an R15 alert.";
    R12 = 0x040C, Restore, "a browser policy removed or a shortcut repaired after an R12 alert.";
    S01 = 0x0501, Restore, "selftest artefacts.";
}

impl fmt::Display for ScId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
