//! The `warden` command.
//!
//! It runs unprivileged in the user's session. Operations that need privileges will reach the
//! broker service through the IPC pipe once it exists (CLAUDE.md §5.1, `THREAT_MODEL.md` §10);
//! the command itself never elevates.

#![forbid(unsafe_code)]

mod status;

use std::io::{self, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use warden_sys::SysError;

/// Warden: personal security suite for Windows 10 and Windows 11.
#[derive(Debug, Parser)]
#[command(name = "warden", version, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show the platform profile selected for this PC (Windows 10 or Windows 11) and what it
    /// changes.
    Status,
}

fn main() -> ExitCode {
    // Self-protection comes first, before anything can load a DLL by name (CLAUDE.md §7). On
    // other operating systems there is no DLL search path to restrict, so the command goes
    // on and reports what it can.
    match warden_sys::process::restrict_dll_search_to_system32() {
        Ok(()) | Err(SysError::NotWindows) => {}
        Err(error) => {
            report_error(&format!("cannot restrict the DLL search path: {error}"));
            return ExitCode::FAILURE;
        }
    }
    // A panic reports where it happened and never what it carried (`THREAT_MODEL.md` §4.7).
    warden_core::log::install_panic_hook();

    let cli = Cli::parse();
    let result = match cli.command {
        Command::Status => status::run(&mut io::stdout().lock()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report_error(&error.to_string());
            ExitCode::FAILURE
        }
    }
}

/// Writes an error message to standard error.
fn report_error(message: &str) {
    // A failed write is ignored: there is no other channel left to report it on, and the
    // exit code already signals the failure.
    let _ = writeln!(io::stderr().lock(), "warden: {message}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_line_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn status_subcommand_parses() {
        let cli = Cli::try_parse_from(["warden", "status"]).expect("valid arguments");
        assert!(matches!(cli.command, Command::Status));
    }

    #[test]
    fn unknown_subcommands_are_rejected() {
        assert!(Cli::try_parse_from(["warden", "unlock-everything"]).is_err());
    }
}
